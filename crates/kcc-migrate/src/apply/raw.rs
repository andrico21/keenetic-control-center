//! Explicit same-hardware startup restore through the protected workflow.

use core::time::Duration;

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli},
};
use kcc_catalog::{Catalog, HttpMethod};
use kcc_rci::{ConfigKind, RouterUrl, SecretBytes};
use secrecy::ExposeSecret as _;
use serde_json::json;
use tokio::time::timeout;

use super::{Applier, ApplyError, ApplyReport};
use crate::{
    refusal::PathKind,
    source::{SourceConfig, body_of, md5_hex},
};

/// Explicit raw restore operation retaining the prepared migration's write lease.
#[derive(Debug)]
#[non_exhaustive]
pub struct RawRestore {
    /// Prepared workflow and safety state.
    applier: Applier,
}

impl RawRestore {
    /// Converts a prepared workflow to raw restore only after explicit operator selection.
    ///
    /// # Errors
    /// Returns validation failure when raw restore was not explicitly selected.
    #[inline]
    pub fn new(applier: Applier, explicit: bool) -> Result<Self, ApplyError> {
        if !explicit {
            return Err(ApplyError::Validation);
        }
        Ok(Self { applier })
    }

    /// Uploads startup configuration, reboots, and verifies the router's startup MD5.
    ///
    /// # Errors
    /// Refuses different hardware or older firmware before uploading. Returns protected upload,
    /// reboot, reconnect, or verification failures; nothing is committed implicitly.
    // NOT cancel-safe: upload replaces persisted startup configuration before reboot.
    #[inline]
    pub async fn restore(&mut self, bytes: &SecretBytes) -> Result<(), ApplyError> {
        let result = self.restore_inner(bytes).await;
        self.applier.report.failure = result.as_ref().err().copied();
        result
    }

    /// Performs the restore while the public entry point records every failure.
    ///
    /// # Errors
    /// Returns source, hardware, transport, or checksum failures.
    // NOT cancel-safe: upload replaces startup before reboot and verification.
    async fn restore_inner(&mut self, bytes: &SecretBytes) -> Result<(), ApplyError> {
        if self.applier.report.finished {
            return Err(ApplyError::Validation);
        }
        let source = SourceConfig::read(bytes.expose_secret(), PathKind::Backup, None)
            .map_err(|_error| ApplyError::Source)?;
        let expected_md5 = md5_hex(body_of(bytes.expose_secret()));
        let client = self.applier.changes.client();
        let info = client
            .detect()
            .await
            .map_err(|_error| ApplyError::Unreachable)?;
        // The target's own configuration spells its model like a backup of it does; a router
        // that cannot name its model cannot be confirmed.
        let own = SourceConfig::read(
            self.applier.baseline.expose_secret(),
            PathKind::Router,
            None,
        )
        .ok();
        if !source.is_saved_from(own.as_ref().and_then(|read| read.header.model.as_deref())) {
            return Err(ApplyError::HardwareMismatch);
        }
        let version = source
            .firmware_or(self.applier.options.source_firmware)
            .ok_or(ApplyError::Firmware)?;
        if info.firmware.is_none_or(|target| target < version) {
            return Err(ApplyError::Firmware);
        }
        let catalog = Catalog::for_router(&info).map_err(|_error| ApplyError::Validation)?;
        let validated = catalog
            .validate("system reboot", HttpMethod::Post, &json!({}))
            .map_err(|_issues| ApplyError::Validation)?;
        self.applier
            .changes
            .upload_startup(bytes)
            .await
            .map_err(|_error| ApplyError::Workflow)?;
        let request = CliChangeRequest::terminal(
            vec![
                ValidatedCli::new("system reboot".to_owned(), validated)
                    .map_err(|_error| ApplyError::Workflow)?,
            ],
            Permission::Destructive,
            json!({}),
        );
        drop(
            self.applier
                .changes
                .apply_cli(request)
                .await
                .map_err(|_error| ApplyError::Workflow)?,
        );
        reconnect(&mut self.applier).await?;
        for kind in [ConfigKind::Startup, ConfigKind::Running] {
            let current = self
                .applier
                .changes
                .client()
                .download_config(kind)
                .await
                .map_err(|_error| ApplyError::Unreachable)?;
            let actual = SourceConfig::read(current.expose_secret(), PathKind::Router, None)
                .map_err(|_error| ApplyError::Verification)?;
            if actual.header.md5.as_deref() != Some(expected_md5.as_str()) {
                return Err(ApplyError::Verification);
            }
        }
        self.applier.report.verified = true;
        self.applier.report.finished = true;
        Ok(())
    }

    /// Returns the value-free restore result.
    #[inline]
    #[must_use]
    pub const fn report(&self) -> &ApplyReport {
        &self.applier.report
    }
}

/// Waits for the configured restore endpoint after its reboot.
///
/// # Errors
/// Returns unreachability after the bounded recovery window.
// NOT cancel-safe: successful authentication publishes the current client in the registry.
async fn reconnect(applier: &mut Applier) -> Result<(), ApplyError> {
    let current = applier.changes.client();
    let url: RouterUrl = applier
        .plan
        .reconnect_url
        .as_deref()
        .unwrap_or_else(|| current.router_url().as_str())
        .parse()
        .map_err(|_error| ApplyError::Validation)?;
    timeout(Duration::from_secs(120), async {
        for _attempt in 0..120_u16 {
            if applier
                .changes
                .reconnect(url.clone(), applier.credential.restored())
                .await
                .is_ok()
            {
                return Ok(());
            }
            applier.options.clock.wait(Duration::from_secs(1)).await;
        }
        Err(ApplyError::Unreachable)
    })
    .await
    .map_err(|_elapsed| ApplyError::Unreachable)?
}
