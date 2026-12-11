//! `kcc_apps_write`: file sharing and media: the services that run the applications, their
//! switches and settings, the SMB shares and the DLNA directories.
//!
//! Every value is checked by the domain planner the Web and the CLI use; this file only parses
//! the words of an operation. An operation that adds an item has its removal beside it.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    applications::{self, app::App, setting::Setting, share::ShareSpec, switch::Switch},
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::common::{apply_cli, check_op, check_remove, needed, open, text};
use crate::{KccMcp, McpFailure, domains::table::Area, support::route::parse};

/// The write operations of `kcc_apps_write`.
pub(super) const OPS: &[&str] = &["service", "switch", "setting", "share", "directory"];

/// The operations that also remove: `remove: true` returns a setting to its default and removes a
/// share or a directory.
const REMOVING: &[&str] = &["setting", "share", "directory"];

/// Arguments of `kcc_apps_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct AppsInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change: starting or stopping a file-sharing or media service,
    /// switching on an option that opens files to more of the network, a value that opens an
    /// application (`WebDAV` for the Internet, a remote control open to the Internet, an interface
    /// to listen on), a share while the SMB server is permissive and a DLNA directory while the
    /// server runs.
    #[serde(default)]
    confirm: bool,
    /// The application for `service`: `cifs`, `dlna`, `torrent` or `udpxy`.
    #[serde(default)]
    app: Option<String>,
    /// For `service` and `switch`: `true` to start or switch on, `false` to stop or switch off.
    #[serde(default)]
    enabled: Option<bool>,
    /// The switch for `switch`: `cifs-automount`, `cifs-map-hidden`, `cifs-permissive`,
    /// `webdav-enable`, `webdav-permissive`, `printer-bidirectional` or `printer-status-polling`.
    #[serde(default)]
    switch: Option<String>,
    /// The printer for a printer's switch, as the router lists it.
    #[serde(default)]
    printer: Option<String>,
    /// The setting for `setting`: `webdav-security-level`, `dlna-port`, `dlna-display-name`,
    /// `torrent-peer-port`, `torrent-rpc-port`, `torrent-directory`, `torrent-io-priority`,
    /// `udpxy-port` or `udpxy-interface`.
    #[serde(default)]
    setting: Option<String>,
    /// The value of `setting`; `torrent-rpc-port` takes a port and optionally the word `public`.
    #[serde(default)]
    value: Option<String>,
    /// The name of a share, for `share`.
    #[serde(default)]
    label: Option<String>,
    /// The place a share shares, `<volume>:/<path>`.
    #[serde(default)]
    mount: Option<String>,
    /// What a share is for.
    #[serde(default)]
    description: Option<String>,
    /// The place a DLNA directory serves, `<volume>:/<path>`, for `directory`.
    #[serde(default)]
    directory: Option<String>,
    /// Returns a `setting` to the router's default, removes a `share`, or removes a `directory`;
    /// the router must list it.
    #[serde(default)]
    remove: bool,
}

/// The application named, in any letter case.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal.
fn app(typed: Option<&str>) -> Result<App, McpFailure> {
    App::from_word(text(typed)?).ok_or(McpFailure::InvalidArguments)
}

/// The switch named, in any letter case.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal.
fn switch(typed: Option<&str>) -> Result<Switch, McpFailure> {
    Switch::from_word(&text(typed)?.replace('_', "-")).ok_or(McpFailure::InvalidArguments)
}

/// The setting named, in any letter case.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal.
fn setting(typed: Option<&str>) -> Result<Setting, McpFailure> {
    Setting::from_word(&text(typed)?.replace('_', "-")).ok_or(McpFailure::InvalidArguments)
}

/// Plans the operation the call names.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument; a refusal of the domain is the
/// inner result.
// NOT cancel-safe: it only plans from read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn plan(
    ctx: &RouterCtx,
    input: &AppsInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    Ok(match input.op.as_str() {
        "service" => {
            applications::plan_service(ctx, app(input.app.as_deref())?, needed(input.enabled)?)
        }
        "switch" => {
            applications::plan_switch(
                ctx,
                switch(input.switch.as_deref())?,
                input.printer.as_deref(),
                needed(input.enabled)?,
            )
            .await
        }
        "setting" => {
            let chosen = setting(input.setting.as_deref())?;
            if input.remove {
                applications::plan_reset(ctx, chosen).await
            } else {
                applications::plan_setting(ctx, chosen, text(input.value.as_deref())?).await
            }
        }
        "share" => {
            let label = text(input.label.as_deref())?;
            if input.remove {
                applications::plan_share_remove(ctx, label).await
            } else {
                let mut spec =
                    ShareSpec::new(label.to_owned(), text(input.mount.as_deref())?.to_owned());
                spec.description.clone_from(&input.description);
                applications::plan_share_add(ctx, &spec).await
            }
        }
        "directory" => {
            let place = text(input.directory.as_deref())?;
            if input.remove {
                applications::plan_directory_remove(ctx, place).await
            } else {
                applications::plan_directory_add(ctx, place).await
            }
        }
        _ => return Err(McpFailure::InvalidArguments),
    })
}

/// Runs one `kcc_apps_write` call.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: a transmitted change may apply before read-back or timer cleanup.
pub(super) async fn apps(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: AppsInput = parse(arguments)?;
    check_op(OPS, &input.op)?;
    check_remove(REMOVING, &input.op, input.remove)?;
    let opened = open(
        server,
        Area::Apps,
        (input.host.clone(), input.op.as_str(), input.confirm),
    )
    .await?;
    let planning = plan(&opened.2, &input).await?;
    apply_cli(
        server,
        &opened,
        (planning, input.confirm, applications::change_request),
    )
    .await
}
