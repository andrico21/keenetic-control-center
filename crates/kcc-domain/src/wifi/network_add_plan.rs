//! The plan of adding a Wi-Fi network: its validation, the changes that build and enable it
//! and the one that removes it again.

use alloc::format;

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli, PresencePredicate, VerificationSpec},
};
use kcc_catalog::{Risk, ValidationIssue};
use kcc_rci::ObjectName;
use serde_json::{Value, json};

use super::{
    network_plan::removal,
    network_spec::{NetworkField, NetworkSpec},
    networks::read,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, interfaces, planning::validate,
    verification,
};

/// A network to add, as the changes that make it and the one that removes it.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the plan is private to the Wi-Fi addition; the executor beside it reads its parts"
)]
pub(super) struct NetworkAddPlan {
    /// The group id.
    pub(super) id: ObjectName,
    /// The group, name, password, security, segment and bands.
    pub(super) build: ChangeOp,
    /// Enabling the network.
    pub(super) enable: ChangeOp,
    /// Removing the network again.
    pub(super) remove: ChangeOp,
}

impl NetworkAddPlan {
    /// The whole addition as one plan, for the risk and permission its caller checks and for
    /// what it shows: the lines of both changes, in the order they are sent.
    pub(super) fn whole(&self) -> ChangeOp {
        let mut whole = ChangeOp::new(
            Vec::new(),
            [&self.build.verify, &self.enable.verify]
                .into_iter()
                .flatten()
                .cloned()
                .collect(),
            Risk::Write,
            Permission::Write,
            false,
        );
        for command in self.build.commands.iter().chain(&self.enable.commands) {
            whole.push(command.clone());
        }
        whole
    }

    /// The enabling as a request: its own line, read back together with everything the build
    /// set.
    ///
    /// The refresh after the build's read-backs takes the router's state as it is, so a network
    /// somebody else deleted or edited since is not a conflict for the enabling. Its line would
    /// re-create a bare enabled group, or enable a network that no longer holds what the build
    /// set; read back, either fails the enabling and goes to the compensation.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidResponse`] when a line cannot be read back.
    pub(super) fn enabling(&self) -> Result<CliChangeRequest> {
        let held = self.build.verify.iter().map(still_held);
        let verify = self.enable.verify.iter().cloned().chain(held).collect();
        verification::complete(CliChangeRequest::new(
            self.enable.commands.clone(),
            verify,
            self.enable.permission,
            json!({"operation": "mws wlan add", "step": "enable", "name": self.id.as_str()}),
        ))
    }
}

/// The build's read-back `check` as the enabling repeats it: the password the build replaced
/// is only required to be stored, since the enabling does not write it.
fn still_held(check: &VerificationSpec) -> VerificationSpec {
    if check.predicate != Some(PresencePredicate::ConfigSecretReplaced) {
        return check.clone();
    }
    let mut stored = VerificationSpec::presence(
        check.path.clone(),
        check.field.clone(),
        PresencePredicate::ConfigSecret,
    );
    stored.expected = check.expected.clone();
    stored
}

/// Refuses the fields a rule names, before anything is sent.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] naming each field.
fn refuse(fields: &[NetworkField]) -> Result<()> {
    if fields.is_empty() {
        return Ok(());
    }
    Err(DomainError::Validation {
        issues: fields
            .iter()
            .map(|field| ValidationIssue::InvalidValue {
                field: field.name().to_owned(),
            })
            .collect(),
    })
}

/// Plans the addition of the network `spec` describes.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when a field breaks a rule, the router already lists
/// a network the id or the name clashes with, the segment is not a bridge the router lists
/// or the catalog refuses a line, [`DomainError::InvalidCliToken`] for a name that is not one
/// safe CLI word, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn plan(router: &RouterCtx, spec: &NetworkSpec) -> Result<NetworkAddPlan> {
    refuse(&spec.invalid_fields())?;
    refuse(&spec.clashes(&read(router).await?))?;
    let id = &spec.id;
    let bound_to_a_bridge = interfaces::read_interfaces(router)
        .await?
        .get(spec.segment.as_str())
        .is_some_and(|interface| interface.kind.as_deref() == Some("Bridge"));
    if !bound_to_a_bridge {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::InvalidValue {
                field: "segment".to_owned(),
            }],
        });
    }
    let line = |request: &str, body: Value, tail: String| -> Result<ValidatedCli> {
        let validated = validate(router, request, &body)?;
        Ok(ValidatedCli::new(
            format!("mws wlan {id}{tail}"),
            validated,
        )?)
    };
    let password = router
        .catalog
        .validate_secret("mws wlan wpa psk", "psk", spec.password.clone())
        .map_err(|issues| DomainError::Validation { issues })?;
    let [group, name, key, security, binding, bands, enable] = [
        line("mws wlan", json!({"id": id.as_str()}), String::new())?,
        line(
            "mws wlan ssid name",
            json!({"name": spec.ssid}),
            format!(" ssid name {}", cli_token::quoted(&spec.ssid)?),
        )?,
        ValidatedCli::from_template(password, &format!("mws wlan {id} wpa psk {{/psk}}"))
            .map_err(|_error| DomainError::InvalidCliToken)?,
        line(
            "mws wlan encryption",
            json!({"encryption": spec.encryption.word()}),
            format!(" encryption {}", spec.encryption.word()),
        )?,
        line(
            "mws wlan bind",
            json!({"interface": spec.segment.as_str()}),
            format!(" bind {}", spec.segment),
        )?,
        line(
            "mws wlan band",
            json!({"band": "all"}),
            " band all".to_owned(),
        )?,
        line("mws wlan enable", json!({}), " enable".to_owned())?,
    ];
    Ok(NetworkAddPlan {
        id: id.clone(),
        build: changes_of(vec![group, name, key, security, binding, bands], id)?,
        enable: changes_of(vec![enable], id)?,
        remove: removal(router, id)?,
    })
}

/// The change of `commands`, the lines of the network `id`.
///
/// Each plain line is read back as the exact line of the running configuration, and the
/// password as stored and different from the one before.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be read back.
fn changes_of(commands: Vec<ValidatedCli>, id: &ObjectName) -> Result<ChangeOp> {
    let (secret, plain): (Vec<_>, Vec<_>) = commands
        .iter()
        .cloned()
        .partition(|command| command.validated().has_secrets());
    let mut checks = verification::complete(CliChangeRequest::new(
        plain,
        Vec::new(),
        Permission::Write,
        json!({}),
    ))?
    .verify;
    checks.extend(
        secret
            .iter()
            .map(|_command| VerificationSpec::replaced(format!("mws wlan {id} wpa psk"))),
    );
    let mut operation = ChangeOp::new(Vec::new(), checks, Risk::Write, Permission::Write, false);
    for command in commands {
        operation.push(command);
    }
    Ok(operation)
}

/// The request of `operation`, one step of adding the network `id`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be read back.
pub(super) fn request(
    operation: &ChangeOp,
    step: &str,
    id: &ObjectName,
) -> Result<CliChangeRequest> {
    verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "mws wlan add", "step": step, "name": id.as_str()}),
    ))
}
