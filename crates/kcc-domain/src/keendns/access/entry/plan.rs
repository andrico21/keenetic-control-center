//! The plan of adding an entry: its validation, the change that builds it, the one that
//! publishes it and the one that removes it again.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, VerificationSpec},
};
use kcc_catalog::{RawAuthorization, Risk};

use super::EntrySpec;
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    keendns::{
        access::{
            AccessMode, plan,
            plan::{command, own_check, request},
            read, removal, valid,
        },
        change_request, verification,
    },
};

/// An entry to add, as the changes that make it and the one that removes it.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the plan is private to the entry addition; the executor beside it reads its parts"
)]
pub(super) struct AddPlan {
    /// The upstream, the options and, for a password protected entry, the `auth`.
    pub(super) first: CliChangeRequest,
    /// Publishing the entry, when the addition asks for it: its own line, read back with
    /// everything the build set.
    pub(super) second: Option<CliChangeRequest>,
    /// Removing the entry again.
    pub(super) removal: CliChangeRequest,
    /// The lines of both changes, in the order they are sent, and what they are read back as.
    whole: ChangeOp,
}

impl AddPlan {
    /// The whole addition as one plan, for the risk and permission its caller checks and for
    /// what it shows.
    pub(super) fn whole(self) -> ChangeOp {
        self.whole
    }
}

/// Plans the addition of the entry `spec` describes.
///
/// # Errors
///
/// As [`super::plan_entry_add`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn build(router: &RouterCtx, spec: &EntrySpec) -> Result<AddPlan> {
    let name = cli_token::token(&spec.name)?;
    cli_token::validate(&spec.upstream.host)?;
    valid::name(name)?;
    valid::host(&spec.upstream.host)?;
    if spec.upstream.port == 0 {
        return Err(valid::refused("port"));
    }
    let entries = read::entries(router).await?;
    if entries
        .iter()
        .any(|listed| listed.entry.name.eq_ignore_ascii_case(name))
    {
        return Err(DomainError::ItemExists);
    }
    let upstream = spec.upstream.line(name);
    let checked = router
        .catalog
        .validate_cli(&upstream, RawAuthorization::default())
        .map_err(|issues| DomainError::Validation { issues })?;
    if checked.path != "ip http proxy upstream" {
        return Err(DomainError::InvalidCliToken);
    }
    let prefix = format!("ip http proxy {name}");
    let mut lines = vec![prefix.clone(), upstream];
    if spec.ssl_redirect {
        lines.push(format!("{prefix} ssl redirect"));
    }
    if spec.ndns_domain {
        lines.push(format!("{prefix} domain ndns"));
    }
    // Said outright, so the entry is private whatever a new entry starts as, before its `auth`.
    let private = format!("{prefix} security-level private");
    lines.push(private.clone());
    if spec.mode == AccessMode::PasswordProtected {
        lines.push(format!("{prefix} auth"));
    }
    let publish =
        (spec.mode != AccessMode::None).then(|| format!("{prefix} security-level public"));
    let mut checks: Vec<VerificationSpec> = lines
        .iter()
        .filter(|line| !line.contains(" upstream ") && **line != private)
        .map(|line| own_check(line))
        .collect();
    checks.push(verification::upstream(
        name,
        serde_json::json!({
            "proto": spec.upstream.protocol.word(),
            "upstream": spec.upstream.host,
            "port": spec.upstream.port.to_string(),
        }),
    ));
    checks.extend(plan::neighbour_checks(&entries, name));
    let mut whole = ChangeOp::new(
        Vec::new(),
        checks.clone(),
        Risk::Management,
        Permission::Write,
        false,
    );
    let mut first = ChangeOp::new(
        Vec::new(),
        checks.clone(),
        Risk::Management,
        Permission::Write,
        false,
    );
    // The running configuration may leave the default level out: the build's read-back is that
    // the entry is not public.
    first
        .verify
        .push(own_check(&format!("no {prefix} security-level public")));
    for line in &lines {
        let planned = command(router, line)?;
        whole.push(planned.clone());
        first.push(planned);
    }
    let second = publish
        .as_deref()
        .map(|line| {
            let mut verify = checks;
            verify.push(own_check(line));
            let published = request(router, line, verify.clone())?;
            whole.push(command(router, line)?);
            whole.verify.push(own_check(line));
            Ok::<_, DomainError>(published)
        })
        .transpose()?;
    Ok(AddPlan {
        first: change_request(&first)?,
        second,
        removal: change_request(&removal(router, name, &entries)?)?,
        whole,
    })
}
