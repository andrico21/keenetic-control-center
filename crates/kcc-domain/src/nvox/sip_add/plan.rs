//! The plan of adding and removing a SIP line: the lines of the build, of the enabling and of the
//! removal that undoes the addition.

use core::slice::from_ref;

use kcc_app::{
    permissions::Permission,
    workflow::{PresencePredicate, VerificationSpec},
};
use kcc_catalog::Risk;
use serde_json::json;

use super::LineSpec;
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    ntce::line::around,
    nvox::{
        configured::{self, Configuration},
        line,
        scope::Scope,
        setting::{plain_line, secret::secret_line},
        spec::find,
    },
    verification::config_spec,
};

/// The words every line of a SIP line begins with before its id, and how many name the line.
const FAMILY: &[&str] = &["nvox", "sip"];

/// The identity of a SIP line's own lines: `nvox sip <id>`.
const IDENTITY: usize = 3;

/// What an addition sends: the build, the enabling when it asks for one, and the removal that
/// undoes it.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the plan is private to the line addition; its executor beside it reads the changes"
)]
pub(super) struct Planned {
    /// The lines that build the line, disabled.
    pub(super) build: ChangeOp,
    /// The line that enables it, read back against everything the build set.
    pub(super) enable: Option<ChangeOp>,
    /// The removal of the line.
    pub(super) remove: ChangeOp,
}

/// `whole` with the commands, the read-backs and the risk of `part` after its own.
fn append(whole: &mut ChangeOp, part: ChangeOp) {
    for command in part.commands {
        whole.push(command);
    }
    whole.verify.extend(part.verify);
    whole.risk = whole.risk.max(part.risk);
}

/// The presence of a credential in place of its replacement, so a later change reads back that
/// the credential is still there.
fn held(spec: &VerificationSpec) -> VerificationSpec {
    if spec.predicate == Some(PresencePredicate::ConfigSecretReplaced) {
        let mut present = VerificationSpec::presence(
            Vec::new(),
            spec.field.clone(),
            PresencePredicate::ConfigSecret,
        );
        present.expected = json!(spec.field);
        present
    } else {
        spec.clone()
    }
}

/// The plan of one option line of the new line `id`: the line and its own read-back.
///
/// # Errors
///
/// As [`plain_line`].
fn option(
    router: &RouterCtx,
    (key, head): (&str, &[String]),
    values: &[String],
) -> Result<ChangeOp> {
    let spec = find(key).ok_or(DomainError::InvalidResponse)?;
    let (mut operation, words, _held) = plain_line(router, spec, head, values)?;
    operation.verify.push(config_spec(
        words.iter().map(|word| json!(word)).collect(),
        head.len().saturating_add(spec.words.len()),
        true,
    ));
    Ok(operation)
}

/// Plans the addition of the line `spec` describes.
///
/// # Errors
///
/// Returns [`DomainError::ItemExists`] when the router lists a line of that id in any letter
/// case, [`DomainError::Validation`] for an id or a value the domain or the catalog refuses, and
/// the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn build(router: &RouterCtx, spec: &LineSpec) -> Result<Planned> {
    let id = spec.checked_id()?;
    let held_now: Configuration = configured::read(router).await?;
    if held_now
        .lines
        .iter()
        .any(|row| row.id.eq_ignore_ascii_case(id))
    {
        return Err(DomainError::ItemExists);
    }
    let head = Scope::Sip.head(Some(id));
    let words: Vec<serde_json::Value> = head.iter().map(|word| json!(word)).collect();
    let mut build = line::command(
        router,
        ("nvox sip", &json!({"id": id})),
        format!("nvox sip {id}"),
        false,
    )?;
    build.verify.push(config_spec(words, IDENTITY, true));
    let mut parts = vec![option(router, ("sip.disable", &head), &[])?];
    if let Some(name) = &spec.name {
        parts.push(option(router, ("sip.name", &head), from_ref(name))?);
    }
    parts.push(option(router, ("sip.login", &head), from_ref(&spec.login))?);
    let password = find("sip.password").ok_or(DomainError::InvalidResponse)?;
    parts.push(secret_line(router, password, &head, &spec.password)?.0);
    parts.push(option(
        router,
        ("sip.domain", &head),
        from_ref(&spec.domain),
    )?);
    if let Some(proxy) = &spec.proxy {
        parts.push(option(router, ("sip.proxy", &head), from_ref(proxy))?);
    }
    if let Some(transport) = &spec.transport {
        parts.push(option(
            router,
            ("sip.transport", &head),
            from_ref(transport),
        )?);
    }
    let mut kept = Vec::new();
    for part in parts {
        kept.extend(
            part.verify
                .iter()
                .filter(|check| !is_disable(check))
                .map(held),
        );
        append(&mut build, part);
    }
    let around_build = around(router, build, FAMILY, IDENTITY).await?;
    let enable = if spec.enabled {
        let mut enabling = line::command(
            router,
            ("nvox sip disable", &json!({"no": true})),
            format!("no nvox sip {id} disable"),
            true,
        )?;
        let disable_words: Vec<serde_json::Value> = head
            .iter()
            .map(|word| json!(word))
            .chain([json!("disable")])
            .collect();
        enabling
            .verify
            .push(config_spec(disable_words, IDENTITY + 1, false));
        enabling.verify.extend(kept);
        Some(enabling)
    } else {
        None
    };
    Ok(Planned {
        build: around_build,
        enable,
        remove: removal(router, id).await?,
    })
}

/// Whether `check` is the read-back of the line's `disable`.
fn is_disable(check: &VerificationSpec) -> bool {
    check.predicate == Some(PresencePredicate::ConfigCommand)
        && check.expected.as_array().is_some_and(|words| {
            words.last().and_then(serde_json::Value::as_str) == Some("disable")
        })
}

/// The removal of the line `id`, read back, with the lines beside it.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download; cancellation changes nothing on the router.
async fn removal(router: &RouterCtx, id: &str) -> Result<ChangeOp> {
    let mut operation = line::command(
        router,
        ("nvox sip", &json!({"id": id, "no": true})),
        format!("no nvox sip {id}"),
        true,
    )?;
    let words: Vec<serde_json::Value> = Scope::Sip
        .head(Some(id))
        .iter()
        .map(|word| json!(word))
        .collect();
    operation.verify.push(config_spec(words, IDENTITY, false));
    around(router, operation, FAMILY, IDENTITY).await
}

/// Plans the removal of the line the router lists as `typed`: the line, the verdict and the
/// neighbours use the id of the listed row.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router does not list the line,
/// [`DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: see [`removal`].
pub(in crate::nvox) async fn plan_remove(router: &RouterCtx, typed: &str) -> Result<ChangeOp> {
    let listed = configured::read(router).await?;
    let row = listed
        .item(Scope::Sip, typed)
        .ok_or(DomainError::ItemAbsent)?;
    removal(router, &row.id).await
}

/// Plans the addition as one operation: the lines of the build and of the enabling, at the risk
/// and permission of the addition.
///
/// # Errors
///
/// As [`build`].
// NOT cancel-safe: see [`build`].
pub(in crate::nvox) async fn plan_whole(router: &RouterCtx, spec: &LineSpec) -> Result<ChangeOp> {
    let planned = build(router, spec).await?;
    let mut whole = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        Risk::Write,
        Permission::Write,
        false,
    );
    append(&mut whole, planned.build);
    if let Some(enabling) = planned.enable {
        append(&mut whole, enabling);
    }
    Ok(whole)
}
