//! The plan of adding a profile: its validation, the changes that build and switch it on and
//! the one that removes it again.

use alloc::collections::BTreeSet;

use kcc_app::{permissions::Permission, workflow::CliChangeRequest};
use kcc_catalog::Risk;
use serde_json::json;

use super::{MAX_DESCRIPTION, MAX_RULES, ProfileSpec};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    ntce::{
        browse::{self, Table},
        configured, line, profile,
    },
};

/// The lines of the profiles: `ntce filter profile <name> ...`.
const FAMILY: &[&str] = &["ntce", "filter", "profile"];

/// How many leading words of a profile's line name the profile.
const PROFILE_WORDS: usize = 4;

/// A profile to add, as the changes that make it and the one that removes it.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the plan is private to the profile addition; the executor beside it reads its parts"
)]
pub(super) struct AddPlan {
    /// The kind, description, schedule and rules.
    pub(super) build: ChangeOp,
    /// Switching the profile on, when the addition asks for it.
    pub(super) enable: Option<ChangeOp>,
    /// Removing the profile again.
    pub(super) remove: ChangeOp,
}

impl AddPlan {
    /// The whole addition as one plan, for the risk and permission its caller checks and for
    /// what it shows: the lines of both changes, in the order they are sent.
    pub(super) fn whole(&self) -> ChangeOp {
        let mut whole = ChangeOp::new(
            Vec::new(),
            Vec::new(),
            Risk::Write,
            Permission::Write,
            false,
        );
        for command in self
            .build
            .commands
            .iter()
            .chain(self.enable.iter().flat_map(|enable| &enable.commands))
        {
            whole.push(command.clone());
        }
        whole.verify = self
            .build
            .verify
            .iter()
            .chain(self.enable.iter().flat_map(|enable| &enable.verify))
            .cloned()
            .collect();
        whole
    }

    /// The switching on as a request: its own line, read back together with everything the
    /// build set.
    ///
    /// The refresh after the build's read-backs takes the router's state as it is, so a
    /// profile somebody else deleted or edited since is not a conflict for the second change.
    /// Its line would re-create a bare profile, or switch on one that no longer holds what
    /// the build set; read back, either fails the change and goes to the compensation.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidResponse`] when a line cannot be read back.
    pub(super) fn enabling(&self, build: &CliChangeRequest) -> Result<Option<CliChangeRequest>> {
        self.enable
            .as_ref()
            .map(|enable| {
                let mut request = line::request(enable)?;
                request.verify.extend(build.verify.iter().cloned());
                Ok(request)
            })
            .transpose()
    }
}

/// `rules` once each is one plain word the router's `table` lists, at most [`MAX_RULES`] and
/// none twice. The table is read once, however many rules there are, and not at all for none.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] with an invalid `field` member for too many, a repeated
/// or an unlisted rule, [`DomainError::InvalidCliToken`] for a word that is not one token, and
/// the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request.
async fn rules<'name>(
    router: &RouterCtx,
    table: Table,
    field: &str,
    rules: &'name [String],
) -> Result<Vec<&'name str>> {
    if rules.len() > MAX_RULES || rules.iter().collect::<BTreeSet<_>>().len() != rules.len() {
        return Err(line::invalid(field));
    }
    if rules.is_empty() {
        return Ok(Vec::new());
    }
    let listed = browse::short_names(router, table).await?;
    rules
        .iter()
        .map(|rule| profile::named(&listed, field, rule))
        .collect()
}

/// Plans the addition of the profile `spec` describes.
///
/// # Errors
///
/// As [`super::plan_add`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn build(router: &RouterCtx, spec: &ProfileSpec) -> Result<AddPlan> {
    let word = line::name(&spec.name)?;
    let held = configured::read(router).await?;
    if held
        .profiles
        .iter()
        .any(|row| row.name.eq_ignore_ascii_case(word))
    {
        return Err(DomainError::ItemExists);
    }
    let applications = rules(
        router,
        Table::Applications,
        "application",
        &spec.applications,
    )
    .await?;
    let groups = rules(router, Table::Groups, "group", &spec.groups).await?;
    if let Some(schedule) = &spec.schedule {
        profile::scheduled(router, schedule).await?;
    }
    let prefix = format!("ntce filter profile {word}");
    let mut lines = vec![
        line::one(router, &prefix)?,
        line::one(router, &format!("{prefix} type {}", spec.kind.word()))?,
    ];
    if let Some(text) = &spec.description {
        if text.len() > MAX_DESCRIPTION {
            return Err(line::invalid("description"));
        }
        lines.push(line::bound(
            router,
            "ntce filter profile description",
            &json!({"name": word, "description": text}),
            format!("{prefix} description {}", cli_token::quoted_text(text)?),
        )?);
    }
    if let Some(schedule) = &spec.schedule {
        lines.push(line::one(router, &format!("{prefix} schedule {schedule}"))?);
    }
    for application in applications {
        lines.push(line::one(
            router,
            &format!("{prefix} application {application}"),
        )?);
    }
    for group in groups {
        lines.push(line::one(router, &format!("{prefix} group {group}"))?);
    }
    let mut remaining = lines.into_iter();
    let mut first = remaining.next().ok_or(DomainError::InvalidResponse)?;
    for next in remaining {
        for command in next.commands {
            first.push(command);
        }
    }
    let build = line::around(router, first, FAMILY, PROFILE_WORDS).await?;
    let enable = spec
        .enabled
        .then(|| line::one(router, &format!("{prefix} enable")))
        .transpose()?;
    Ok(AddPlan {
        build,
        enable,
        remove: line::one(router, &format!("no {prefix}"))?,
    })
}
