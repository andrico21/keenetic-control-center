//! The plan of adding a profile: its validation, the changes that build and switch it on and
//! the one that removes it again.

use kcc_app::{permissions::Permission, workflow::CliChangeRequest};
use kcc_catalog::Risk;
use serde_json::json;

use super::ProfileSpec;
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    ntce::{
        keyword::{
            installed,
            profile::{self, FAMILY, PROFILE_WORDS},
            request,
        },
        line, profile as application,
    },
};

/// A profile to add, as the changes that make it and the one that removes it.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the plan is private to the profile addition; the executor beside it reads its parts"
)]
pub(super) struct AddPlan {
    /// The description, keyword group and schedule.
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
                let mut request = request(enable)?;
                request.verify.extend(build.verify.iter().cloned());
                Ok(request)
            })
            .transpose()
    }
}

/// Plans the addition of the profile `spec` describes.
///
/// # Errors
///
/// As [`super::super::plan_add`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn build(router: &RouterCtx, spec: &ProfileSpec) -> Result<AddPlan> {
    let word = line::name(&spec.name)?;
    let held = installed(router).await?;
    if held
        .profiles
        .iter()
        .any(|row| row.name.eq_ignore_ascii_case(word))
    {
        return Err(DomainError::ItemExists);
    }
    let group = spec
        .object_group
        .as_deref()
        .map(|name| profile::group(&held, name))
        .transpose()?;
    if let Some(schedule) = &spec.schedule {
        application::scheduled(router, schedule).await?;
    }
    let prefix = format!("ip hotspot filter profile {word}");
    let mut lines = vec![line::one(router, &prefix)?];
    if let Some(text) = &spec.description {
        lines.push(line::bound(
            router,
            "ip hotspot filter profile description",
            &json!({"name": word, "description": text}),
            format!("{prefix} description {}", profile::description(text)?),
        )?);
    }
    if let Some(name) = group {
        lines.push(line::one(router, &format!("{prefix} object-group {name}"))?);
    }
    if let Some(schedule) = &spec.schedule {
        lines.push(line::one(router, &format!("{prefix} schedule {schedule}"))?);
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
