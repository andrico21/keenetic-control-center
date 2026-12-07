//! A new profile: what it is, and the lines that make it.
//!
//! The router runs every line of a batch whatever an earlier line did, and a profile that
//! has a service starts to update at once. A profile is therefore made one line at a time:
//! every option but the service first, each read back before the next is sent, and the
//! service last, as the line that sets the profile going.

use alloc::vec;

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, PresencePredicate, VerificationSpec},
};
use kcc_catalog::{Risk, ValidationIssue};
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::json;

use super::{
    models::Profile,
    plan::{neighbours, removal},
    read::profiles,
    setting::{Line, Setting, service, set_line},
    values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
};
use crate::{ChangeOp, DomainError, Result, RouterCtx};

/// A profile to create.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProfileSpec {
    /// The profile's name.
    pub name: ProfileName,
    /// The service, by the word of the router's catalog (matched in any letter case).
    pub service: String,
    /// The domain name to keep up to date.
    pub domain: DomainName,
    /// The account name at the service.
    pub username: Option<AccountName>,
    /// The password.
    pub password: Option<SecretString>,
    /// The update URL of a custom service.
    pub url: Option<UpdateUrl>,
    /// Whether the router sends its address in the update request.
    pub send_address: bool,
    /// How often the profile updates.
    pub update_interval: Option<Interval>,
}

impl ProfileSpec {
    /// A profile `name` that keeps `domain` up to date at `service`.
    #[inline]
    #[must_use]
    pub const fn new(name: ProfileName, service: String, domain: DomainName) -> Self {
        Self {
            name,
            service,
            domain,
            username: None,
            password: None,
            url: None,
            send_address: false,
            update_interval: None,
        }
    }

    /// The same profile with an account.
    #[inline]
    #[must_use]
    pub fn with_account(mut self, username: AccountName, password: Option<SecretString>) -> Self {
        self.username = Some(username);
        self.password = password;
        self
    }

    /// The same profile with an update URL.
    #[inline]
    #[must_use]
    pub fn with_url(mut self, url: UpdateUrl) -> Self {
        self.url = Some(url);
        self
    }

    /// The same profile with the router sending its address in the update request.
    #[inline]
    #[must_use]
    pub const fn with_send_address(mut self) -> Self {
        self.send_address = true;
        self
    }

    /// The same profile with an update interval.
    #[inline]
    #[must_use]
    pub const fn with_update_interval(mut self, interval: Interval) -> Self {
        self.update_interval = Some(interval);
        self
    }

    /// Whether `profile` holds nothing but what this spec sets: every option it reports is
    /// the one the spec sets, so a profile the addition has built so far is described and a
    /// profile that somebody else made or changed is not.
    #[must_use]
    pub(super) fn describes(&self, profile: &Profile) -> bool {
        let same = |found: Option<&str>, wanted: Option<&str>| {
            found.is_none_or(|text| Some(text) == wanted)
        };
        same(profile.domain.as_deref(), Some(self.domain.as_str()))
            && same(
                profile.username.as_deref(),
                self.username.as_ref().map(AccountName::as_str),
            )
            && same(
                profile.url.as_deref(),
                self.url.as_ref().map(UpdateUrl::as_str),
            )
            && profile
                .service
                .as_deref()
                .is_none_or(|found| found.eq_ignore_ascii_case(&self.service))
            && (!profile.password_set || self.password.is_some())
            && profile
                .send_address
                .is_none_or(|on| on == self.send_address)
            && profile
                .update_interval
                .is_none_or(|found| Some(found) == self.update_interval)
    }

    /// The options to build with, in the order they are sent: all but the service.
    fn settings(&self) -> Vec<Setting> {
        let mut settings = Vec::new();
        settings.extend(self.url.clone().map(Setting::Url));
        settings.extend(self.username.clone().map(Setting::Username));
        settings.extend(self.password.as_ref().map(|secret| {
            Setting::Password(SecretString::from(secret.expose_secret().to_owned()))
        }));
        settings.extend(self.update_interval.map(Setting::UpdateInterval));
        settings.push(Setting::Domain(self.domain.clone()));
        if self.send_address {
            settings.push(Setting::SendAddress);
        }
        settings
    }
}

/// The lines that make a profile, the profiles beside it and the removal that undoes it.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the steps are private to the profile addition; the executor beside it reads them"
)]
pub(super) struct Steps {
    /// The lines that build the profile, each read back before the next.
    pub(super) build: Vec<Line>,
    /// The line that sets the profile going; it reads back every line of the build too.
    pub(super) activate: Line,
    /// The removal of the profile.
    pub(super) removal: ChangeOp,
    /// The risk of the addition.
    pub(super) risk: Risk,
}

/// The lines that make the profile `spec` describes.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the service is not one of the catalog's, the
/// password breaks the catalog's bounds, or the router lists a profile whose name is the
/// same up to letter case; [`DomainError::InvalidCliToken`] for a value that is not one CLI
/// word; and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
pub(super) async fn steps(router: &RouterCtx, spec: &ProfileSpec) -> Result<Steps> {
    let spelled = service(router, &spec.service)?;
    let name = &spec.name;
    let mut build = Vec::new();
    for setting in spec.settings() {
        build.push(set_line(router, name, &setting)?);
    }
    let mut activate = set_line(router, name, &Setting::Service(spelled))?;
    let others = profiles(router).await?;
    if others
        .iter()
        .any(|profile| profile.name.eq_ignore_ascii_case(name.as_str()))
    {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::InvalidValue {
                field: "name".to_owned(),
            }],
        });
    }
    let mut kept = neighbours(&others);
    let removal = removal(router, name, &others, Risk::Write)?;
    for step in &mut build {
        step.verify.extend(kept.clone());
    }
    let held: Vec<VerificationSpec> = build.iter().flat_map(held).collect();
    activate.verify.extend(held);
    activate.verify.append(&mut kept);
    Ok(Steps {
        build,
        activate,
        removal,
        risk: Risk::Write,
    })
}

/// What a built line must still hold when the profile is set going: its read-back, with the
/// presence of a password in place of its replacement.
fn held(line: &Line) -> Vec<VerificationSpec> {
    line.verify
        .iter()
        .map(|spec| {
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
        })
        .collect()
}

/// A change of one line, as the workflow sends it.
pub(super) fn request(line: &Line, profile: &ProfileName) -> CliChangeRequest {
    CliChangeRequest::new(
        vec![line.command.clone()],
        line.verify.clone(),
        Permission::Write,
        json!({"operation": "dyndns", "profile": profile.as_str()}),
    )
}

/// The removal of the profile `profile`, as the workflow sends it.
pub(super) fn removal_request(operation: &ChangeOp, profile: &ProfileName) -> CliChangeRequest {
    CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "dyndns", "profile": profile.as_str()}),
    )
}

/// The plan of the whole addition: every line, with the risk and permission it needs.
///
/// # Errors
///
/// As [`steps`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
pub(super) async fn whole(router: &RouterCtx, spec: &ProfileSpec) -> Result<ChangeOp> {
    let planned = steps(router, spec).await?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        planned.activate.verify.clone(),
        planned.risk,
        Permission::Write,
        false,
    );
    for line in planned.build.iter().chain([&planned.activate]) {
        operation.push(line.command.clone());
    }
    Ok(operation)
}
