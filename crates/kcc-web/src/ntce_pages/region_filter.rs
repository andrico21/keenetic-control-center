//! What the application filter page shows: the profiles with their rules, and the clients and
//! segments they are assigned to, each with the changes the role may make.

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_domain::{
    DomainError, RouterCtx,
    ntce::{
        self,
        configured::{Configuration, Profile},
        profile::ProfileKind,
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::op::Op;
use crate::{
    page::{Localize as _, Shell},
    page_kit::{context::fragment_shell, gate::Controls, request::with_query},
};

/// One profile of the table.
pub(super) struct ProfileRow {
    /// The profile's name.
    name: String,
    /// Whether it blocks what it names or allows only that, in words.
    kind: String,
    /// The description, empty when none.
    description: String,
    /// The schedule, empty when always.
    schedule: String,
    /// What it names, in words.
    rules: String,
    /// Whether it is on, in words; empty when the router does not report it.
    state: String,
    /// The Edit dialog's address, when the role may change profiles.
    edit: Option<String>,
    /// The removal dialog's address, when the role may remove profiles.
    remove: Option<String>,
}

/// One assignment of a profile.
pub(super) struct AssignmentRow {
    /// The client's MAC address or the segment's interface.
    whom: String,
    /// Whether it is a client or a segment, in words.
    kind: String,
    /// The profile.
    profile: String,
    /// The removal dialog's address, when the role may.
    remove: Option<String>,
}

/// The application filter region.
#[derive(Template)]
#[template(path = "partials/ntce_filter.html")]
pub(crate) struct FilterRegion {
    /// Locale carrier.
    shell: Shell,
    /// The profiles.
    profiles: Vec<ProfileRow>,
    /// The dialog that adds a profile, when the role may.
    add_profile: Option<String>,
    /// The assignments.
    assignments: Vec<AssignmentRow>,
    /// The dialog that assigns a profile to a client, when the role may.
    assign_host: Option<String>,
    /// The dialog that assigns a profile to a segment, when the role may.
    assign_interface: Option<String>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(FilterRegion);
fragment!(FilterRegion);

/// The address of the dialog of `op` on `router`, naming its item by `pairs`.
fn open(router: &str, op: Op, pairs: &[(&str, &str)]) -> String {
    with_query(&format!("/ui/r/{router}/ntce/{}", op.slug()), pairs)
}

/// What a profile names, in words.
fn rules_text(locale: Locale, profile: &Profile) -> String {
    let mut args = FluentArgs::new();
    args.set("applications", profile.applications.len());
    args.set("groups", profile.groups.len());
    tr(locale, keys::WEB_NTCE_RULES_COUNT, Some(&args))
}

/// The kind of a profile in words; the router's own word for one kcc does not know.
fn kind_text(locale: Locale, kind: Option<&str>) -> String {
    match kind.and_then(ProfileKind::from_word) {
        Some(ProfileKind::Deny) => tr(locale, keys::WEB_NTCE_KIND_DENY, None),
        Some(ProfileKind::Permit) => tr(locale, keys::WEB_NTCE_KIND_PERMIT, None),
        Some(_) | None => kind.unwrap_or_default().to_owned(),
    }
}

impl FilterRegion {
    /// Reads the profiles and assignments of the router of `domain` and builds the region for
    /// `router` in `locale`, with the changes `controls` allow.
    ///
    /// # Errors
    ///
    /// Returns the failure to read the configuration.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        (locale, router): (Locale, &str),
        controls: &Controls,
    ) -> Result<Self, DomainError> {
        let held = ntce::read_configuration(domain).await?;
        Ok(Self::from_configuration(locale, router, controls, &held))
    }

    /// The region from the configuration the router answered.
    fn from_configuration(
        locale: Locale,
        router: &str,
        controls: &Controls,
        held: &Configuration,
    ) -> Self {
        let allowed = |name: &str| controls.allows(name);
        let profiles = held
            .profiles
            .iter()
            .map(|row| ProfileRow {
                name: row.name.clone(),
                kind: kind_text(locale, row.kind.as_deref()),
                description: row.description.clone().unwrap_or_default(),
                schedule: row.schedule.clone().unwrap_or_default(),
                rules: rules_text(locale, row),
                state: match row.enabled {
                    Some(true) => tr(locale, keys::COMMON_ENABLED, None),
                    Some(false) | None => String::new(),
                },
                edit: allowed("profile_edit")
                    .then(|| open(router, Op::ProfileEdit, &[("name", row.name.as_str())])),
                remove: allowed("profile_remove")
                    .then(|| open(router, Op::ProfileRemove, &[("name", row.name.as_str())])),
            })
            .collect();
        let hosts = held.assignments.hosts.iter().map(|row| AssignmentRow {
            whom: row.host.clone(),
            kind: tr(locale, keys::WEB_NTCE_ASSIGN_CLIENT, None),
            profile: row.profile.clone(),
            remove: allowed("assign_host").then(|| {
                open(
                    router,
                    Op::AssignHostRemove,
                    &[
                        ("mac", row.host.as_str()),
                        ("profile", row.profile.as_str()),
                    ],
                )
            }),
        });
        let interfaces = held.assignments.interfaces.iter().map(|row| AssignmentRow {
            whom: row.interface.clone(),
            kind: tr(locale, keys::WEB_NTCE_ASSIGN_SEGMENT, None),
            profile: row.profile.clone(),
            remove: allowed("assign_interface").then(|| {
                open(
                    router,
                    Op::AssignInterfaceRemove,
                    &[
                        ("interface", row.interface.as_str()),
                        ("profile", row.profile.as_str()),
                    ],
                )
            }),
        });
        Self {
            shell: fragment_shell(locale),
            profiles,
            add_profile: allowed("profile_add").then(|| open(router, Op::ProfileAdd, &[])),
            assignments: hosts.chain(interfaces).collect(),
            assign_host: allowed("assign_host").then(|| open(router, Op::AssignHost, &[])),
            assign_interface: allowed("assign_interface")
                .then(|| open(router, Op::AssignInterface, &[])),
            oob: false,
        }
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}
