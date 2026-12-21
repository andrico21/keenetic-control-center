//! What the keyword filter page shows.
//!
//! The profiles with their keyword group, the clients and segments they are assigned to, and the
//! keyword groups the router lists, each with the changes the role may make. A router without
//! the component shows a notice and offers nothing.

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_domain::{
    DomainError, RouterCtx,
    ntce::keyword::{self, configured::Configuration},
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
    /// The description, empty when none.
    description: String,
    /// The keyword group it blocks, empty when none.
    group: String,
    /// The schedule, empty when always.
    schedule: String,
    /// Whether it is on, in words.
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

/// One keyword group of the router.
pub(super) struct GroupRow {
    /// The group's name.
    name: String,
    /// How many keywords it holds, in words.
    keywords: String,
}

/// The keyword filter region.
#[derive(Template)]
#[template(path = "partials/keyword_filter.html")]
pub(crate) struct KeywordRegion {
    /// Locale carrier.
    shell: Shell,
    /// Whether the router has the keyword filter component.
    installed: bool,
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
    /// The keyword groups.
    groups: Vec<GroupRow>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(KeywordRegion);
fragment!(KeywordRegion);

/// The address of the dialog of `op` on `router`, naming its item by `pairs`.
fn open(router: &str, op: Op, pairs: &[(&str, &str)]) -> String {
    with_query(
        &format!("/ui/r/{router}/filter/keywords/{}", op.slug()),
        pairs,
    )
}

impl KeywordRegion {
    /// Reads the keyword filter of the router of `domain` and builds the region for `router` in
    /// `locale`, with the changes `controls` allow.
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
        let held = keyword::read_configuration(domain).await?;
        Ok(Self::from_configuration(locale, router, controls, &held))
    }

    /// The region from the configuration the router answered.
    fn from_configuration(
        locale: Locale,
        router: &str,
        controls: &Controls,
        held: &Configuration,
    ) -> Self {
        let allowed = |name: &str| held.installed && controls.allows(name);
        let profiles = held
            .profiles
            .iter()
            .map(|row| ProfileRow {
                name: row.name.clone(),
                description: row.description.clone().unwrap_or_default(),
                group: row.object_group.clone().unwrap_or_default(),
                schedule: row.schedule.clone().unwrap_or_default(),
                state: tr(
                    locale,
                    if row.enabled {
                        keys::COMMON_ENABLED
                    } else {
                        keys::COMMON_DISABLED
                    },
                    None,
                ),
                edit: allowed("keyword_profile_edit")
                    .then(|| open(router, Op::Edit, &[("name", row.name.as_str())])),
                remove: allowed("keyword_profile_remove")
                    .then(|| open(router, Op::Remove, &[("name", row.name.as_str())])),
            })
            .collect();
        let hosts = held.assignments.hosts.iter().map(|row| AssignmentRow {
            whom: row.host.clone(),
            kind: tr(locale, keys::WEB_NTCE_ASSIGN_CLIENT, None),
            profile: row.profile.clone(),
            remove: allowed("keyword_assign_host").then(|| {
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
            remove: allowed("keyword_assign_interface").then(|| {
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
        let groups = held
            .groups
            .iter()
            .map(|row| {
                let mut args = FluentArgs::new();
                args.set("count", row.include.len());
                GroupRow {
                    name: row.name.clone(),
                    keywords: tr(locale, keys::WEB_KEYWORD_GROUP_COUNT, Some(&args)),
                }
            })
            .collect();
        Self {
            shell: fragment_shell(locale),
            installed: held.installed,
            profiles,
            add_profile: allowed("keyword_profile_add").then(|| open(router, Op::Add, &[])),
            assignments: hosts.chain(interfaces).collect(),
            assign_host: allowed("keyword_assign_host").then(|| open(router, Op::AssignHost, &[])),
            assign_interface: allowed("keyword_assign_interface")
                .then(|| open(router, Op::AssignInterface, &[])),
            groups,
            oob: false,
        }
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}
