//! The settings of the mesh as a whole on the mesh page: the backhaul, the conditional
//! broadcast, the automatic updates and the update channel of each member, with the actions
//! the role may take.
//!
//! Switching the backhaul or the conditional broadcast on is a management change (it can cut
//! the Wi-Fi path kcc reaches the router by): the kit asks first and runs it inside the
//! fail-safe timer. Every other action is a plain write, and a removal is class `Write` like
//! its add.

use kcc_domain::{
    components::auto_update::AutoUpdate,
    mesh::{Member, settings::MeshSettings},
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use crate::{
    page_kit::{gate::Controls, request::with_query},
    table::{
        acts::Act,
        cells::{Cell, Layout},
        head::Head,
        piece::Piece,
        view::TableView,
    },
};

/// The table class of every network table.
const CLASS: &str = "table net-table";

/// The message `key` in `locale`.
fn said(locale: Locale, key: MessageKey) -> String {
    tr(locale, key, None)
}

/// The tables of the settings section.
pub(crate) struct SettingsTables {
    /// The settings that are one value of the whole mesh.
    flags: TableView,
    /// The update channel of each member; none without a member.
    members: Option<TableView>,
}

impl SettingsTables {
    /// The mesh-wide settings.
    pub(crate) const fn flags(&self) -> &TableView {
        &self.flags
    }

    /// The members' channels, when the router lists members.
    pub(crate) const fn members(&self) -> Option<&TableView> {
        self.members.as_ref()
    }
}

/// Which controls of the page the role holds: the mesh domain's and the components
/// domain's, whose operations the automatic-update rows run.
pub(crate) struct Gates<'call> {
    /// The mesh domain's operations.
    pub mesh: &'call Controls,
    /// The components domain's operations.
    pub components: &'call Controls,
}

/// The settings `settings` of the router on `router`, as tables with the actions `gates`
/// allow.
pub(crate) fn tables(
    router: &str,
    settings: &MeshSettings,
    members: &[Member],
    (gates, locale): (&Gates<'_>, Locale),
) -> SettingsTables {
    let act = |label: MessageKey, setting: &[(&str, &str)]| {
        Act::sends(
            said(locale, label),
            with_query(&format!("/ui/r/{router}/mesh/setting"), setting),
        )
    };
    let backhaul = if settings.backhaul_shutdown {
        (
            keys::WEB_MESH_BACKHAUL_SHUT,
            keys::WEB_MESH_BACKHAUL_RESTORE,
            "false",
        )
    } else {
        (
            keys::WEB_MESH_BACKHAUL_ACTIVE,
            keys::WEB_MESH_BACKHAUL_SHUTDOWN,
            "true",
        )
    };
    let broadcast = if settings.auto_ap_shutdown {
        (keys::COMMON_ENABLED, keys::WEB_MESH_SWITCH_OFF, "false")
    } else {
        (keys::COMMON_DISABLED, keys::WEB_MESH_SWITCH_ON, "true")
    };
    let updates = if settings.auto_update.enabled {
        (keys::COMMON_ENABLED, keys::WEB_MESH_SWITCH_OFF, "false")
    } else {
        (keys::COMMON_DISABLED, keys::WEB_MESH_SWITCH_ON, "true")
    };
    let mut flags = TableView::new(CLASS)
        .head(Head::plain(said(locale, keys::WEB_MESH_SETTING)))
        .head(Head::plain(said(locale, keys::WEB_MESH_SETTING_VALUE)))
        .head(Head::hidden(said(locale, keys::WEB_ADMIN_ACTIONS)));
    flags = flags.row(row(
        (locale, keys::WEB_MESH_BACKHAUL, "setting-backhaul"),
        Cell::word(locale, backhaul.0),
        gates
            .mesh
            .allows("backhaul_shutdown")
            .then(|| act(backhaul.1, &[("do", "backhaul"), ("on", backhaul.2)]))
            .into_iter()
            .collect(),
    ));
    flags = flags.row(row(
        (locale, keys::WEB_MESH_AUTO_AP, "setting-auto-ap"),
        Cell::word(locale, broadcast.0),
        gates
            .mesh
            .allows("auto_ap_shutdown")
            .then(|| act(broadcast.1, &[("do", "ap"), ("on", broadcast.2)]))
            .into_iter()
            .collect(),
    ));
    flags = flags.row(row(
        (locale, keys::WEB_MESH_AUTO_UPDATE, "setting-update"),
        Cell::word(locale, updates.0),
        gates
            .components
            .allows("auto_update")
            .then(|| act(updates.1, &[("do", "update"), ("on", updates.2)]))
            .into_iter()
            .collect(),
    ));
    flags = update_rows(flags, router, &settings.auto_update, (gates, locale));
    let channels =
        (!members.is_empty()).then(|| member_channels(router, settings, members, (gates, locale)));
    SettingsTables {
        flags,
        members: channels,
    }
}

/// The rows of the update channel and schedule.
fn update_rows(
    flags: TableView,
    router: &str,
    update: &AutoUpdate,
    (gates, locale): (&Gates<'_>, Locale),
) -> TableView {
    let mut table = flags;
    for (label, id, value, none, operation, kind) in [
        (
            keys::WEB_MESH_UPDATE_CHANNEL,
            "setting-channel",
            update.channel.as_deref(),
            keys::WEB_MESH_DEFAULT,
            "auto_update_channel",
            "channel",
        ),
        (
            keys::WEB_MESH_UPDATE_SCHEDULE,
            "setting-schedule",
            update.schedule.as_deref(),
            keys::WEB_MESH_NONE_SET,
            "auto_update_schedule",
            "schedule",
        ),
    ] {
        let mut acts = Vec::new();
        if gates.components.allows(operation) {
            acts.push(Act::opens(
                said(locale, keys::COMMON_EDIT),
                with_query(&format!("/ui/r/{router}/mesh/value"), &[("do", kind)]),
            ));
            if value.is_some() {
                acts.push(
                    Act::sends(
                        said(locale, keys::WEB_MESH_RESET),
                        with_query(&format!("/ui/r/{router}/mesh/remove"), &[("do", kind)]),
                    )
                    .danger(),
                );
            }
        }
        table = table.row(row(
            (locale, label, id),
            value.map_or_else(
                || Cell::word(locale, none).class("muted"),
                |text| Cell::text(text.to_owned()).class("mono"),
            ),
            acts,
        ));
    }
    table
}

/// The table of each member's update channel.
fn member_channels(
    router: &str,
    settings: &MeshSettings,
    members: &[Member],
    (gates, locale): (&Gates<'_>, Locale),
) -> TableView {
    let mut table = TableView::new(CLASS)
        .head(Head::plain(said(locale, keys::WEB_MESH_MEMBER)))
        .head(Head::plain(said(locale, keys::WEB_MESH_UPDATE_CHANNEL)))
        .head(Head::hidden(said(locale, keys::WEB_ADMIN_ACTIONS)));
    for (index, member) in members.iter().enumerate() {
        let Some(id) = member.id.as_deref() else {
            continue;
        };
        let channel = settings
            .member_channels
            .iter()
            .find(|row| row.member == id)
            .and_then(|row| row.channel.as_deref());
        let mut acts = Vec::new();
        if gates.mesh.allows("member_update_channel") {
            acts.push(Act::opens(
                said(locale, keys::COMMON_EDIT),
                with_query(
                    &format!("/ui/r/{router}/mesh/value"),
                    &[("do", "member"), ("name", id)],
                ),
            ));
            if channel.is_some() {
                acts.push(
                    Act::sends(
                        said(locale, keys::WEB_MESH_RESET),
                        with_query(
                            &format!("/ui/r/{router}/mesh/remove"),
                            &[("do", "member"), ("name", id)],
                        ),
                    )
                    .danger(),
                );
            }
        }
        let row_id = format!("member-channel-{}", index.saturating_add(1));
        table = table.row(vec![
            Cell::reported(locale, member.name.clone().or_else(|| Some(id.to_owned())))
                .attr("id", row_id.clone())
                .head(),
            channel.map_or_else(
                || Cell::word(locale, keys::WEB_MESH_DEFAULT).class("muted"),
                |text| Cell::text(text.to_owned()).class("mono"),
            ),
            Cell::acts(Layout::Wrapped("admin-actions"), acts, row_id),
        ]);
    }
    table
}

/// One setting row: its label, its value and its actions.
fn row((locale, label, id): (Locale, MessageKey, &str), value: Cell, acts: Vec<Act>) -> Vec<Cell> {
    vec![
        Cell::of(vec![Piece::text(said(locale, label))])
            .attr("id", id.to_owned())
            .head(),
        value,
        Cell::acts(Layout::Wrapped("admin-actions"), acts, id.to_owned()),
    ]
}
