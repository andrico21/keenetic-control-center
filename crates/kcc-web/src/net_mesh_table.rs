//! The view of the mesh members table, with the member actions the role may run.

use kcc_domain::mesh::Member;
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

/// The mesh `members` on `router` with the member actions `controls` allow.
///
/// The status column shows only when a member reports whether it is online.
pub(crate) fn mesh_view(
    router: &str,
    members: &[Member],
    (controls, locale): (&Controls, Locale),
) -> TableView {
    let mut view = TableView::new(CLASS);
    if members.is_empty() {
        return view.blank("panel__note", said(locale, keys::WEB_MESH_NONE));
    }
    let online = members.iter().any(|member| member.online.is_some());
    let status = online.then_some(keys::WEB_MESH_STATUS);
    for key in [
        keys::WEB_MESH_MEMBER,
        keys::WEB_MESH_MODEL,
        keys::WEB_MESH_MODE,
        keys::WEB_MESH_IP,
        keys::WEB_NETWORK_MAC,
        keys::WEB_MESH_FIRMWARE,
        keys::WEB_MESH_CLIENTS,
        keys::WEB_MESH_INTERNET,
    ]
    .into_iter()
    .chain(status)
    {
        view = view.head(Head::plain(said(locale, key)));
    }
    view = view.head(Head::hidden(said(locale, keys::WEB_ADMIN_ACTIONS)));
    for (index, member) in members.iter().enumerate() {
        let id = format!("member-{}", index.saturating_add(1));
        let internet = member.internet_available.map(|reaches| {
            said(
                locale,
                if reaches {
                    keys::COMMON_YES
                } else {
                    keys::COMMON_NO
                },
            )
        });
        let mut cells = vec![
            Cell::reported(locale, member.name.clone())
                .attr("id", id.clone())
                .head(),
            Cell::reported(locale, member.model.clone()),
            Cell::reported(locale, member.mode.clone()),
            Cell::reported(locale, member.ip.clone()).class("mono"),
            Cell::optional(member.mac.clone()).class("mono"),
            Cell::reported(locale, member.fw.clone()),
            Cell::reported(locale, member.associations.map(|count| count.to_string()))
                .class("numeric"),
            Cell::reported(locale, internet),
        ];
        if online {
            cells.push(online_cell(member.online, locale));
        }
        cells.push(Cell::acts(
            Layout::Wrapped("admin-actions"),
            member_acts(router, member, (controls, locale)),
            id,
        ));
        view = view.row(cells);
    }
    view
}

/// Whether a member is online, unknown when it does not say.
fn online_cell(online: Option<bool>, locale: Locale) -> Cell {
    let (value, key) = match online {
        Some(true) => ("online", keys::WEB_ROUTER_ONLINE),
        Some(false) => ("offline", keys::WEB_ROUTER_OFFLINE),
        None => ("unknown", keys::WEB_ROUTER_UNKNOWN),
    };
    Cell::of(vec![
        Piece::span("status", said(locale, key)).attr("data-status", value.to_owned()),
    ])
}

/// The actions on `member` that `controls` allow; none without a member id.
fn member_acts(router: &str, member: &Member, (controls, locale): (&Controls, Locale)) -> Vec<Act> {
    member.id.as_deref().map_or_else(Vec::new, |name| {
        [
            ("update_check", "check", keys::WEB_MESH_CHECK, false),
            ("update_start", "update", keys::WEB_MESH_UPDATE, false),
            ("member_reboot", "restart", keys::WEB_MESH_RESTART, true),
            ("member_remove", "remove", keys::WEB_MESH_REMOVE, true),
        ]
        .into_iter()
        .filter(|(operation, _, _, _)| controls.allows(operation))
        .map(|(_, action, label, destructive)| {
            let href = with_query(
                &format!("/ui/r/{router}/mesh/action"),
                &[("name", name), ("do", action)],
            );
            let act = Act::sends(said(locale, label), href);
            if destructive { act.danger() } else { act }
        })
        .collect()
    })
}
