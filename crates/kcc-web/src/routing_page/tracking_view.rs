//! The VRRP tracking panel of the policies page: the tracking objects with what they watch,
//! their state and the VRRP groups they are attached to, and the actions the role may use.

use fluent_bundle::FluentArgs;
use kcc_domain::{
    RouterCtx,
    routing::{
        descriptor::DESCRIPTOR,
        tracking::{
            model::{TrackObject, Tracking, VrrpTrack},
            read::tracking,
        },
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use crate::{
    page_kit::{gate::Controls, request::with_query},
    table::{
        acts::{Act, MenuItem},
        cells::{Cell, Layout, Ordered},
        head::Head,
        piece::Piece,
        view::TableView,
    },
};

/// The class of the tracking table.
const CLASS: &str = "table table--tracking";

/// The tracking panel: its Add action and its table.
pub(crate) struct TrackingPanel {
    /// Adds a tracking object, when the role may.
    add: Option<Act>,
    /// The objects, or why there are none to show.
    table: TableView,
}

impl TrackingPanel {
    /// The Add action.
    pub(crate) const fn add(&self) -> Option<&Act> {
        self.add.as_ref()
    }

    /// The table.
    pub(crate) const fn table(&self) -> &TableView {
        &self.table
    }

    /// The panel of `domain`'s router, or `None` when its firmware has no tracking objects.
    ///
    /// A router that cannot be read shows the panel with that note; it never hides the
    /// policies around it.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        router: &str,
        (controls, locale): (&Controls, Locale),
    ) -> Option<Self> {
        domain
            .catalog
            .lookup("show track object")
            .map(|_command| ())?;
        let allowed = controls
            .clone()
            .with_operations(DESCRIPTOR.write_ops, Some(&domain.catalog));
        let add = allowed.allows("track_ip_routing").then(|| {
            Act::open(
                locale,
                keys::WEB_TRACKING_ADD,
                format!("/ui/r/{router}/routing/tracking/new"),
            )
        });
        let table = match tracking(domain).await {
            Ok(found) => view(router, &found, (&allowed, locale)),
            Err(error) => {
                tracing::warn!(%error, "routing page: tracking unavailable");
                TableView::new(CLASS)
                    .blank("page__text", tr(locale, keys::WEB_KIT_UNREADABLE, None))
            }
        };
        Some(Self { add, table })
    }
}

/// The address of the tracking action `action` with `pairs`.
fn url(router: &str, action: &str, pairs: &[(&str, &str)]) -> String {
    with_query(&format!("/ui/r/{router}/routing/tracking/{action}"), pairs)
}

/// What `object` watches, in `locale`.
fn watches(locale: Locale, object: &TrackObject) -> String {
    let key = match object.kind.keyword() {
        "ip-routing" => keys::WEB_TRACKING_KIND_ROUTING,
        _ => keys::WEB_TRACKING_KIND_LIST,
    };
    let mut args = FluentArgs::new();
    args.set("name", object.kind.target().to_owned());
    tr(locale, key, Some(&args))
}

/// The label of the attachment `row` in `locale`.
fn attached(locale: Locale, row: &VrrpTrack) -> String {
    let mut args = FluentArgs::new();
    args.set("name", row.interface.clone());
    args.set("index", row.group.to_string());
    args.set("value", row.decrement.to_string());
    tr(locale, keys::WEB_TRACKING_ATTACHED_LABEL, Some(&args))
}

/// The attachments cell of the object `id`, row `item`.
fn attachments(
    router: &str,
    (id, item): (&str, usize),
    (found, controls, locale): (&Tracking, &Controls, Locale),
) -> Cell {
    let rows: Vec<&VrrpTrack> = found
        .attachments
        .iter()
        .filter(|row| row.track == id)
        .collect();
    if rows.is_empty() {
        let none = Act::note(tr(locale, keys::WEB_TRACKING_NOT_ATTACHED, None));
        return Cell::acts(Layout::Block, vec![none], String::new());
    }
    let items = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let label = format!("tracking-{item}-attached-{}", index.saturating_add(1));
            let mut acts = Vec::new();
            if controls.allows("vrrp_track") {
                let group = row.group.to_string();
                let href = url(
                    router,
                    "detach",
                    &[("interface", &row.interface), ("group", &group), ("id", id)],
                );
                acts.push(Act::sends(tr(locale, keys::WEB_ROUTING_REMOVE, None), href));
            }
            let piece = Piece::text(attached(locale, row)).attr("id", label.clone());
            (piece, acts, format!("tracking-{item} {label}"))
        })
        .collect();
    Cell::ordered(Ordered::new(
        ("routing-permits", "routing-permits__item"),
        items,
    ))
}

/// The tracking table: one row per object, with the actions `controls` allow.
fn view(router: &str, found: &Tracking, (controls, locale): (&Controls, Locale)) -> TableView {
    if found.objects.is_empty() {
        return TableView::new(CLASS)
            .blank("page__text", tr(locale, keys::WEB_TRACKING_EMPTY, None));
    }
    let editable = controls.allows("track_ip_routing") || controls.allows("vrrp_track");
    let mut view = TableView::new(CLASS)
        .head(Head::plain(tr(locale, keys::WEB_TRACKING_COL_ID, None)))
        .head(Head::plain(tr(
            locale,
            keys::WEB_TRACKING_COL_WATCHES,
            None,
        )))
        .head(Head::plain(tr(locale, keys::WEB_TRACKING_COL_STATE, None)))
        .head(Head::plain(tr(
            locale,
            keys::WEB_TRACKING_COL_ATTACHED,
            None,
        )));
    if editable {
        view = view.head(Head::hidden(tr(locale, keys::WEB_CLIENTS_ACTIONS, None)));
    }
    for (index, object) in found.objects.iter().enumerate() {
        let item = index.saturating_add(1);
        let mut cells = vec![
            Cell::code(object.id.clone())
                .attr("id", format!("tracking-{item}"))
                .head(),
            Cell::text(watches(locale, object)),
            Cell::reported(locale, object.state.clone()),
            attachments(router, (&object.id, item), (found, controls, locale)),
        ];
        if editable {
            let mut entries = Vec::new();
            if controls.allows("vrrp_track") {
                let href = url(router, "attach", &[("id", &object.id)]);
                entries.push(MenuItem::open(
                    tr(locale, keys::WEB_TRACKING_ATTACH, None),
                    href,
                ));
            }
            if controls.allows("track_ip_routing") {
                let href = url(router, "remove", &[("id", &object.id)]);
                entries.push(MenuItem::post(tr(locale, keys::COMMON_DELETE, None), href).danger());
            }
            let label = tr(locale, keys::WEB_CLIENTS_ACTIONS, None);
            let menu = Act::menu(label, format!("tracking-menu-{item}"), entries);
            cells.push(
                Cell::acts(Layout::Block, vec![menu], format!("tracking-{item}"))
                    .class("lan-actions"),
            );
        }
        view = view.row(cells);
    }
    view
}
