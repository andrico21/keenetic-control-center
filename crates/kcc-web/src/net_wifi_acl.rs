//! The wireless access lists at `/ui/r/{router}/wifi/acl`.
//!
//! One panel for every segment and access point the router lists, with its type (disabled,
//! whitelist or blacklist), the client addresses it holds and the changes the role may make.
//!
//! A client address is a MAC address, which is private: it is shown to the role that may
//! read the router and is never written to a log or an audit entry.

use askama::Template;
use axum::{
    Router,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
    routing::get,
};
use kcc_domain::{
    RouterCtx,
    wifi::{
        self,
        acl::{Acl, AclType},
    },
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    markup::Rendered,
    net_pages::{Tab, Tabs},
    net_wifi_acl_actions, net_wifi_acl_remove,
    page::{Localize as _, Shell},
    page_kit::{
        context::{self, Caller, fragment_shell},
        family::Family,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::{rendered, with_query},
    },
    table::{
        acts::Act,
        cells::{Cell, Layout},
        head::Head,
        piece::Piece,
        view::TableView,
    },
};

/// The page.
#[derive(Template)]
#[template(path = "pages/net_wifi_acl.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The network pages' tab bar.
    tabs: Tabs,
    /// The lists, when the router answered.
    region: Option<Region>,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
}

localized!(Page);

/// The lists; a change sends them again out of band.
#[derive(Template)]
#[template(path = "partials/net_wifi_acl_region.html")]
struct Region {
    /// Locale carrier.
    shell: Shell,
    /// One panel per segment and access point.
    panels: Vec<Panel>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Region);
fragment!(Region);

/// One list.
#[derive(Template)]
#[template(path = "partials/net_wifi_acl_panel.html")]
struct Panel {
    /// Locale carrier.
    shell: Shell,
    /// The element id.
    id: String,
    /// The interface.
    name: String,
    /// What kind of interface it is, localized.
    kind: String,
    /// What the list does, localized.
    mode: String,
    /// Where the type dialog is, when the role may change it.
    mode_href: Option<String>,
    /// Where the Add client dialog is, when the role may add.
    add_href: Option<String>,
    /// Where the Clear dialog is, when the role may clear a list that holds addresses.
    clear_href: Option<String>,
    /// The addresses.
    table: TableView,
}

localized!(Panel);
fragment!(Panel);

impl Panel {
    /// The addresses.
    const fn table(&self) -> &TableView {
        &self.table
    }
}

/// The localized word for what a list does.
const fn mode_key(mode: Option<AclType>) -> MessageKey {
    match mode {
        Some(AclType::None) => keys::WEB_WIFI_ACL_NONE,
        Some(AclType::Permit) => keys::WEB_WIFI_ACL_PERMIT,
        Some(AclType::Deny | _) => keys::WEB_WIFI_ACL_DENY,
        None => keys::WEB_KIT_NOT_REPORTED,
    }
}

/// The panel of `acl`.
fn panel(index: usize, acl: &Acl, controls: &Controls, (router, locale): (&str, Locale)) -> Panel {
    let id = format!("acl-{}", index.saturating_add(1));
    let query = |route: &str| {
        with_query(
            &format!("/ui/r/{router}/wifi/acl/{route}"),
            &[("interface", acl.interface.as_str())],
        )
    };
    let remove = controls.allows("acl_address");
    let mut table =
        TableView::new("table").head(Head::plain(tr(locale, keys::WEB_WIFI_ACL_ADDRESS, None)));
    if remove {
        table = table.head(Head::hidden(tr(locale, keys::WEB_SYSTEM_ACTIONS, None)));
    }
    for (row, address) in acl.addresses.iter().enumerate() {
        let row_id = format!("{id}-{}", row.saturating_add(1));
        let mut cells = vec![
            Cell::of(vec![Piece::span("mono", address.clone())])
                .attr("id", row_id.clone())
                .head(),
        ];
        if remove {
            let href = with_query(
                &format!("/ui/r/{router}/wifi/acl/remove"),
                &[
                    ("interface", acl.interface.as_str()),
                    ("address", address.as_str()),
                ],
            );
            cells.push(Cell::acts(
                Layout::Inline,
                vec![Act::opens(tr(locale, keys::WEB_ROUTING_REMOVE, None), href).danger()],
                row_id,
            ));
        }
        table = table.row(cells);
    }
    Panel {
        shell: fragment_shell(locale),
        id,
        name: acl.interface.clone(),
        kind: tr(
            locale,
            if acl.kind == "Bridge" {
                keys::WEB_WIFI_ACL_SEGMENT
            } else {
                keys::WEB_WIFI_ACL_ACCESS_POINT
            },
            None,
        ),
        mode: tr(locale, mode_key(acl.mode), None),
        mode_href: controls.allows("acl_type").then(|| query("type")),
        add_href: controls.allows("acl_address").then(|| query("add")),
        clear_href: (controls.allows("acl_clear") && !acl.addresses.is_empty())
            .then(|| query("clear")),
        table,
    }
}

/// The lists of the router of `domain`, as panels.
///
/// # Errors
///
/// Returns the message to show when the router did not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn read(
    domain: &RouterCtx,
    (user, router): (&CurrentUser, &str),
) -> Result<Region, ReadProblem> {
    let lists = wifi::acl::read(domain).await.map_err(|error| {
        tracing::warn!(%error, "wireless access lists could not be read");
        domain_problem(&error)
    })?;
    let controls = Controls::new(user.role(), router)
        .with_operations(wifi::DESCRIPTOR.write_ops, Some(&domain.catalog));
    let locale = user.locale();
    Ok(Region {
        shell: fragment_shell(locale),
        panels: lists
            .iter()
            .enumerate()
            .map(|(index, acl)| panel(index, acl, &controls, (router, locale)))
            .collect(),
        oob: false,
    })
}

/// The lists read again through `domain` after a change, out of band.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn refreshed(
    domain: &RouterCtx,
    (user, router): (&CurrentUser, &str),
) -> Option<Rendered> {
    let region = read(domain, (user, router)).await.ok()?;
    rendered(&Region {
        oob: true,
        ..region
    })
}

/// The routes of the wireless access lists page and its changes.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/wifi/acl", get(page))
        .route(
            "/ui/r/{router}/wifi/acl/type",
            get(net_wifi_acl_actions::type_dialog).post(net_wifi_acl_actions::set_type),
        )
        .route(
            "/ui/r/{router}/wifi/acl/add",
            get(net_wifi_acl_actions::add_dialog).post(net_wifi_acl_actions::add),
        )
        .route(
            "/ui/r/{router}/wifi/acl/remove",
            get(net_wifi_acl_remove::remove_dialog).post(net_wifi_acl_remove::remove),
        )
        .route(
            "/ui/r/{router}/wifi/acl/clear",
            get(net_wifi_acl_remove::clear_dialog).post(net_wifi_acl_remove::clear),
        )
}

/// `GET /ui/r/{router}/wifi/acl`: the lists and the controls the role may use.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let shell = Caller::new(&headers, &current, &user)
        .shell(&state, Tab::WifiAcl.section(), Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let mut page = Page {
        shell,
        tabs: Tabs::new(&router, Tab::WifiAcl),
        router: router.clone(),
        region: None,
        problem: None,
    };
    match target.context(&state).await {
        Ok((_, domain)) => match read(&domain, (&user, &router)).await {
            Ok(region) => page.region = Some(region),
            Err(problem) => page.problem = Some(problem),
        },
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}
