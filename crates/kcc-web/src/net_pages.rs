//! The network pages of one router and what they share.
//!
//! The pages are the interfaces at `/ui/r/{router}/network`, the internet connections at
//! `/ui/r/{router}/internet`, Wi-Fi at `/ui/r/{router}/wifi` and the mesh at
//! `/ui/r/{router}/mesh`.
//!
//! Interface, connection and member names never appear in a path segment: they travel in
//! the query string (`?name=`) or the form body, are parsed as `ObjectName` at the boundary
//! (`page_kit::request::Params`) and reach the router only inside request bodies.
//!
//! Routes (route table: `Read` and the router scope; every change re-checks the
//! permissions of its operation):
//!
//! - `GET /ui/r/{router}/network`: the interfaces; `GET .../network/detail?name=`: one
//!   interface's drawer; `POST .../network/state`: Enable or Disable;
//!   `GET|POST .../network/{description,security-level}`: their dialogs and changes.
//! - `GET /ui/r/{router}/internet`: the internet connections;
//!   `GET|POST .../internet/{create,address,delete}` and `.../internet/edit/{setting}`:
//!   their dialogs and changes; `GET .../internet/settings?name=`: one connection's
//!   settings; `POST .../internet/{default-route,order}`: PPP's default route and the
//!   priority order.
//! - `GET /ui/r/{router}/wifi`: radios, access points, Wi-Fi networks and devices;
//!   `GET .../wifi/settings?name=`: a radio's or an access point's settings;
//!   `GET|POST .../wifi/edit/{setting}`: their dialogs and changes; `POST .../wifi/toggle`:
//!   an access point's switches; `GET|POST .../wifi/{radio-option,standard}`: a radio's
//!   options; `GET .../wifi/network?name=`: a Wi-Fi network's settings;
//!   `GET|POST .../wifi/{network-option,network-mdid,network-add,network-remove}`,
//!   `GET|POST .../wifi/{uplink-connect,uplink-forget}`, `POST .../wifi/uplink-wps`,
//!   `GET .../wifi/uplink-wps-status` and
//!   `.../wifi/network-ft-key`: its options, mobility domain, addition, removal and 802.11r
//!   key; `GET .../wifi/monitor[?radio=&view=&channel=&attribute=]`: a radio's channels,
//!   channel utilisation and spectrum, read only.
//! - `GET /ui/r/{router}/mesh`: the mesh members; `POST .../mesh/action`: their actions.
//! - Stream `GET /ui/sse/r/{router}/network/traffic?name=`: one interface's traffic.

use axum::{
    Router,
    http::HeaderMap,
    routing::{get, post},
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use crate::{
    WebState,
    authz::CurrentUser,
    clients_pages::TabLink,
    nav::Section,
    net_interface_actions, net_interface_detail, net_interface_edits, net_interface_traffic,
    net_interfaces, net_internet, net_internet_address, net_internet_create, net_internet_delete,
    net_internet_edit, net_internet_host_uniq, net_internet_on_demand, net_internet_order,
    net_internet_settings, net_mesh, net_mesh_log, net_mesh_setting_actions, net_port_link,
    net_wifi, net_wifi_acl, net_wifi_edit, net_wifi_mdid, net_wifi_monitor, net_wifi_network_add,
    net_wifi_network_remove, net_wifi_networks, net_wifi_option, net_wifi_settings,
    net_wifi_standard, net_wifi_uplink_connect, net_wifi_uplink_item, net_wifi_uplinks,
    page_kit::{gate::Controls, request},
    table::rows::TableQuery,
};

/// The routes of the network pages.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/network", get(net_interfaces::page))
        .route(
            "/ui/r/{router}/network/detail",
            get(net_interface_detail::drawer),
        )
        .route(
            "/ui/r/{router}/network/state",
            post(net_interface_actions::state),
        )
        .route(
            "/ui/r/{router}/network/description",
            get(net_interface_edits::description_dialog).post(net_interface_edits::description),
        )
        .route(
            "/ui/r/{router}/network/security-level",
            get(net_interface_edits::security_dialog).post(net_interface_edits::security),
        )
        .route(
            "/ui/r/{router}/network/link/{setting}",
            get(net_port_link::dialog).post(net_port_link::change),
        )
        .merge(internet_routes())
        .merge(wifi_routes())
}

/// The routes of the Wi-Fi and mesh pages.
fn wifi_routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/wifi", get(net_wifi::page))
        .route("/ui/r/{router}/wifi/monitor", get(net_wifi_monitor::page))
        .route(
            "/ui/r/{router}/wifi/settings",
            get(net_wifi_settings::settings),
        )
        .route(
            "/ui/r/{router}/wifi/toggle",
            post(net_wifi_settings::toggle),
        )
        .route(
            "/ui/r/{router}/wifi/edit/{setting}",
            get(net_wifi_edit::field_dialog).post(net_wifi_edit::field),
        )
        .route(
            "/ui/r/{router}/wifi/radio-option",
            get(net_wifi_option::radio_dialog).post(net_wifi_option::radio_change),
        )
        .route(
            "/ui/r/{router}/wifi/standard",
            get(net_wifi_standard::standard_dialog).post(net_wifi_standard::standard),
        )
        .route(
            "/ui/r/{router}/wifi/network",
            get(net_wifi_networks::settings),
        )
        .route(
            "/ui/r/{router}/wifi/network-option",
            get(net_wifi_option::network_dialog).post(net_wifi_option::network_change),
        )
        .route(
            "/ui/r/{router}/wifi/network-mdid",
            get(net_wifi_mdid::dialog_for).post(net_wifi_mdid::change),
        )
        .route(
            "/ui/r/{router}/wifi/network-add",
            get(net_wifi_network_add::add_dialog).post(net_wifi_network_add::add),
        )
        .route(
            "/ui/r/{router}/wifi/network-remove",
            get(net_wifi_network_remove::remove_confirmation).post(net_wifi_network_remove::remove),
        )
        .route(
            "/ui/r/{router}/wifi/uplink-connect",
            get(net_wifi_uplink_connect::connect_dialog).post(net_wifi_uplink_connect::connect),
        )
        .route(
            "/ui/r/{router}/wifi/uplink-forget",
            get(net_wifi_uplink_item::forget_confirmation).post(net_wifi_uplink_item::forget),
        )
        .route(
            "/ui/r/{router}/wifi/uplink-wps",
            post(net_wifi_uplink_item::wps),
        )
        .route(
            "/ui/r/{router}/wifi/uplink-wps-status",
            get(net_wifi_uplinks::wps_status),
        )
        .merge(net_wifi_acl::routes())
        .route("/ui/r/{router}/mesh", get(net_mesh::page))
        .route("/ui/r/{router}/mesh/action", post(net_mesh::action))
        .route("/ui/r/{router}/mesh/log", get(net_mesh_log::page))
        .route(
            "/ui/r/{router}/mesh/setting",
            post(net_mesh_setting_actions::flag),
        )
        .route(
            "/ui/r/{router}/mesh/value",
            get(net_mesh_setting_actions::value_dialog).post(net_mesh_setting_actions::value),
        )
        .route(
            "/ui/r/{router}/mesh/remove",
            post(net_mesh_setting_actions::remove),
        )
}

/// The routes of the internet connections page.
fn internet_routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/internet", get(net_internet::page))
        .route(
            "/ui/r/{router}/internet/create",
            get(net_internet_create::create_dialog).post(net_internet_create::create),
        )
        .route(
            "/ui/r/{router}/internet/settings",
            get(net_internet_settings::settings),
        )
        .route(
            "/ui/r/{router}/internet/address",
            get(net_internet_address::address_dialog).post(net_internet_address::address),
        )
        .route(
            "/ui/r/{router}/internet/edit/{setting}",
            get(net_internet_edit::field_dialog).post(net_internet_edit::field),
        )
        .route(
            "/ui/r/{router}/internet/host-uniq",
            get(net_internet_host_uniq::dialog).post(net_internet_host_uniq::set),
        )
        .route(
            "/ui/r/{router}/internet/on-demand",
            get(net_internet_on_demand::type_dialog).post(net_internet_on_demand::set_type),
        )
        .route(
            "/ui/r/{router}/internet/on-demand-timeout",
            get(net_internet_on_demand::timeout_dialog).post(net_internet_on_demand::set_timeout),
        )
        .route(
            "/ui/r/{router}/internet/default-route",
            post(net_internet_order::default_route),
        )
        .route(
            "/ui/r/{router}/internet/order",
            post(net_internet_order::order),
        )
        .route(
            "/ui/r/{router}/internet/delete",
            get(net_internet_delete::delete_confirmation).post(net_internet_delete::delete),
        )
}

/// The event streams of the network pages, merged outside the request timeout.
pub(crate) fn streams() -> Router<WebState> {
    Router::new().route(
        "/ui/sse/r/{router}/network/traffic",
        get(net_interface_traffic::stream),
    )
}

/// One of the network pages, for their shared tab bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    /// Interfaces.
    Interfaces,
    /// Internet connections.
    Internet,
    /// Wi-Fi radios, access points and stations.
    Wifi,
    /// The wireless access lists of segments and access points.
    WifiAcl,
    /// Mesh members.
    Mesh,
    /// `IntelliQoS` and the traffic monitor.
    Qos,
    /// The application filter.
    AppFilter,
    /// The keyword filter.
    KeywordFilter,
    /// File sharing and media.
    Apps,
    /// Phone station settings.
    Phone,
    /// Phone lines.
    PhoneLines,
    /// Call history.
    PhoneHistory,
}

impl Tab {
    /// Every tab, in bar order.
    const ALL: [Self; 12] = [
        Self::Interfaces,
        Self::Internet,
        Self::Wifi,
        Self::WifiAcl,
        Self::Mesh,
        Self::Qos,
        Self::AppFilter,
        Self::KeywordFilter,
        Self::Apps,
        Self::Phone,
        Self::PhoneLines,
        Self::PhoneHistory,
    ];

    /// The navigation section the page belongs to.
    pub(crate) const fn section(self) -> Section {
        match self {
            Self::Interfaces
            | Self::Internet
            | Self::Qos
            | Self::AppFilter
            | Self::KeywordFilter
            | Self::Apps
            | Self::Phone
            | Self::PhoneLines
            | Self::PhoneHistory => Section::Network,
            Self::Wifi | Self::WifiAcl | Self::Mesh => Section::Wifi,
        }
    }

    /// The page's path segment after the router.
    const fn slug(self) -> &'static str {
        match self {
            Self::Interfaces => "network",
            Self::Internet => "internet",
            Self::Wifi => "wifi",
            Self::WifiAcl => "wifi/acl",
            Self::Mesh => "mesh",
            Self::Qos => "qos",
            Self::AppFilter => "filter/applications",
            Self::KeywordFilter => "filter/keywords",
            Self::Apps => "apps",
            Self::Phone => "phone",
            Self::PhoneLines => "phone/lines",
            Self::PhoneHistory => "phone/history",
        }
    }

    /// The tab's label.
    const fn label(self) -> MessageKey {
        match self {
            Self::Interfaces => keys::DOMAINS_INTERFACES,
            Self::Internet => keys::WEB_INTERNET_LABEL,
            Self::Wifi => keys::DOMAINS_WIFI,
            Self::WifiAcl => keys::WEB_WIFI_ACL_TAB,
            Self::Mesh => keys::WEB_NETWORK_TAB_MESH,
            Self::Qos => keys::WEB_NTCE_QOS_TITLE,
            Self::AppFilter => keys::WEB_NTCE_FILTER_TITLE,
            Self::KeywordFilter => keys::WEB_KEYWORD_TITLE,
            Self::Apps => keys::WEB_APPS_TITLE,
            Self::Phone => keys::WEB_NVOX_STATION_TITLE,
            Self::PhoneLines => keys::WEB_NVOX_LINES_TITLE,
            Self::PhoneHistory => keys::WEB_NVOX_HISTORY_TITLE,
        }
    }
}

/// The tab bar of a network page.
#[derive(Debug, Clone)]
pub(crate) struct Tabs {
    /// Router profile id.
    router: String,
    /// The page shown.
    current: Tab,
}

impl Tabs {
    /// The tab bar of the `current` page of `router`.
    pub(crate) fn new(router: &str, current: Tab) -> Self {
        Self {
            router: router.to_owned(),
            current,
        }
    }

    /// One link per page, the current one marked.
    pub(crate) fn links(&self) -> Vec<TabLink> {
        Tab::ALL
            .into_iter()
            .map(|tab| {
                TabLink::new(
                    format!("/ui/r/{}/{}", self.router, tab.slug()),
                    tab.label(),
                    tab == self.current,
                )
            })
            .collect()
    }
}

/// One request to a network page: who asks about which router, from which page.
#[derive(Clone, Copy)]
pub(crate) struct Call<'call> {
    /// Web services.
    state: &'call WebState,
    /// The signed-in user.
    user: &'call CurrentUser,
    /// Router profile id of the route.
    router: &'call str,
    /// Request headers, for the page the browser shows.
    headers: &'call HeaderMap,
    /// The page whose region a change reads back.
    tab: Tab,
}

impl<'call> Call<'call> {
    /// `user` asks about `router` with `headers`, from the interfaces page.
    pub(crate) const fn new(
        state: &'call WebState,
        user: &'call CurrentUser,
        router: &'call str,
        headers: &'call HeaderMap,
    ) -> Self {
        Self {
            state,
            user,
            router,
            headers,
            tab: Tab::Interfaces,
        }
    }

    /// The same request, from the page of `tab`.
    pub(crate) const fn on(mut self, tab: Tab) -> Self {
        self.tab = tab;
        self
    }

    /// Web services.
    pub(crate) const fn state(self) -> &'call WebState {
        self.state
    }

    /// The signed-in user.
    pub(crate) const fn user(self) -> &'call CurrentUser {
        self.user
    }

    /// Router profile id.
    pub(crate) const fn router(self) -> &'call str {
        self.router
    }

    /// The page whose region a change reads back.
    pub(crate) const fn tab(self) -> Tab {
        self.tab
    }

    /// The table query of the page the browser shows, so a table sent again after a
    /// change keeps its filter, order and page.
    pub(crate) fn shown_query(self) -> TableQuery {
        request::shown_query(self.headers)
    }

    /// Who reads the page, with what the role may change there.
    pub(crate) fn viewer(self, controls: Controls) -> Viewer {
        Viewer {
            router: self.router.to_owned(),
            locale: self.user.locale(),
            controls,
        }
    }
}

/// Who reads a network page: the router, the language and what the role may change.
#[derive(Debug, Clone)]
pub(crate) struct Viewer {
    /// Router profile id.
    router: String,
    /// The reader's locale.
    locale: Locale,
    /// What the role may change.
    controls: Controls,
}

impl Viewer {
    /// The parts, for a region that keeps them.
    pub(crate) fn into_parts(self) -> (String, Locale, Controls) {
        (self.router, self.locale, self.controls)
    }
}
