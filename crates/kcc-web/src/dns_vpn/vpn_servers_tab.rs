//! The VPN servers tab: the PPTP/L2TP, SSTP and OpenConnect servers, IPsec/IKEv2, the
//! WireGuard server interfaces, and where users get their access.

use kcc_domain::vpn_servers::{ServerConfigStatus, VpnServerStatus, wireguard::PeerRouting};
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use serde_json::Value;

use super::{
    flow::Viewer,
    region::{Panel, Region},
    vpn_forms::Server,
    vpn_read::shown,
    vpn_tabs::state,
};
use crate::{
    page_kit::request::with_query,
    table::{
        acts::Act,
        cells::{Cell, Pill},
    },
};

/// Whether the router service `name` is on.
fn running(status: &VpnServerStatus, name: &str) -> bool {
    status
        .services
        .iter()
        .any(|service| service.name.as_deref() == Some(name) && service.enabled != Some(false))
}

/// The state of a server: not configured when the router lacks its node, else on or off.
fn server_state(locale: Locale, configured: Option<bool>, on: bool) -> Cell {
    if configured == Some(false) {
        not_configured(locale)
    } else {
        state(locale, Some(on))
    }
}

/// The state of a server the router's running configuration lacks.
fn not_configured(locale: Locale) -> Cell {
    Cell::pill(locale, Pill::Off, keys::WEB_VPN_SERVER_NOT_CONFIGURED)
}

/// The Enable or Disable action of the service `service`.
fn toggle(viewer: &Viewer, (service, on): (&str, bool)) -> Act {
    let (label, next) = if on {
        (keys::WEB_VPN_SERVER_DISABLE, "off")
    } else {
        (keys::WEB_VPN_SERVER_ENABLE, "on")
    };
    let fields = vec![
        ("service", service.to_owned()),
        ("enabled", next.to_owned()),
    ];
    Act::post(viewer.locale(), label, (viewer.href("vpn/service"), fields))
}

/// The panel of a server with an address pool (its first address and number of addresses)
/// and DNS servers.
fn server_panel(
    server: Server,
    (config, on): (&ServerConfigStatus, bool),
    viewer: &Viewer,
) -> Panel {
    let locale = viewer.locale();
    let operation = match server {
        Server::Vpn => ("vpn_pool", "vpn_service"),
        Server::Sstp => ("sstp_pool", "sstp_service"),
        Server::OpenConnect => ("openconnect_pool", "openconnect_service"),
    };
    let edit = |form: &str| {
        viewer.allows(operation.0).then(|| {
            viewer.href(&with_query(
                &format!("vpn/form/{form}"),
                &[("server", server.slug())],
            ))
        })
    };
    // The router's `pool-range` is `{begin, size}`: the pool form's own labels name them.
    let pool = config.pool_range.as_ref();
    let panel = Panel::new(locale, &format!("vpn-{}", server.slug()), server.title())
        .state(&server_state(locale, config.configured, on))
        .row(
            (locale, keys::WEB_VPN_SERVER_INTERFACE),
            shown(config.interface.as_ref()),
            None,
        )
        .row(
            (locale, keys::WEB_VPN_POOL_BEGIN),
            shown(pool.and_then(|range| range.get("begin"))),
            edit("pool"),
        )
        .row(
            (locale, keys::WEB_VPN_POOL_SIZE),
            shown(pool.and_then(|range| range.get("size"))),
            edit("pool"),
        )
        .row(
            (locale, keys::WEB_VPN_DNS),
            shown(config.dns_servers.as_ref()),
            edit("dns"),
        );
    if viewer.allows(operation.1) {
        panel.act(toggle(viewer, (server.slug(), on)))
    } else {
        panel
    }
}

/// The most client peers one WireGuard server lists on the page.
const MAX_PEERS_SHOWN: usize = 50;

/// `panel` with the listen port of each WireGuard server and the routing of its client peers,
/// each with the dialog that changes it where the role may.
fn wireguard_rows(mut panel: Panel, status: &VpnServerStatus, viewer: &Viewer) -> Panel {
    let locale = viewer.locale();
    let port_edit = viewer.allows("wireguard_listen_port");
    let routing_edit = viewer.allows("wireguard_peer_routing");
    for server in &status.wireguard_servers {
        let port_dialog = port_edit.then(|| {
            viewer.href(&with_query(
                "vpn/form/wireguard-port",
                &[("server", server.interface.as_str())],
            ))
        });
        panel = panel.row_text(
            format!(
                "{}: {}",
                server.interface,
                tr(locale, keys::WEB_VPN_WIREGUARD_PORT, None)
            ),
            server.listen_port.map(|port| port.to_string()),
            port_dialog,
        );
        for peer in server.peers.iter().take(MAX_PEERS_SHOWN) {
            let routing = tr(
                locale,
                match peer.routing {
                    PeerRouting::AllTraffic => keys::WEB_VPN_ROUTING_ALL,
                    PeerRouting::LocalAndCustom | _ => keys::WEB_VPN_ROUTING_LOCAL,
                },
                None,
            );
            let dialog = routing_edit.then(|| {
                viewer.href(&with_query(
                    "vpn/form/wireguard-routing",
                    &[
                        ("server", server.interface.as_str()),
                        ("peer", peer.public_key.as_str()),
                    ],
                ))
            });
            panel = panel.row_text(
                format!(
                    "{}: {}",
                    server.interface,
                    peer.name.as_deref().unwrap_or(&peer.public_key)
                ),
                Some(routing),
                dialog,
            );
        }
    }
    panel
}

/// The WireGuard servers panel: the bound interfaces, each server's listen port and its client
/// peers' routing.
fn wireguard_panel(status: &VpnServerStatus, viewer: &Viewer) -> Panel {
    let locale = viewer.locale();
    let bound: Vec<String> = status
        .wireguard_interfaces
        .iter()
        .filter_map(|item| shown(Some(item.get("interface").unwrap_or(item))))
        .collect();
    let note = if bound.is_empty() {
        keys::WEB_VPN_WIREGUARD_NONE
    } else {
        keys::WEB_VPN_WIREGUARD_NOTE
    };
    let mut wireguard = Panel::new(locale, "vpn-wireguard", keys::WEB_VPN_SERVER_WIREGUARD)
        .note(tr(locale, note, None))
        .items(bound);
    if status.wireguard_configured == Some(false) {
        wireguard = wireguard.state(&not_configured(locale));
    }
    wireguard_rows(wireguard, status, viewer)
}

/// The servers tab: the PPTP/L2TP, SSTP and OpenConnect servers, IPsec/IKEv2, the
/// WireGuard server interfaces, and how users get access.
pub(crate) fn servers(status: &VpnServerStatus, viewer: &Viewer) -> (Region, Vec<Act>) {
    let locale = viewer.locale();
    let mut region = Region::new(locale);
    for (server, config, name) in [
        (Server::Vpn, &status.vpn, "vpn-server"),
        (Server::Sstp, &status.sstp, "sstp-server"),
        (Server::OpenConnect, &status.openconnect, "oc-server"),
    ] {
        region = region.panel(server_panel(
            server,
            (config, running(status, name)),
            viewer,
        ));
    }
    let on = running(status, "ipsec");
    let edit = viewer
        .allows("ipsec_virtual_ip")
        .then(|| viewer.href("vpn/form/ipsec"));
    let mut ipsec = Panel::new(locale, "vpn-ipsec", keys::WEB_VPN_SERVER_IPSEC)
        .state(&server_state(locale, status.ipsec_configured, on));
    let maps: Vec<(Option<&String>, Option<&Value>)> = if status.ipsec_virtual_ip.is_empty() {
        vec![(None, None)]
    } else {
        status
            .ipsec_virtual_ip
            .iter()
            .map(|(name, value)| (Some(name), Some(value)))
            .collect()
    };
    for (name, virtual_ip) in maps {
        let enabled = virtual_ip.and_then(|ip| ip.get("enable")).map(|value| {
            tr(
                locale,
                if value == &Value::Bool(false) {
                    keys::WEB_VPN_OFF
                } else {
                    keys::WEB_VPN_ON
                },
                None,
            )
        });
        let named = |text: Option<String>| match name {
            Some(map) => text.map(|shown_text| format!("{map}: {shown_text}")),
            None => text,
        };
        let field = |key: &str| shown(virtual_ip.and_then(|ip| ip.get(key)));
        ipsec = ipsec
            .row(
                (locale, keys::WEB_VPN_VIRTUAL_IP),
                named(enabled),
                edit.clone(),
            )
            .row(
                (locale, keys::WEB_VPN_POOL),
                named(field("range")),
                edit.clone(),
            )
            .row(
                (locale, keys::WEB_VPN_DNS),
                named(field("dns-servers")),
                edit.clone(),
            );
    }
    if viewer.allows("ipsec_service") {
        ipsec = ipsec.act(toggle(viewer, ("ipsec", on)));
    }
    if viewer.allows("ike_psk") {
        let href = viewer.href("vpn/server/psk");
        ipsec = ipsec.act(Act::open(locale, keys::WEB_SECRET_SET_PSK, href));
    }
    let wireguard = wireguard_panel(status, viewer);
    let mut access = Panel::new(locale, "vpn-access", keys::WEB_VPN_ACCESS)
        .note(tr(locale, keys::WEB_VPN_ACCESS_NOTE, None))
        .act(Act::link(
            locale,
            keys::WEB_VPN_ACCESS_USERS,
            viewer.href("system/users"),
        ));
    if viewer.allows("password") {
        let href = viewer.href("vpn/server/password");
        access = access.act(Act::open(locale, keys::WEB_SECRET_SET_ACCOUNT, href));
    }
    (
        region.panel(ipsec).panel(wireguard).panel(access),
        Vec::new(),
    )
}
