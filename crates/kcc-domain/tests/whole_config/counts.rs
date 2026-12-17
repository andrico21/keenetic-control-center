//! (C) Table counts: every table read shows as many rows as the configuration (or the
//! router's own runtime answer) has items of its kind.

use core::fmt::Write as _;

use kcc_domain::{
    RouterCtx, clients, dhcp, dns, firewall, interfaces, mesh, nat, policies, router_users,
    routing, schedules, services, storage, traffic_shape, vpn_clients, wan, wifi,
};
use kcc_testkit::capture::replay::Replay;
use serde::Serialize;
use serde_json::Value;

use crate::{
    count_sources::{READS, blank_rows, count, expected},
    outcome,
};

/// The JSON of a read's result, or its value-free failure class.
fn json<T>(result: kcc_domain::Result<T>) -> Result<Value, String>
where
    T: Serialize,
{
    let class = outcome::of(&result);
    let value = result.map_err(|_error| format!("{class:?}"))?;
    serde_json::to_value(value).map_err(|_error| "not serializable".to_owned())
}

/// Runs the read `name` (a registry key) the Web page and the MCP tool of that name use.
pub(crate) async fn read(router: &RouterCtx, name: &str) -> Result<Value, String> {
    let key = name.split('#').next().unwrap_or_default();
    match key.split('/').next().unwrap_or_default() {
        "Dhcp" | "Clients" | "RouterUsers" | "Schedules" | "Services" | "Policies" => {
            read_lan(router, key).await
        }
        "Nat" | "Routing" | "Firewall" | "VpnClients" | "Dns" => read_network(router, key).await,
        _ => read_device(router, key).await,
    }
}

/// The reads of clients, DHCP, users, schedules, services and policies.
async fn read_lan(router: &RouterCtx, key: &str) -> Result<Value, String> {
    match key {
        "RouterUsers/list" => json(router_users::read_users(router).await),
        "Schedules/list" => json(schedules::read_schedules(router).await),
        "Dhcp/static_leases" => json(dhcp::read_static_leases(router).await),
        "Dhcp/pools" => json(dhcp::read_pools(router).await),
        "Dhcp/bindings" => json(dhcp::read_bindings(router).await),
        "Dhcp/neighbours" => json(dhcp::read_neighbours(router).await),
        "Clients/list" => json(clients::read_clients(router).await),
        "Clients/speed_limits" => json(traffic_shape::read_shapes(router).await),
        "Services/list" => json(services::read_services(router).await),
        _ => json(policies::read::policies(router).await),
    }
}

/// The reads of NAT, routing, the firewall, VPN clients and DNS.
async fn read_network(router: &RouterCtx, key: &str) -> Result<Value, String> {
    match key {
        "Nat/forwards" => json(nat::read::running_forwards(router).await),
        "Nat/interfaces" => json(nat::read::interfaces(router).await),
        "Nat/sessions" => json(
            nat::read::sessions_page(router, 0)
                .await
                .map(|page| serde_json::json!({ "total": page.total })),
        ),
        "Routing/ipv4_routes" => json(routing::read::ipv4_table(router).await),
        "Routing/ipv6_routes" => json(routing::read::ipv6_table(router).await),
        "Firewall/access_lists" => json(firewall::read::access_lists(router).await),
        "Firewall/upnp_redirects" => json(firewall::read::upnp_redirects(router).await),
        "Firewall/upnp_pinholes" => json(firewall::upnp_pinhole::read(router).await),
        "Firewall/ipv6_access_lists" => json(
            firewall::ipv6::read::listing(router)
                .await
                .map(|listing| listing.to_value()),
        ),
        "Nat/ipv6_pinholes" => json(nat::pinhole::read::rows(router).await),
        "VpnClients/interfaces" => json(vpn_clients::read_clients(router).await),
        "VpnClients/tunnels" => json(vpn_clients::tunnel::read(router).await),
        _ => json(dns::read_configuration(router).await),
    }
}

/// The reads of interfaces, Wi-Fi, mesh and storage.
async fn read_device(router: &RouterCtx, key: &str) -> Result<Value, String> {
    match key {
        "Interfaces/list" => json(interfaces::read_interfaces(router).await),
        "Wan/connections" => json(wan::read_connections(router).await),
        "Wifi/radios" => json(wifi::read_radios(router).await),
        "Wifi/stations" => json(wifi::read_stations(router).await),
        "Wifi/uplinks" => json(wifi::uplink::read(router).await),
        "Mesh/members" => json(mesh::read_members(router).await),
        "Mesh/associations" => json(mesh::read_associations(router).await),
        "Storage/media" => json(storage::read_media(router).await),
        _ => json(storage::read_usb(router).await),
    }
}

/// The WireGuard peers each WireGuard client shows and the configuration has, by
/// interface id (a firmware id, never a configured name).
pub(crate) fn peers(clients: &Value, rc: &Value) -> Vec<(String, usize, usize)> {
    rc.get("interface")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(name, _)| name.starts_with("Wireguard"))
        .map(|(name, node)| {
            let configured = count(node, "/wireguard/peer");
            let shown = clients
                .as_array()
                .into_iter()
                .flatten()
                .find(|client| client.get("id").and_then(Value::as_str) == Some(name))
                .map_or(0, |client| count(client, "/wireguard/peers"));
            (name.clone(), shown, configured)
        })
        .collect()
}

/// Every count check against the router `router` replaying `replay`: the problems and the
/// value-free report table.
pub(crate) async fn check(
    router: &RouterCtx,
    replay: &Replay,
    source: &str,
) -> (Vec<String>, String) {
    let rc = replay.rc_tree();
    let mut problems = Vec::new();
    let mut text = format!(
        "## Table counts ({source})\n\n| read | shown | configured | blank rows |\n|---|---|---|---|\n"
    );
    for (name, pointer, source_of) in READS {
        let wanted = expected(replay, &rc, *source_of);
        let answer = read(router, name).await;
        let shown = match &answer {
            Ok(value) => count(value, pointer),
            Err(class) => {
                problems.push(format!("{name}: the read failed: {class}"));
                0
            }
        };
        let blank = answer
            .as_ref()
            .map_or(0, |value| blank_rows(value, pointer));
        let _written = writeln!(text, "| {name} | {shown} | {wanted} | {blank} |");
        if blank > 0 {
            problems.push(format!(
                "{name}: {blank} of {shown} rows are blank (every member empty)"
            ));
        }
        if shown != wanted {
            problems.push(format!(
                "{name}: shows {shown} rows, the configuration has {wanted}"
            ));
        }
    }
    if let Ok(clients) = read(router, "VpnClients/interfaces").await {
        for (id, shown, configured) in peers(&clients, &rc) {
            let _written = writeln!(
                text,
                "| vpn_clients.wireguard_peers {id} | {shown} | {configured} | - |"
            );
            if shown != configured {
                problems.push(format!(
                    "vpn_clients.wireguard_peers {id}: shows {shown} peers, the configuration has {configured}"
                ));
            }
        }
    }
    (problems, text)
}
