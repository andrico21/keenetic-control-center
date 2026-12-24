//! One ignored test per kcc read; filter by name (`live_clients`, `live_dhcp_`, ...).

use core::time::Duration;

use kcc_domain::{
    RouterCtx, clients, components, dhcp, dns, entware, firewall, keendns, logging, mesh, nat,
    policies, router_users, routing, schedules, services, storage, system, vpn_clients::tunnel,
    vpn_servers, wifi,
};
use kcc_rci::{RciBody, RciPath};
use kcc_telemetry::logs::parser::parse_records_now;
use kcc_testkit::capture::replay::Replay;
use serde_json::{Value, json};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::{
    capture::{self, TestResult},
    decodes,
};

/// Lines the log read asks for, as the Web log page's poller does.
const LOG_LINES: u32 = 200;

/// Longest replay of the diagnostics ping.
const PING_BOUND: Duration = Duration::from_secs(30);

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_clients() -> TestResult {
    decodes(async |router: &RouterCtx| clients::read_clients(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dhcp_bindings() -> TestResult {
    decodes(async |router: &RouterCtx| dhcp::read_bindings(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dhcp_neighbours() -> TestResult {
    decodes(async |router: &RouterCtx| dhcp::read_neighbours(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dhcp_static_leases() -> TestResult {
    decodes(async |router: &RouterCtx| dhcp::read_static_leases(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dhcp_pools() -> TestResult {
    decodes(async |router: &RouterCtx| dhcp::read_pools(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wifi_access_points() -> TestResult {
    decodes(async |router: &RouterCtx| wifi::read_access_points(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wifi_radios() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let radios = wifi::read_radios(router)
            .await
            .map_err(|error| error.to_string())?;
        // Todo 23 D23r-2: the capture configures a country code on both radios.
        let shown = serde_json::to_value(&radios).map_err(|error| error.to_string())?;
        let coded = shown
            .as_object()
            .into_iter()
            .flat_map(|entries| entries.values())
            .filter(|radio| radio.get("country-code").is_some_and(Value::is_string))
            .count();
        if (radios.len(), coded) == (2, 2) {
            Ok(radios)
        } else {
            Err(format!(
                "radios, radios with a country code: {}, {coded}",
                radios.len()
            ))
        }
    })
    .await
}

/// Todo 44: the capture's `show rc mws` groups decode as Wi-Fi networks, and the options of
/// its radios (`show rc interface`) reach the radios.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wifi_networks_and_radio_options() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let networks = wifi::networks::read(router)
            .await
            .map_err(|error| error.to_string())?;
        let radios = wifi::read_radios(router)
            .await
            .map_err(|error| error.to_string())?;
        let named = radios
            .values()
            .filter(|radio| !radio.options.switches.is_empty())
            .count();
        if networks.is_empty() || named == 0 {
            return Err(format!(
                "networks, radios naming an option: {}, {named}",
                networks.len()
            ));
        }
        Ok(networks)
    })
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wifi_stations() -> TestResult {
    decodes(async |router: &RouterCtx| wifi::read_stations(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_mesh_members() -> TestResult {
    decodes(async |router: &RouterCtx| mesh::read_members(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_mesh_associations() -> TestResult {
    decodes(async |router: &RouterCtx| mesh::read_associations(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_routing_ipv4() -> TestResult {
    decodes(async |router: &RouterCtx| routing::read::ipv4_table(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_routing_ipv6() -> TestResult {
    decodes(async |router: &RouterCtx| routing::read::ipv6_table(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_routing_ipv4_configured() -> TestResult {
    decodes(async |router: &RouterCtx| routing::read::ipv4_configured(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_routing_ipv6_configured() -> TestResult {
    decodes(async |router: &RouterCtx| routing::read::ipv6_configured(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_nat_forwards() -> TestResult {
    decodes(async |router: &RouterCtx| nat::read::running_forwards(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_nat_interfaces() -> TestResult {
    decodes(async |router: &RouterCtx| nat::read::interfaces(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_routing_policies() -> TestResult {
    decodes(async |router: &RouterCtx| policies::read::policies(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_nat_sessions() -> TestResult {
    decodes(async |router: &RouterCtx| nat::read::sessions_page(router, 0).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_firewall_upnp() -> TestResult {
    decodes(async |router: &RouterCtx| firewall::read::upnp_redirects(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_firewall_upnp_pinholes() -> TestResult {
    decodes(async |router: &RouterCtx| firewall::upnp_pinhole::read(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_firewall_ipv6_lists() -> TestResult {
    decodes(async |router: &RouterCtx| firewall::ipv6::read::listing(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_nat_ipv6_pinholes() -> TestResult {
    decodes(async |router: &RouterCtx| nat::pinhole::read::rows(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_storage_media() -> TestResult {
    decodes(async |router: &RouterCtx| storage::read_media(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_storage_usb() -> TestResult {
    decodes(async |router: &RouterCtx| storage::read_usb(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_system_schedules() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let rows = schedules::read_schedules(router)
            .await
            .map_err(|error| error.to_string())?;
        // Todo 23 D23r-3: the capture's one schedule has a description in its configuration.
        let described = rows.iter().filter(|row| row.description.is_some()).count();
        if (rows.len(), described) == (1, 1) {
            Ok(rows)
        } else {
            Err(format!(
                "schedules, schedules with a description: {}, {described}",
                rows.len()
            ))
        }
    })
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_system_keendns() -> TestResult {
    decodes(async |router: &RouterCtx| keendns::read_status(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_system_users() -> TestResult {
    decodes(async |router: &RouterCtx| router_users::read_users(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_system_services() -> TestResult {
    decodes(async |router: &RouterCtx| services::read_services(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_system_version() -> TestResult {
    decodes(async |router: &RouterCtx| system::read_version(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_components_list() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let listed = components::read_components(router)
            .await
            .map_err(|error| error.to_string())?;
        let installed = listed
            .iter()
            .filter(|component| component.installed == Some(true))
            .count();
        let versioned = listed
            .iter()
            .filter(|component| component.installed == Some(true) && component.version.is_some())
            .count();
        let named = listed.iter().all(|component| component.name.is_some());
        tracing::info!(rows = listed.len(), installed, "components listed");
        // Counts only: the captured router lists installed and available components, each
        // installed one with its version.
        if named && installed > 0 && installed < listed.len() && versioned == installed {
            Ok(listed)
        } else {
            Err(format!(
                "components: {} rows, {installed} installed, {versioned} with a version, all named: {named}",
                listed.len()
            ))
        }
    })
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_components_pending() -> TestResult {
    decodes(async |router: &RouterCtx| components::read_pending(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_entware_status() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let status = entware::read_status(router)
            .await
            .map_err(|error| error.to_string())?;
        // The capture refused `show rc opkg` (no opkg settings): the defaults.
        if status.settings == entware::models::EntwareSettings::default() {
            Ok(status)
        } else {
            Err("the refused opkg node did not read as the default settings".to_owned())
        }
    })
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_log() -> TestResult {
    decodes(async |router: &RouterCtx| logging::read_log(router, LOG_LINES).await).await
}

/// Todo 21: every record of the captured one-shot log parses, and each names its process.
/// Only counts leave the test.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_log_records_parse() -> TestResult {
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let text = logging::read_log(router, LOG_LINES).await?;
        let parsed = parse_records_now("capture", &serde_json::from_str::<Value>(&text)?)?;
        let total = parsed.entries.len();
        let records: Vec<_> = parsed
            .entries
            .iter()
            .filter_map(|(_id, record)| record.as_ref())
            .collect();
        let parsed_count = records.len();
        let with_process = records
            .iter()
            .filter(|record| record.process.as_deref().is_some_and(|name| !name.is_empty()))
            .count();
        tracing::info!(total, parsed = parsed_count, with_process, "captured log records");
        if total == 0 || parsed_count != total || with_process != total {
            return Err(format!(
                "captured log records: total={total} parsed={parsed_count} with_process={with_process}"
            )
            .into());
        }
        Ok(total)
    })
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_vpn_servers() -> TestResult {
    let Some(directory) = capture::directory()? else {
        return Ok(());
    };
    // A node the router refused is a server it lacks: the capture holds only the others.
    let replay = Replay::load(&directory)?;
    let expected = [
        "vpn-server",
        "sstp-server",
        "oc-server",
        "wireguard-server",
        "crypto",
    ]
    .map(|node| Some(replay.json(&format!("show-rc-{node}")).is_some()));
    decodes(async |router: &RouterCtx| {
        let status = vpn_servers::read_servers(router)
            .await
            .map_err(|error| error.to_string())?;
        let flags = [
            status.vpn.configured,
            status.sstp.configured,
            status.openconnect.configured,
            status.wireguard_configured,
            status.ipsec_configured,
        ];
        if flags == expected {
            Ok(status)
        } else {
            Err(format!(
                "VPN server nodes configured (vpn, sstp, oc, wireguard, ipsec): {flags:?}"
            ))
        }
    })
    .await
}

/// Todo 25: the configured `dns-proxy` node replays from `rci-root` and its DNS-over-TLS
/// upstreams are object rows with an `address`, the shape the read-backs read.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dns_configuration() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let configuration = dns::read_configuration(router)
            .await
            .map_err(|error| error.to_string())?;
        let rows = configuration
            .dns_proxy
            .as_ref()
            .and_then(|proxy| proxy.pointer("/tls/upstream"))
            .and_then(Value::as_array)
            .map_or_default(|found| {
                found
                    .iter()
                    .filter(|row| row.get("address").is_some_and(Value::is_string))
                    .count()
            });
        tracing::info!(rows, "configured DNS-over-TLS upstream rows");
        if rows > 0 {
            Ok(configuration)
        } else {
            Err("no configured DNS-over-TLS upstream row with an address".to_owned())
        }
    })
    .await
}

/// Starts `tools ping` and reads every captured chunk; returns the `message` strings of all
/// chunks.
async fn ping(router: &RouterCtx) -> TestResult<Vec<String>> {
    let path = RciPath::from_segments(["tools", "ping"])?;
    let handle = router
        .client
        .start(path, &json!({"host": "192.0.2.1", "count": 2_u8}))
        .await?
        .with_poll_interval(Duration::from_millis(1));
    let mut written = Vec::new();
    let collect = |chunk: &RciBody| {
        if let RciBody::Json(response) = chunk {
            written.extend(
                response
                    .value
                    .get("message")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned),
            );
        }
    };
    drop(
        timeout(
            PING_BOUND,
            handle.poll_each(&CancellationToken::new(), collect),
        )
        .await??,
    );
    Ok(written)
}

/// Todo 28: the captured ping continues in the session; every chunk is read and at least
/// one output line arrives.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_diagnostics_ping() -> TestResult {
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let written = ping(router).await?;
        if written.is_empty() {
            return Err("the captured ping wrote no output line".into());
        }
        Ok(written.len())
    })
    .await
}

/// The capture's `show interface` and `show rc interface` decode as tunnel connections: the
/// read lists the WireGuard and OpenVPN rows the capture has and does not fail on any row of the
/// other interfaces.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_tunnels() -> TestResult {
    decodes(async |router: &RouterCtx| {
        tunnel::read(router)
            .await
            .map_err(|error| error.to_string())
    })
    .await
}

/// The capture's `show interface` and `show rc interface` decode as Wi-Fi uplink stations, and
/// the router lists at least one.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wifi_uplinks() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let rows = wifi::uplink::read(router)
            .await
            .map_err(|error| error.to_string())?;
        if rows.is_empty() {
            return Err("the capture lists no station".to_owned());
        }
        Ok(rows)
    })
    .await
}
