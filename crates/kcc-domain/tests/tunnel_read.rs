//! Reading the tunnel connections: every kind, the type in any letter case, and a server or far
//! end that the interface reads never show.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;
#[path = "tunnel_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod tunnel_support;

use kcc_domain::{
    interfaces,
    vpn_clients::{
        self,
        tunnel::{self, TunnelKind},
    },
};
use kcc_testkit::model::{Firmware, Model};
use serde_json::json;

use crate::{
    support::{Fixture, PROFILES, TestResult},
    tunnel_support::{far_end, server},
};

/// A router with a PPP connection, an OpenVPN connection and a router's other interfaces reads
/// the connections in name order, each with its kind.
#[tokio::test]
async fn the_connections_read_in_name_order_with_their_kind() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "interface SSTP2",
            "interface PPTP10",
            "interface PPTP9 up",
            "interface OpenVPN0",
            "interface L2TP0 authentication identity user-5",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }

        let rows = tunnel::read(fixture.context()).await?;
        fixture.shutdown().await?;

        let seen = rows
            .iter()
            .map(|row| (row.id.as_str(), row.kind, row.up))
            .collect::<Vec<_>>();
        assert_eq!(
            seen,
            [
                ("L2TP0", TunnelKind::L2tp, false),
                ("OpenVPN0", TunnelKind::OpenVpn, false),
                ("PPTP10", TunnelKind::Pptp, false),
                ("PPTP9", TunnelKind::Pptp, true),
                ("SSTP2", TunnelKind::Sstp, false),
            ],
            "{firmware:?}"
        );
        assert_eq!(
            rows.first().and_then(|row| row.login.as_deref()),
            Some("user-5")
        );
    }
    Ok(())
}

/// The type is read in any letter case, and a router that keeps no configuration node of
/// interfaces still lists the connections it reports.
#[tokio::test]
async fn the_type_is_read_in_any_letter_case() -> TestResult {
    let shown = json!({
        "Bridge0": {"id": "Bridge0", "type": "Bridge"},
        "Vpn1": {"id": "Vpn1", "type": "pptp"},
        "Vpn2": {"id": "Vpn2", "type": "L2TP"},
        "Vpn3": {"id": "Vpn3", "type": "OpenVPN"},
        "Vpn4": {"id": "Vpn4", "type": "ip6in4"},
        "Vpn5": {"id": "Vpn5", "type": "EoIP"}
    });
    let fixture = Fixture::spawn_with_show(Firmware::V5_1, [("interface", shown)]).await?;
    let rows = tunnel::read(fixture.context()).await?;
    fixture.shutdown().await?;
    let kinds = rows.iter().map(|row| row.kind).collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [
            TunnelKind::Pptp,
            TunnelKind::L2tp,
            TunnelKind::OpenVpn,
            TunnelKind::Ipv6In4,
            TunnelKind::Eoip
        ]
    );
    Ok(())
}

/// The server and the far end are shown as set, and the generic interface reads that the Web,
/// the command line and the tools share mask them.
#[tokio::test]
async fn a_server_and_a_far_end_are_set_for_the_model_and_masked_for_the_interface_reads()
-> TestResult {
    let fixture = Fixture::spawn_model(Model::Kn1010).await?;
    for line in [
        format!("interface PPTP0 peer {}", server()),
        format!("interface Gre0 tunnel destination {}", far_end()),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }

    let rows = tunnel::read(fixture.context()).await?;
    let listed = interfaces::read_interfaces(fixture.context()).await?;
    let one = interfaces::read_interface(fixture.context(), &"PPTP0".parse()?).await?;
    fixture.shutdown().await?;

    assert_eq!(
        rows.iter().filter(|row| row.peer_set).count(),
        2,
        "{rows:?}"
    );
    for text in [
        format!("{listed:?}"),
        serde_json::to_string(&listed)?,
        format!("{one:?}"),
        serde_json::to_string(&rows)?,
    ] {
        assert!(!text.contains(&server()), "{text}");
        assert!(!text.contains(&far_end()), "{text}");
    }
    Ok(())
}

/// The VPN client read the Web, the command line and the tools share reports a PPP server as
/// set, never by name.
#[tokio::test]
async fn the_vpn_client_read_reports_a_ppp_server_as_set_and_never_by_name() -> TestResult {
    let fixture = Fixture::spawn_model(Model::Kn1010).await?;
    let line = format!("interface PPTP0 peer {}", server());
    assert!(fixture.handle().configure(&line), "{line}");

    let clients = vpn_clients::read_clients(fixture.context()).await?;
    fixture.shutdown().await?;

    let text = serde_json::to_string(&clients)?;
    assert!(!text.contains(&server()), "{text}");
    assert!(
        clients
            .iter()
            .filter_map(|client| client.pptp.as_ref())
            .any(|pptp| pptp.peer_set == Some(true)),
        "{text}"
    );
    Ok(())
}
