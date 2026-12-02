//! Every typed reader of `show interface` and `show rc interface` on the whole answers a
//! real KN-1811 on 5.1.10 gives: every interface type (bridges, Ethernet ports and VLANs,
//! PPPoE, radios, access points, stations, WireGuard) decodes, and no reader drops an
//! interface it should list.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::{interfaces, vpn_clients, wan, wifi};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter,
    model::{Model, Profile},
};
use serde_json::Value;

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// Todo 32: each reader decodes the whole real answers and lists what they hold.
///
/// The interface list and each interface alone, the management verdict of each interface
/// (the bridge membership of `show rc interface` included), the Wi-Fi radios and access
/// points, the WAN connections and the VPN connections with their peers.
#[tokio::test]
async fn every_interface_reader_decodes_the_whole_real_answers() -> TestResult {
    for firmware in PROFILES {
        let shown: Value = serde_json::from_str(INTERFACES)?;
        let whole: Value = serde_json::from_str(RC_INTERFACES)?;
        let configured = whole.get("interface").cloned().ok_or("no interface node")?;
        let names: Vec<String> = shown
            .as_object()
            .ok_or("an object of interfaces")?
            .keys()
            .cloned()
            .collect();
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .show_fixture("interface", shown)
            .rc_fixture("/interface", configured);
        let fixture = Fixture::spawn_builder(builder, None).await?;
        let router = fixture.context();

        let listed = interfaces::read_interfaces(router).await?;
        assert_eq!(listed.len(), names.len(), "{firmware:?}");
        for name in &names {
            let object = ObjectName::try_from(name.clone())?;
            let one = interfaces::read_interface(router, &object).await;
            assert!(one.is_ok(), "{firmware:?} {name}: {one:?}");
            let verdict = interfaces::detect_management(router, &object).await;
            assert!(verdict.is_ok(), "{firmware:?} {name}: {verdict:?}");
        }
        assert_eq!(wifi::read_radios(router).await?.len(), 2, "{firmware:?}");
        assert_eq!(
            wifi::read_access_points(router).await?.len(),
            3,
            "{firmware:?}"
        );
        let connections = wan::read_connections(router).await?;
        for name in ["GigabitEthernet1", "PPPoE0"] {
            assert!(connections.contains_key(name), "{firmware:?} {name}");
        }
        let clients = vpn_clients::read_clients(router).await?;
        fixture.shutdown().await?;
        let peers: Vec<usize> = clients
            .iter()
            .map(|client| {
                client
                    .wireguard
                    .as_ref()
                    .map_or(0, |tunnel| tunnel.peers.len())
            })
            .collect();
        assert_eq!(peers, [1, 1, 1], "{firmware:?}");
    }
    Ok(())
}
