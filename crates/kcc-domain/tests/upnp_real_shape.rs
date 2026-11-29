//! `show upnp redirect` rows as KN-1811 on 5.1.10 answers them: an `entry` list whose rows
//! name the public port `port` (a number), the internal address `to-address` and the
//! internal port `to-port` (decimal text).

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::firewall::read;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show upnp redirect` fixture: one captured entry, synthetic values.
const UPNP: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-upnp-redirect.json");

/// Todo 23: the captured entry reads its ports and address in the router's kinds, and the
/// serialized redirect keeps kcc's own keys.
#[tokio::test]
async fn the_captured_entry_reads_its_ports_and_address() -> TestResult {
    for firmware in PROFILES {
        let fixture =
            Fixture::spawn_with_show(firmware, [("upnp/redirect", serde_json::from_str(UPNP)?)])
                .await?;
        let read = read::upnp_redirects(fixture.context()).await;
        fixture.shutdown().await?;
        let redirects = read?;

        let [redirect] = redirects.as_slice() else {
            return Err(format!("{firmware}: one redirect, got {}", redirects.len()).into());
        };
        assert_eq!(
            (
                redirect.protocol.as_deref(),
                redirect.external_port,
                redirect.internal_address.as_deref(),
                redirect.internal_port,
                redirect.description.as_deref(),
            ),
            (
                Some("udp"),
                Some(40_000),
                Some("192.0.2.40"),
                Some(40_001),
                Some("redirect-1")
            ),
            "{firmware}"
        );
        let written: Value = serde_json::to_value(redirect)?;
        assert_eq!(written.get("external-port"), Some(&json!(40_000_u16)));
        assert_eq!(written.get("internal-port"), Some(&json!(40_001_u16)));
        assert_eq!(written.get("port"), None);
    }
    Ok(())
}

/// Todo 23: a port that is neither a number nor decimal text, or does not fit a port, is
/// refused without its value.
#[tokio::test]
async fn a_port_of_another_kind_is_refused() -> TestResult {
    for firmware in PROFILES {
        for row in [
            json!({"port": "planted-port"}),
            json!({"to-port": 70_000_u32}),
            json!({"to-port": true}),
        ] {
            let fixture = Fixture::spawn_with_show(
                firmware,
                [("upnp/redirect", json!({"entry": [row.clone()]}))],
            )
            .await?;
            let read = read::upnp_redirects(fixture.context()).await;
            fixture.shutdown().await?;

            let Err(error) = read else {
                return Err(format!("{firmware} {row}: expected a refusal").into());
            };
            assert!(!format!("{error} {error:?}").contains("planted"), "{error}");
        }
    }
    Ok(())
}
