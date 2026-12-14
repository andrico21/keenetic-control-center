//! `show upnp pinhole` rows as KN-1811 on 5.1.10 answers them: an `entry` list whose rows name the
//! host `address`, the `port` (a number), the `protocol`, the `interface`, the `description`, the
//! `policy` and the `packets` and `bytes` counted.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::{DomainError, firewall::upnp_pinhole};
use serde_json::json;

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show upnp pinhole` fixture: one captured entry, synthetic values.
const PINHOLE: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-upnp-pinhole.json");

/// The captured entry reads its members in the router's kinds; the empty table `{}` is no entry.
#[tokio::test]
async fn the_captured_entry_reads_its_members() -> TestResult {
    for firmware in PROFILES {
        let fixture =
            Fixture::spawn_with_show(firmware, [("upnp/pinhole", serde_json::from_str(PINHOLE)?)])
                .await?;
        let read = upnp_pinhole::read(fixture.context()).await;
        fixture.shutdown().await?;
        let [pinhole] = read?
            .try_into()
            .map_err(|rows: Vec<_>| format!("{firmware}: one pinhole, got {}", rows.len()))?;

        assert_eq!(
            (
                pinhole.protocol.as_deref(),
                pinhole.address.as_deref(),
                pinhole.port,
                pinhole.interface.as_deref(),
                pinhole.description.as_deref(),
                (pinhole.packets, pinhole.bytes, pinhole.index),
            ),
            (
                Some("udp"),
                Some("2001:db8::40"),
                Some(40_000),
                Some("ISP"),
                Some("pinhole-1"),
                (Some(32), Some(4096), Some(1))
            ),
            "{firmware}"
        );
        let empty = Fixture::spawn_with_show(firmware, [("upnp/pinhole", json!({}))]).await?;
        let none = upnp_pinhole::read(empty.context()).await;
        empty.shutdown().await?;
        assert!(none?.is_empty(), "{firmware}: `{{}}` is an empty table");
    }
    Ok(())
}

/// A port of another kind is refused, and the refusal names no value.
#[tokio::test]
async fn a_port_of_another_kind_is_refused_without_its_value() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(
            firmware,
            [("upnp/pinhole", json!({"entry": [{"port": "planted-port"}]}))],
        )
        .await?;
        let read = upnp_pinhole::read(fixture.context()).await;
        fixture.shutdown().await?;
        let Err(error) = read else {
            return Err(format!("{firmware}: a text port read").into());
        };
        assert!(
            matches!(error, DomainError::UnreadableAnswer(_)),
            "{firmware}"
        );
        assert!(
            !error.to_string().contains("planted"),
            "{firmware}: {error}"
        );
    }
    Ok(())
}
