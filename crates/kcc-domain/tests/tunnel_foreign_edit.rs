//! A foreign edit of the server, the password or the address of a connection the addition built
//! is never removed with it.
//!
//! Somebody else sets one of them between the build and the enabling, at every moment a router
//! request lets them in. The compensation proves what it removes still holds what the build
//! left: a connection that differs is left alone, whichever field was edited.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "tunnel_support/race.rs"]
mod race;
mod support;
#[path = "tunnel_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod tunnel_support;

use kcc_domain::vpn_clients::tunnel::add::TunnelAddError;
use kcc_testkit::FaultInjection;

use crate::{
    race::{add_while, last_change, slow_router},
    support::TestResult,
    tunnel_support::{holds, lines_received, marker},
};

/// The foreign edits: a server, a password and an address, none of them the addition's.
fn edits() -> [(&'static str, String); 3] {
    [
        (
            "server",
            format!("interface PPTP0 peer {}", marker("foreign-peer")),
        ),
        (
            "password",
            format!(
                "interface PPTP0 authentication password {}",
                marker("foreign-password")
            ),
        ),
        (
            "address",
            "interface PPTP0 ip address 192.0.2.9 255.255.255.0".to_owned(),
        ),
    ]
}

/// A foreign edit that lands before the enabling's own check is never removed.
///
/// Every request of the addition that reads the router's last change is a moment for the edit:
/// before the build (nothing of ours exists, the conflict is raised before a line is sent),
/// between the build and the enabling (the compensation finds the edit and leaves the
/// connection), and after the enabling. No moment sends `no interface`.
#[tokio::test]
async fn a_foreign_edit_of_the_server_the_password_or_the_address_is_never_removed() -> TestResult {
    for (field, edit) in edits() {
        for nth in 1..=5 {
            let fixture = slow_router(FaultInjection::default()).await?;

            let outcome = add_while(&fixture, last_change(nth), &[edit.as_str()]).await?;
            let received = lines_received(&fixture);
            let kept = holds(&fixture, "interface PPTP0")?;
            fixture.shutdown().await?;

            assert!(
                received
                    .iter()
                    .all(|line| !line.starts_with("no interface")),
                "{field} at request {nth}: {received:?}"
            );
            assert!(kept, "{field} at request {nth}: the connection is gone");
            if nth == 4 {
                assert!(
                    matches!(
                        &outcome,
                        Err(TunnelAddError::NotOurs {
                            source: _,
                            may_be_up: false
                        })
                    ),
                    "{field}: {outcome:?}"
                );
            }
        }
    }
    Ok(())
}
