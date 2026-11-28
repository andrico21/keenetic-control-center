//! NAT domain integration coverage.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::nat::{
    change,
    model::{PortForward, Protocol},
    read,
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

#[tokio::test]
async fn port_forward_addition_is_verified_by_fresh_running_configuration() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let rule =
            PortForward::to_address(Protocol::Tcp, "ISP", 8443, "192.0.2.44").with_to_port(443);
        let mut changes = fixture.changes().await?;

        drop(
            change::apply(
                &mut changes,
                fixture.context(),
                &change::plan_add_forward(fixture.context(), &rule)?,
            )
            .await?,
        );

        assert!(
            read::running_forwards(fixture.context())
                .await?
                .iter()
                .any(|row| {
                    row.command == ["tcp", "ISP", "8443", "192.0.2.44", "443"].map(str::to_owned)
                })
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn nat_interface_add_and_remove_are_verified_by_fresh_reads() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;

        drop(
            change::apply(
                &mut changes,
                fixture.context(),
                &change::plan_add_interface(fixture.context(), "Bridge0")?,
            )
            .await?,
        );
        assert!(
            read::interfaces(fixture.context())
                .await?
                .iter()
                .any(|row| row.interface.as_deref() == Some("Bridge0"))
        );

        drop(
            change::apply(
                &mut changes,
                fixture.context(),
                &change::plan_remove_interface(fixture.context(), "Bridge0")?,
            )
            .await?,
        );
        assert!(
            !read::interfaces(fixture.context())
                .await?
                .iter()
                .any(|row| row.interface.as_deref() == Some("Bridge0"))
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 17: the router ignores `offset` and `limit` and answers every connection (450
/// here), so kcc asks without a query and pages locally: 200, 200, the last 50, and none
/// past the end.
#[tokio::test]
async fn a_router_answering_every_connection_is_paged_by_kcc() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;

        let first = read::sessions_page(fixture.context(), 0).await?;
        let second = read::sessions_page(fixture.context(), read::PAGE_SIZE).await?;
        let third = read::sessions_page(fixture.context(), read::PAGE_SIZE * 2).await?;
        let past = read::sessions_page(fixture.context(), read::PAGE_SIZE * 3).await?;

        assert_eq!(first.rows.len(), 200);
        assert_eq!(second.rows.len(), 200);
        assert_eq!(third.rows.len(), 50);
        assert_eq!(past.rows.len(), 0);
        for page in [&first, &second, &third, &past] {
            assert_eq!(page.total, 450);
        }
        assert_eq!(third.offset, 400);
        assert_eq!(
            third.rows.first().and_then(|row| row.fields.get("sport")),
            Some(&json!(10_400_u16)),
            "the third page starts at row 401"
        );
        let pages = fixture
            .handle()
            .request_log()
            .into_iter()
            .filter(|request| request.path() == "/rci/show/ip/nat")
            .collect::<Vec<_>>();
        assert_eq!(pages.len(), 4);
        assert!(pages.iter().all(|request| request.query().is_empty()));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 17: the real-shape `show ip nat` answer (a bare array of the router's rows) reads
/// as one page with every field kept.
#[tokio::test]
async fn the_captured_connection_rows_read_with_their_fields() -> TestResult {
    let captured: Value = serde_json::from_str(include_str!(
        "../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-nat.json"
    ))?;
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(firmware, [("ip/nat", captured.clone())]).await?;

        let page = read::sessions_page(fixture.context(), 0).await?;

        assert_eq!(page.rows.len(), 3);
        assert_eq!(page.total, 3);
        for field in [
            "src", "sport", "dst", "dport", "src-out", "dst-out", "bytes",
        ] {
            assert!(
                page.rows.iter().all(|row| row.fields.contains_key(field)),
                "{field}"
            );
        }
        fixture.shutdown().await?;
    }
    Ok(())
}
