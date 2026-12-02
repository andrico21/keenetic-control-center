//! NAT domain integration coverage.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::{
    DomainError,
    nat::{
        change,
        model::{ConfiguredRule, PortForward, Protocol},
        read,
    },
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, served};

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

        let rows = read::running_forwards(fixture.context()).await?;
        assert!(rows.iter().any(|row| {
            row.words() == ["tcp", "ISP", "8443", "192.0.2.44", "443"].map(str::to_owned)
        }));
        let row = rows.first().ok_or("the added rule")?;
        assert_eq!(row.protocol.as_deref(), Some("tcp"));
        assert_eq!(row.interface.as_deref(), Some("ISP"));
        assert_eq!(row.port, Some(8443));
        assert_eq!(row.to_address.as_deref(), Some("192.0.2.44"));
        assert_eq!(row.to_port, Some(443));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The real-shape `show rc ip` tree member `leaf` of the committed fixture `name`.
fn real_rows(name: &str, leaf: &str) -> TestResult<Value> {
    let tree: Value = serde_json::from_str(match name {
        "static" => {
            include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-ip-static.json")
        }
        _ => include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-ip-nat.json"),
    })?;
    Ok(json!({ leaf: tree.pointer(&format!("/ip/{leaf}")).cloned().ok_or("no rows")? }))
}

/// Todo 33: the `ip static` rows of a real 5.1.10 router (named members, an address and
/// mask form, an interface target, a switched-off rule) read with every member, in the
/// order of the line.
#[tokio::test]
async fn the_real_port_forward_rows_read_with_their_members() -> TestResult {
    for firmware in PROFILES {
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/ip", real_rows("static", "static").unwrap_or_default()),
            "nat-real-static",
        )
        .await?;

        let rows = read::running_forwards(&router).await?;

        let words: Vec<Vec<String>> = rows.iter().map(ConfiguredRule::words).collect();
        assert_eq!(
            words,
            [
                vec!["tcp", "PPPoE0", "8080", "02:00:00:00:31:01", "80"],
                vec!["udp", "PPPoE0", "5000", "02:00:00:00:31:02", "5000"],
                vec!["Bridge0", "PPPoE0"],
                vec!["192.0.2.0", "255.255.255.0", "PPPoE0"],
            ]
            .map(|line| line.into_iter().map(str::to_owned).collect::<Vec<_>>())
        );
        assert_eq!(
            rows.iter().map(|row| row.disable).collect::<Vec<_>>(),
            [None, Some(true), None, None]
        );
        assert!(
            rows.iter()
                .all(|row| row.index.is_some() && row.comment.is_some())
        );
        handle.shutdown().await?;
    }
    Ok(())
}

/// Todo 33: the `ip nat` rows of a real router: an interface and the `sstp` flag row.
#[tokio::test]
async fn the_real_nat_rows_read_the_flag_row_as_a_flag() -> TestResult {
    for firmware in PROFILES {
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/ip", real_rows("nat", "nat").unwrap_or_default()),
            "nat-real-nat",
        )
        .await?;

        let rows = read::interfaces(&router).await?;

        assert_eq!(
            rows.iter()
                .map(|row| row.interface.as_deref())
                .collect::<Vec<_>>(),
            [Some("Bridge0"), None]
        );
        assert_eq!(rows.get(1).and_then(|row| row.sstp), Some(true));
        handle.shutdown().await?;
    }
    Ok(())
}

/// Todo 33: a row of a shape kcc does not read fails the read with its path, and the
/// failure names no value of the router.
#[tokio::test]
async fn a_port_forward_row_of_an_unknown_shape_fails_the_read_without_its_value() -> TestResult {
    let planted = ["planted", "note", "7"].join("-");
    for firmware in PROFILES {
        let rows = json!({"static": [{"interface": "ISP", "port": "80", "protocol": "tcp",
                                     "to-host": "02:00:00:00:31:01"},
                                    {"comment": planted}]});
        let (router, handle) = served(
            firmware,
            |builder| builder.rc_fixture("/ip", rows),
            "nat-unknown",
        )
        .await?;

        let refused = read::running_forwards(&router).await;

        let Err(DomainError::UnreadableAnswer(detail)) = refused else {
            return Err(format!("{refused:?}").into());
        };
        assert_eq!(detail.path, "$[1]");
        assert!(!format!("{detail}").contains(&planted));
        handle.shutdown().await?;
    }
    Ok(())
}

/// Todo 33: a rule is removed by the line that names it, on the row the fake keeps for it,
/// and a removal of a rule the router does not list is refused before anything is sent.
#[tokio::test]
async fn a_removal_names_a_listed_rule_and_nothing_is_sent_for_another() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let rule = PortForward::to_address(Protocol::Udp, "ISP", 5000, "192.0.2.45");
        let other = PortForward::to_address(Protocol::Udp, "ISP", 5001, "192.0.2.45");
        let mut changes = fixture.changes().await?;
        drop(
            change::apply(
                &mut changes,
                fixture.context(),
                &change::plan_add_forward(fixture.context(), &rule)?,
            )
            .await?,
        );

        let refused = change::apply(
            &mut changes,
            fixture.context(),
            &change::plan_remove_forward(fixture.context(), &other)?,
        )
        .await;

        assert!(
            matches!(refused, Err(DomainError::NatEntryAbsent)),
            "{refused:?}"
        );
        assert_eq!(read::running_forwards(fixture.context()).await?.len(), 1);
        drop(
            change::apply(
                &mut changes,
                fixture.context(),
                &change::plan_remove_forward(fixture.context(), &rule)?,
            )
            .await?,
        );
        assert!(
            read::running_forwards(fixture.context()).await?.is_empty(),
            "the rule is gone"
        );
        let removals = fixture
            .handle()
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .commands()
                    .flatten()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|line| line.starts_with("no ip static"))
            .collect::<Vec<_>>();
        assert_eq!(removals, ["no ip static udp ISP 5000 192.0.2.45"]);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 33: the same refusal for a translated interface the router does not list.
#[tokio::test]
async fn removing_an_untranslated_interface_is_refused_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;

        let refused = change::apply(
            &mut changes,
            fixture.context(),
            &change::plan_remove_interface(fixture.context(), "Bridge0")?,
        )
        .await;

        assert!(
            matches!(refused, Err(DomainError::NatEntryAbsent)),
            "{refused:?}"
        );
        assert!(fixture.handle().request_log().iter().all(|record| {
            record
                .commands()
                .flatten()
                .all(|line| !line.starts_with("no "))
        }));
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
