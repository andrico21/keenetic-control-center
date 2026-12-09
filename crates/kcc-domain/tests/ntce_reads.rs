//! The traffic analyser's reads: the application tables and the traffic table are cut to one
//! page before any row is decoded, the configuration decodes in the shapes the router answers
//! and the answers of a router without the analyser are not an error.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;
#[path = "ntce_reads/vanished.rs"]
mod vanished;

use kcc_domain::ntce::{
    self,
    browse::{MAX_HOSTS_PAGE, MAX_PAGE, Page, Table, hosts::MAX_HOST_APPLICATIONS},
    upstream::Rate,
};
use kcc_testkit::FaultInjection;
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The application table of `rows` rows, as the router answers it.
fn applications(rows: usize) -> Value {
    let list: Vec<Value> = (0..rows)
        .map(|index| {
            json!({
                "id-num": index,
                "short": format!("app-{index}"),
                "long": format!("Application {index}"),
                "group-id": 1_u32,
                "group-long": "group-1",
                "groupset-id": 1_u32,
                "groupset-long-id": "groupset-1",
                "groupset-short-id": "groupset-1"
            })
        })
        .collect();
    json!({"application": list})
}

/// One client of the traffic table with `used` applications, the `n`-th used the most.
fn host(mac: &str, used: usize) -> Value {
    let applications: Vec<Value> = (0..used)
        .map(|index| {
            json!({
                "id-num": index, "short": format!("app-{index}"), "long": format!("App {index}"),
                "group-long": "group-1", "rxbytes": index.saturating_add(100), "txbytes": 10_u32,
                "blocked": false
            })
        })
        .collect();
    json!({
        "mac": mac,
        "host": {"mac": mac, "name": "host-1", "ip": "192.0.2.10"},
        "os-long": "os-1",
        "application": applications
    })
}

/// A table page is cut from the router's table, the table's size is reported whole and no
/// page holds more than the cap, however many rows are asked for.
#[tokio::test]
async fn a_table_of_thousands_of_rows_is_read_one_bounded_page_at_a_time() -> TestResult {
    for firmware in PROFILES {
        let fixture =
            Fixture::spawn_with_show(firmware, [("ntce/applications", applications(3_000))])
                .await?;

        let last =
            ntce::read_table(fixture.context(), Table::Applications, Page::new(2_995, 50)).await?;
        let greedy = ntce::read_table(
            fixture.context(),
            Table::Applications,
            Page::new(0, usize::MAX),
        )
        .await?;
        let past =
            ntce::read_table(fixture.context(), Table::Applications, Page::new(9_000, 10)).await?;

        assert_eq!((last.total, last.rows.len()), (3_000, 5), "{firmware:?}");
        assert_eq!(
            last.rows.first().and_then(|row| row.short.as_deref()),
            Some("app-2995")
        );
        assert_eq!(greedy.rows.len(), MAX_PAGE, "{firmware:?}");
        assert_eq!((past.total, past.rows.len()), (3_000, 0));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The traffic table is paged by clients, each client keeps its busiest applications only, and
/// the totals count every application the router lists for it.
#[tokio::test]
async fn a_client_lists_its_busiest_applications_and_the_totals_count_them_all() -> TestResult {
    for firmware in PROFILES {
        let clients: Vec<Value> = (0_u8..60_u8)
            .map(|index| host(&format!("02:00:00:00:51:{index:02x}"), 2))
            .chain([host("02:00:00:00:51:ff", 200)])
            .collect();
        let fixture =
            Fixture::spawn_with_show(firmware, [("ntce/hosts", json!({"host": clients}))]).await?;

        let first = ntce::read_hosts(fixture.context(), Page::hosts(0, 1_000)).await?;
        let busy = ntce::read_hosts(fixture.context(), Page::hosts(60, 10)).await?;

        assert_eq!(first.rows.len(), MAX_HOSTS_PAGE, "{firmware:?}");
        assert_eq!(first.total, 61);
        let [only] = busy.rows.as_slice() else {
            return Err("one client past the sixtieth".into());
        };
        assert_eq!(only.applications_total, 200);
        assert_eq!(only.applications.len(), MAX_HOST_APPLICATIONS);
        assert_eq!(
            only.applications
                .first()
                .and_then(|usage| usage.short.as_deref()),
            Some("app-199"),
            "the busiest application comes first"
        );
        assert_eq!(
            only.received,
            (0..200_u64).map(|index| 100 + index).sum::<u64>()
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that answers `{}` for a table, or no `show ntce` at all, has no rows: a page of
/// nothing is not a decode failure.
#[tokio::test]
async fn an_empty_table_is_a_page_of_no_rows() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_show(firmware, [("ntce/groups", json!({}))]).await?;

        let groups = ntce::read_table(fixture.context(), Table::Groups, Page::default()).await?;

        assert_eq!((groups.total, groups.rows.len()), (0, 0), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The configuration decodes the shape of a KN-1811 on 5.1.10.
///
/// That is `qos`, `stats` and `memory-watcher`; an absent `ntce` node is an empty configuration,
/// which a router reports as "not found" once nothing is configured under it.
#[tokio::test]
async fn the_configuration_decodes_the_captured_shape_and_an_absent_node_is_empty() -> TestResult {
    for firmware in PROFILES {
        let captured = json!({
            "qos": {"enable": true, "category": [
                {"category": "surfing", "priority": 1_u32}, {"category": "gaming", "priority": 4_u32}]},
            "stats": {"disable": false},
            "memory-watcher": true
        });
        let faults = FaultInjection::default().rc_override("/ntce", captured);
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        let bare = Fixture::spawn(firmware).await?;

        let held = ntce::read_configuration(fixture.context()).await?;
        let none = ntce::read_configuration(bare.context()).await?;

        assert!(held.qos.enabled && held.memory_watcher && !held.stats_disabled);
        let categories: Vec<_> = held
            .qos
            .categories
            .iter()
            .map(|row| (row.category.as_str(), row.priority))
            .collect();
        assert_eq!(categories, [("surfing", Some(1)), ("gaming", Some(4))]);
        assert_eq!(none, ntce::configured::Configuration::default());
        fixture.shutdown().await?;
        bare.shutdown().await?;
    }
    Ok(())
}

/// Profiles, assignments and upstream limits decode in every shape a router may print them:
/// a map keyed by name, a list of rows and one row alone; an unreadable member names its
/// path and no value.
#[tokio::test]
async fn profiles_assignments_and_limits_decode_in_every_shape() -> TestResult {
    for firmware in PROFILES {
        let keyed = json!({
            "filter": {
                "profile": {"profile-1": {"type": "deny", "application": ["app-1", "app-2"], "group": "group-1"}},
                "assign": {
                    "host": {"host": "02:00:00:00:51:01", "profile": "profile-1"},
                    "interface": [{"interface": "Bridge0", "profile": "profile-1"}]
                }
            },
            "upstream": {"rate-limit": {"ISP": {"input": 100_u32, "output": "auto"}}}
        });
        let listed = json!({
            "filter": {"profile": [{"name": "profile-1", "type": "permit", "enable": true}]}
        });
        let broken = json!({"filter": {"profile": {"profile-1": {"application": [7_u32]}}}});
        let (one, two, three) = (
            Fixture::spawn_with_faults(
                firmware,
                FaultInjection::default().rc_override("/ntce", keyed),
            )
            .await?,
            Fixture::spawn_with_faults(
                firmware,
                FaultInjection::default().rc_override("/ntce", listed),
            )
            .await?,
            Fixture::spawn_with_faults(
                firmware,
                FaultInjection::default().rc_override("/ntce", broken),
            )
            .await?,
        );

        let map = ntce::read_configuration(one.context()).await?;
        let rows = ntce::read_configuration(two.context()).await?;
        let refused = ntce::read_configuration(three.context()).await;

        let [profile] = map.profiles.as_slice() else {
            return Err("one profile".into());
        };
        assert_eq!(
            (
                profile.name.as_str(),
                profile.applications.len(),
                profile.groups.len()
            ),
            ("profile-1", 2, 1)
        );
        assert_eq!(map.assignments.hosts.len(), 1);
        assert_eq!(map.assignments.interfaces.len(), 1);
        let [limit] = map.upstream.as_slice() else {
            return Err("one limit".into());
        };
        assert_eq!(
            (limit.input, limit.output),
            (Some(Rate::Limit(100)), Some(Rate::Auto))
        );
        assert_eq!(
            rows.profiles.first().and_then(|row| row.enabled),
            Some(true)
        );
        let message = refused.err().map_or_default(|error| error.to_string());
        assert!(
            message.contains("show rc ntce filter profile") && !message.contains("profile-1"),
            "{message}"
        );
        for fixture in [one, two, three] {
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// The analyser's counters decode the captured `status` shape.
#[tokio::test]
async fn the_status_counters_decode() -> TestResult {
    for firmware in PROFILES {
        let answer = json!({
            "accounter": {"applications-events": 2_u32, "groups-events": 3_u32, "memory": {"total": 6_u32}},
            "database": {"hosts": 7_u32, "applications": 8_u32, "memory": {"limit": 5_u32, "total": 6_u32}},
            "event": {"count": 9_u32, "memory": {"total": 8_u32}}
        });
        let fixture = Fixture::spawn_with_show(firmware, [("ntce/status", answer)]).await?;

        let status = ntce::read_status(fixture.context()).await?;

        assert_eq!(
            (
                status.database.hosts,
                status.event.count,
                status.database.memory.total
            ),
            (Some(7), Some(9), Some(6)),
            "{firmware:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
