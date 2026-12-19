//! Whole-configuration coverage: every family of a real router's configuration, every
//! write operation and every table read, checked read-only against a replay of that router.
//!
//! The source is the capture named by `KCC_LIVE_CAPTURE_DIR` (absolute) when it is set, and
//! otherwise the committed real-shape fixtures of KN-1811 on 5.1.10 (real key paths and
//! kinds, synthetic values), so CI runs every check without a capture. Nothing here
//! contacts a router or prints a configuration value: failures and the coverage report name
//! families, operations, reads, member names and counts only. `KCC_COVERAGE_REPORT`
//! (absolute) names a Markdown file each check appends its value-free table to.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

#[path = "live_capture_decode/capture.rs"]
mod capture;
#[path = "whole_config/consistency.rs"]
mod consistency;
#[path = "whole_config/count_sources.rs"]
mod count_sources;
#[path = "whole_config/counts.rs"]
mod counts;
#[path = "whole_config/families.rs"]
mod families;
#[path = "whole_config/firmware_5_2.rs"]
mod firmware_5_2;
#[path = "whole_config/inventory.rs"]
mod inventory;
#[path = "whole_config/item_exceptions.rs"]
mod item_exceptions;
#[path = "whole_config/item_ops.rs"]
mod item_ops;
#[path = "whole_config/item_surfaces.rs"]
mod item_surfaces;
#[path = "whole_config/operations.rs"]
mod operations;
#[path = "whole_config/outcome.rs"]
mod outcome;
#[path = "whole_config/reads.rs"]
mod reads;
#[path = "whole_config/refusals.rs"]
mod refusals;
#[path = "whole_config/replay_acl.rs"]
mod replay_acl;
#[path = "whole_config/replay_admin.rs"]
mod replay_admin;
#[path = "whole_config/replay_apps.rs"]
mod replay_apps;
#[path = "whole_config/replay_dns.rs"]
mod replay_dns;
#[path = "whole_config/replay_dyndns.rs"]
mod replay_dyndns;
#[path = "whole_config/replay_ipv6.rs"]
mod replay_ipv6;
#[path = "whole_config/replay_lan.rs"]
mod replay_lan;
#[path = "whole_config/replay_links.rs"]
mod replay_links;
#[path = "whole_config/replay_mesh.rs"]
mod replay_mesh;
#[path = "whole_config/replay_monitor.rs"]
mod replay_monitor;
#[path = "whole_config/replay_net.rs"]
mod replay_net;
#[path = "whole_config/replay_ntce.rs"]
mod replay_ntce;
#[path = "whole_config/replay_nvox.rs"]
mod replay_nvox;
#[path = "whole_config/replay_ops.rs"]
mod replay_ops;
#[path = "whole_config/replay_options.rs"]
mod replay_options;
#[path = "whole_config/replay_segments.rs"]
mod replay_segments;
#[path = "whole_config/replay_servers.rs"]
mod replay_servers;
#[path = "whole_config/replay_system.rs"]
mod replay_system;
#[path = "whole_config/replay_tunnel.rs"]
mod replay_tunnel;
#[path = "whole_config/replay_vpn.rs"]
mod replay_vpn;
#[path = "whole_config/replay_wifi.rs"]
mod replay_wifi;
#[path = "whole_config/report.rs"]
mod report;
#[path = "whole_config/router_tree.rs"]
mod router_tree;
mod support;
#[path = "whole_config/table.rs"]
mod table;
#[path = "whole_config/variants.rs"]
mod variants;

use kcc_testkit::capture::replay::Replay;
use serde_json::json;

use crate::{capture::TestResult, count_sources::blank_rows};

/// The replay source: the capture when `KCC_LIVE_CAPTURE_DIR` is set, the committed
/// real-shape fixtures otherwise, with the name the report gives it.
pub(crate) fn source() -> TestResult<(Replay, &'static str)> {
    match capture::directory()? {
        Some(directory) => Ok((Replay::load(&directory)?, "capture")),
        None => Ok((Replay::committed()?, "committed real-shape fixtures")),
    }
}

/// The replay source for a check that counts the lines of the running configuration text.
///
/// `None`, with the skip logged, when the capture was taken without the configuration
/// downloads (`kcc-capture --no-config-download`): the text is then absent by request, and
/// every count taken from it would be zero.
pub(crate) fn text_source() -> TestResult<Option<(Replay, &'static str)>> {
    let (replay, name) = source()?;
    if replay.not_requested("running-config") {
        tracing::info!("live-skip:running-config-not-requested");
        return Ok(None);
    }
    Ok(Some((replay, name)))
}

/// Todo 31: every table read shows every configured item.
///
/// Each table read the Web pages and the MCP tools use shows as many rows as
/// the configuration (or the router's own answer) has items of its kind, and each
/// WireGuard client shows every configured peer; an empty table while the configuration
/// has items fails.
#[tokio::test]
async fn every_table_read_shows_every_configured_item() -> TestResult {
    let Some((replay, name)) = text_source()? else {
        return Ok(());
    };
    let (router, handle) = capture::spawn(&replay).await?;
    let (problems, text) = counts::check(&router, &replay, name).await;
    handle.shutdown().await?;
    report::append(&text)?;
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("count problems:\n{}", problems.join("\n")).into())
    }
}

/// The count problems of the replay source whose text starts with one of `prefixes`.
async fn problems_named(prefixes: &[&str]) -> TestResult<Vec<String>> {
    let Some((replay, _)) = text_source()? else {
        return Ok(Vec::new());
    };
    let (router, handle) = capture::spawn(&replay).await?;
    let (problems, _) = counts::check(&router, &replay, "").await;
    handle.shutdown().await?;
    Ok(problems
        .into_iter()
        .filter(|problem| prefixes.iter().any(|prefix| problem.starts_with(prefix)))
        .collect())
}

/// Todo 31, defect fixed by todo 32: the VPN connections read shows every WireGuard peer.
///
/// The router lists them under `wireguard.peer`, and a connection that shows fewer is one
/// problem naming its interface id.
#[tokio::test]
async fn wireguard_peers_are_shown() -> TestResult {
    let hits = problems_named(&["vpn_clients.wireguard_peers"]).await?;
    if hits.is_empty() {
        Ok(())
    } else {
        Err(format!("WireGuard peers not shown:\n{}", hits.join("\n")).into())
    }
}

/// Todo 31, defect fixed by todo 33: the port forward rows decode to nothing.
///
/// The read kept every `ip static` row but decoded each to nothing, because it read command
/// words a 5.1.10 row does not carry (it has named members), so the NAT page listed none.
/// Every row must now decode with members, and the `ip nat sstp` flag row is a row of its own.
#[tokio::test]
async fn port_forward_rows_are_read() -> TestResult {
    let hits = problems_named(&["Nat/forwards: ", "Nat/interfaces: "]).await?;
    if hits.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "port forward rows are blank or missing:\n{}",
            hits.join("\n")
        )
        .into())
    }
}

/// Todo 35: a row of an object is named by its key, so it is never blank.
///
/// A domain list with no description and no entries is an empty object keyed by its name
/// in the router's tree, and the page shows it by that name. A list item that holds
/// nothing at all is still a blank row.
#[test]
fn a_row_named_by_its_key_is_not_blank() {
    let keyed = json!({"object-group": {"fqdn": {"list-1": {}, "list-2": {"description": ""}}}});
    let listed = json!({"rows": [{}, {"a": ""}, {"a": "x"}]});

    assert_eq!(blank_rows(&keyed, "/object-group/fqdn"), 0);
    assert_eq!(blank_rows(&listed, "/rows"), 2);
}
