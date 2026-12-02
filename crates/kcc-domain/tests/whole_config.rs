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
#[path = "whole_config/count_sources.rs"]
mod count_sources;
#[path = "whole_config/counts.rs"]
mod counts;
#[path = "whole_config/families.rs"]
mod families;
#[path = "whole_config/inventory.rs"]
mod inventory;
#[path = "whole_config/item_ops.rs"]
mod item_ops;
#[path = "whole_config/known.rs"]
mod known;
#[path = "whole_config/operations.rs"]
mod operations;
#[path = "whole_config/outcome.rs"]
mod outcome;
#[path = "whole_config/reads.rs"]
mod reads;
#[path = "whole_config/replay_admin.rs"]
mod replay_admin;
#[path = "whole_config/replay_dns.rs"]
mod replay_dns;
#[path = "whole_config/replay_lan.rs"]
mod replay_lan;
#[path = "whole_config/replay_links.rs"]
mod replay_links;
#[path = "whole_config/replay_net.rs"]
mod replay_net;
#[path = "whole_config/replay_ops.rs"]
mod replay_ops;
#[path = "whole_config/replay_servers.rs"]
mod replay_servers;
#[path = "whole_config/replay_system.rs"]
mod replay_system;
#[path = "whole_config/replay_vpn.rs"]
mod replay_vpn;
#[path = "whole_config/report.rs"]
mod report;
mod support;
#[path = "whole_config/table.rs"]
mod table;
#[path = "whole_config/variants.rs"]
mod variants;

use kcc_testkit::capture::replay::Replay;

use crate::capture::TestResult;

/// The replay source: the capture when `KCC_LIVE_CAPTURE_DIR` is set, the committed
/// real-shape fixtures otherwise, with the name the report gives it.
pub(crate) fn source() -> TestResult<(Replay, &'static str)> {
    match capture::directory()? {
        Some(directory) => Ok((Replay::load(&directory)?, "capture")),
        None => Ok((Replay::committed()?, "committed real-shape fixtures")),
    }
}

/// Todo 31: every table read shows every configured item.
///
/// Each table read the Web pages and the MCP tools use shows as many rows as
/// the configuration (or the router's own answer) has items of its kind, and each
/// WireGuard client shows every configured peer; an empty table while the configuration
/// has items fails. Known defects fixed elsewhere are reported, not failed.
#[tokio::test]
async fn every_table_read_shows_every_configured_item() -> TestResult {
    let (replay, name) = source()?;
    let (router, handle) = capture::spawn(&replay).await?;
    let (problems, text) = counts::check(&router, &replay, name).await;
    handle.shutdown().await?;
    report::append(&text)?;
    let other = known::unknown(problems);
    if other.is_empty() {
        Ok(())
    } else {
        Err(format!("count problems:\n{}", other.join("\n")).into())
    }
}

/// Todo 31, known defect: the VPN connections read shows no WireGuard peer, though the
/// router lists them under `wireguard.peer`.
#[tokio::test]
#[ignore = "todo 32: WireGuard peers are not shown"]
async fn known_defect_wireguard_peers_are_shown() -> TestResult {
    let (replay, _) = source()?;
    let (router, handle) = capture::spawn(&replay).await?;
    let (problems, _) = counts::check(&router, &replay, "").await;
    handle.shutdown().await?;
    let hits = known::hits(&problems, known::named("wireguard_peers"));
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
async fn known_defect_port_forward_rows_are_read() -> TestResult {
    let (replay, _) = source()?;
    let (router, handle) = capture::spawn(&replay).await?;
    let (problems, _) = counts::check(&router, &replay, "").await;
    handle.shutdown().await?;
    let hits: Vec<String> = problems
        .into_iter()
        .filter(|problem| {
            problem.starts_with("Nat/forwards: ") || problem.starts_with("Nat/interfaces: ")
        })
        .collect();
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
