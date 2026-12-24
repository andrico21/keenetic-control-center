//! Todo 36: every kind of item the CLI adds, it removes.
//!
//! The item table's command cells name commands the clap tree has, and the removals of a static
//! lease, a DHCP pool, a schedule and its action, a WireGuard peer and a port forward of any
//! form run, refuse a key the router does not list (exit 4, nothing sent) and verify.

use core::error::Error;

use clap::{Command, CommandFactory as _};
use kcc::cli::args::Cli;
use kcc_testkit::Handle;

use super::lab::Lab;

/// The item table of the domain suite: the command cells are the CLI's.
const ITEMS: &str = include_str!("../../../kcc-domain/tests/whole_config/item_ops.txt");

/// The subcommand of `command` named `word`.
fn sub<'tree>(command: &'tree Command, word: &str) -> Option<&'tree Command> {
    command
        .get_subcommands()
        .find(|found| found.get_name() == word)
}

/// Whether the clap tree has the subcommand `words` (`--flag` words after the path name an
/// argument of the command).
fn has(words: &str) -> bool {
    let root = Cli::command();
    let mut at = &root;
    let mut found = true;
    for word in words.split_whitespace() {
        if let Some(flag) = word.strip_prefix("--") {
            found &= at
                .get_arguments()
                .any(|argument| argument.get_long() == Some(flag));
        } else if let Some(next) = sub(at, word) {
            at = next;
        } else {
            found = false;
        }
    }
    found
}

/// Todo 36: every command the item table names for the CLI exists; a cell that is `-`, an
/// `UNMODELED:` or a `DEFERRED:` reason names none.
#[test]
fn every_cli_cell_of_the_item_table_names_a_command() {
    let mut missing = Vec::new();
    for line in ITEMS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<&str> = line.split(" |").map(str::trim).collect();
        let kind = fields.first().copied().unwrap_or_default();
        for cell in fields.iter().skip(5).take(2) {
            let names_none =
                *cell == "-" || cell.starts_with("UNMODELED: ") || cell.starts_with("DEFERRED: ");
            if !names_none && !has(cell) {
                missing.push(format!("{kind}: `kcc {cell}` is not a command"));
            }
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

/// The parser lines `router` was sent, reads excluded.
fn written(router: &Handle) -> Vec<String> {
    router
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// A WireGuard-shaped key made at run time: 43 characters of base64 and the padding, the last
/// character of the body chosen by `byte`.
fn key(byte: u8) -> String {
    format!(
        "{}{}=",
        "A".repeat(42),
        char::from(b'A'.saturating_add(byte))
    )
}

/// A lab whose router holds two static leases, two DHCP pools, two schedules (one with two
/// actions), a WireGuard connection with two peers and three port forwards.
async fn holding() -> Result<Lab, Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let (first, second) = (key(1), key(2));
    for line in [
        "ip dhcp host 02:00:00:00:36:01 192.0.2.50".to_owned(),
        "ip dhcp host 02:00:00:00:36:02 192.0.2.51".to_owned(),
        "ip dhcp pool pool-36".to_owned(),
        "ip dhcp pool pool-37".to_owned(),
        "schedule night".to_owned(),
        "schedule night action start 0 22 1,2,3,4,5".to_owned(),
        "schedule night action stop 30 6 1,2,3,4,5".to_owned(),
        "schedule day".to_owned(),
        "interface Wireguard7".to_owned(),
        format!("interface Wireguard7 wireguard peer {first}"),
        format!("interface Wireguard7 wireguard peer {second}"),
        "ip static Bridge0 ISP".to_owned(),
        "ip static 203.0.113.0 255.255.255.0 ISP".to_owned(),
        "ip static tcp ISP 8080 02:00:00:00:36:01 80".to_owned(),
    ] {
        assert!(lab.fake.configure(&line), "{line}");
    }
    Ok(lab)
}

/// Runs `kcc --router lab-1 <args>`.
fn run(lab: &Lab, args: &[&str]) -> Result<i32, Box<dyn Error>> {
    let mut all = vec!["--router", "lab-1"];
    all.extend(args.iter().copied());
    Ok(lab.run(&all)?.code)
}

/// Todo 36: each removal exits 0 and the router holds what was not named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_item_is_removed_by_its_key() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;
    let first = key(1);
    for args in [
        vec!["dhcp", "remove-static-lease", "--mac", "02:00:00:00:36:01"],
        vec!["dhcp", "remove-pool", "pool-36"],
        vec!["schedules", "remove", "day"],
        vec![
            "schedules",
            "remove-action",
            "night",
            "stop",
            "--minute",
            "30",
            "--hour",
            "6",
            "--days",
            "1,2,3,4,5",
        ],
        vec![
            "vpn",
            "remove-wireguard-peer",
            "Wireguard7",
            "--public-key",
            &first,
        ],
        vec![
            "nat",
            "remove-forward",
            "--interface",
            "Bridge0",
            "--to-interface",
            "ISP",
        ],
        vec![
            "nat",
            "remove-forward",
            "--network",
            "203.0.113.0",
            "--mask",
            "255.255.255.0",
            "--to-interface",
            "ISP",
        ],
        vec![
            "nat",
            "remove-forward",
            "--protocol",
            "tcp",
            "--interface",
            "ISP",
            "--port",
            "8080",
            "--to-host",
            "02:00:00:00:36:01",
            "--to-port",
            "80",
        ],
    ] {
        assert_eq!(run(&lab, &args)?, 0_i32, "{args:?}");
    }

    let running = lab.fake.running_config_text();
    for gone in [
        "ip dhcp host 02:00:00:00:36:01",
        "ip dhcp pool pool-36",
        "schedule day",
        "action stop 30 6 1,2,3,4,5",
        &format!("wireguard peer {first}"),
        "ip static",
    ] {
        assert!(!running.contains(gone), "{gone}: {running}");
    }
    for kept in [
        "ip dhcp host 02:00:00:00:36:02",
        "ip dhcp pool pool-37",
        "schedule night",
        "action start 0 22 1,2,3,4,5",
        &format!("wireguard peer {}", key(2)),
    ] {
        assert!(running.contains(kept), "{kept}: {running}");
    }
    lab.shutdown().await?;
    Ok(())
}

/// Todo 36: a key the router does not list exits 4 and sends nothing; a pool the only one
/// serving a lease and a schedule a client names exit 4 as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlisted_or_used_item_exits_four() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;
    assert!(
        lab.fake
            .configure("ip hotspot host 02:00:00:00:36:03 schedule night")
    );
    let before = written(&lab.fake);
    let missing = key(9);

    for args in [
        vec!["dhcp", "remove-static-lease", "--mac", "02:00:00:00:36:09"],
        vec!["dhcp", "remove-pool", "pool-99"],
        vec!["schedules", "remove", "week"],
        vec!["schedules", "remove", "night"],
        vec![
            "schedules",
            "remove-action",
            "night",
            "start",
            "--minute",
            "1",
            "--hour",
            "1",
            "--days",
            "1",
        ],
        vec![
            "vpn",
            "remove-wireguard-peer",
            "Wireguard7",
            "--public-key",
            &missing,
        ],
        vec![
            "nat",
            "remove-forward",
            "--interface",
            "Bridge1",
            "--to-interface",
            "ISP",
        ],
    ] {
        assert_eq!(run(&lab, &args)?, 4_i32, "{args:?}");
    }

    assert_eq!(written(&lab.fake), before, "nothing sent");
    lab.shutdown().await?;
    Ok(())
}

/// Todo 36: a forward removal that names no target, or two, is a usage error (exit 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_removal_names_one_target() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;
    let before = written(&lab.fake);

    assert_eq!(
        run(&lab, &["nat", "remove-forward", "--interface", "Bridge0"])?,
        2_i32
    );
    assert_eq!(
        run(
            &lab,
            &[
                "nat",
                "remove-forward",
                "--interface",
                "Bridge0",
                "--to-address",
                "192.0.2.1",
                "--to-interface",
                "ISP",
            ],
        )?,
        2_i32
    );
    assert_eq!(written(&lab.fake), before, "nothing sent");
    lab.shutdown().await?;
    Ok(())
}
