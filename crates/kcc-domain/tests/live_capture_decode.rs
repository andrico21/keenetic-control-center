//! Replays a read-only capture of a real router through a fake router against kcc's reads.
//!
//! Set `KCC_LIVE_CAPTURE_DIR` to the absolute path of a capture directory (the
//! `kcc-capture` output with its `manifest.json`) and run with `--ignored`; each `live_*`
//! test then fails with the decode error of its read. Without the variable every test
//! logs `live-skip:no-capture-dir` and passes. `KCC_LIVE_FIXTURE_DIR` (absolute) replaces
//! the committed real-shape fixture directory of the parity test.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

#[path = "live_capture_decode/applications.rs"]
mod applications;
#[path = "live_capture_decode/b6_b7.rs"]
mod b6_b7;
#[path = "live_capture_decode/capture.rs"]
mod capture;
#[path = "live_capture_decode/dns_entries.rs"]
mod dns_entries;
#[path = "live_capture_decode/dns_tree.rs"]
mod dns_tree;
#[path = "live_capture_decode/dyndns.rs"]
mod dyndns;
#[path = "live_capture_decode/firewall.rs"]
mod firewall;
#[path = "live_capture_decode/interfaces.rs"]
mod interfaces;
#[path = "live_capture_decode/item_removals.rs"]
mod item_removals;
#[path = "live_capture_decode/keendns.rs"]
mod keendns;
#[path = "live_capture_decode/keyword.rs"]
mod keyword;
#[path = "live_capture_decode/monitor.rs"]
mod monitor;
#[path = "live_capture_decode/ntce.rs"]
mod ntce;
#[path = "live_capture_decode/nvox.rs"]
mod nvox;
#[path = "live_capture_decode/options.rs"]
mod options;
#[path = "live_capture_decode/planned.rs"]
mod planned;
#[path = "live_capture_decode/reads.rs"]
mod reads;
#[path = "live_capture_decode/shape.rs"]
mod shape;
#[path = "live_capture_decode/shapes_options.rs"]
mod shapes_options;
mod support;
#[path = "live_capture_decode/tracking.rs"]
mod tracking;
#[path = "live_capture_decode/users.rs"]
mod users;
#[path = "live_capture_decode/wireguard_readback.rs"]
mod wireguard_readback;

use core::fmt::Display;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

use kcc_domain::{RouterCtx, clients};
use kcc_testkit::capture::replay::Replay;
use serde_json::{Value, json};

use crate::{
    capture::{CAPTURE_DIR, TestResult},
    shape::{differences, optional_paths},
};

/// The variable that replaces the committed real-shape fixture directory.
const FIXTURE_DIR: &str = "KCC_LIVE_FIXTURE_DIR";

/// Runs `read` against the replayed capture; skips without a capture directory.
///
/// # Errors
///
/// Replay setup errors, or the read's error, whose Display the message carries.
pub(crate) async fn decodes<T, E, F>(read: F) -> TestResult
where
    F: AsyncFnOnce(&RouterCtx) -> Result<T, E>,
    E: Display,
{
    decodes_shown(&[], read).await
}

/// As [`decodes`], with the captured items `shown` served as `show` answers; skips when
/// the capture does not hold one of them.
///
/// An item only a paths file or another firmware's catalog asks for is absent from a
/// capture of a router kcc does not ask it of.
///
/// # Errors
///
/// As [`decodes`].
pub(crate) async fn decodes_shown<T, E, F>(shown: &[(&str, &str)], read: F) -> TestResult
where
    F: AsyncFnOnce(&RouterCtx) -> Result<T, E>,
    E: Display,
{
    let Some(directory) = capture::directory()? else {
        return Ok(());
    };
    let replay = Replay::load(&directory)?;
    if let Some((item, _)) = shown.iter().find(|(item, _)| replay.json(item).is_none()) {
        tracing::info!(item, "live-skip:item-not-in-capture");
        return Ok(());
    }
    let (router, handle) = capture::spawn_shown(&replay, shown).await?;
    let outcome = read(&router).await;
    handle.shutdown().await?;
    outcome
        .map(drop)
        .map_err(|error| format!("the captured answer did not decode: {error}").into())
}

/// As [`decodes`], for a read of the running configuration text; skips when the capture was
/// taken without it.
///
/// # Errors
///
/// As [`decodes`].
pub(crate) async fn decodes_text<T, E, F>(read: F) -> TestResult
where
    F: AsyncFnOnce(&RouterCtx) -> Result<T, E>,
    E: Display,
{
    match capture::directory()? {
        Some(directory) if capture::text_absent(&Replay::load(&directory)?) => Ok(()),
        _ => decodes(read).await,
    }
}

/// Whether the capture's `show version` names another model or firmware than the one of the
/// fixtures, whose shapes then say nothing about it.
fn of_another_router(fixtures: &Path, captured: &Replay) -> TestResult<bool> {
    let Ok(text) = fs::read_to_string(fixtures.join("show-version.json")) else {
        return Ok(false);
    };
    let fixture: Value = serde_json::from_str(&text)?;
    let version = captured.json("show-version");
    Ok(["hw_id", "title"]
        .iter()
        .any(|member| version.and_then(|found| found.get(member)) != fixture.get(member)))
}

/// The real-shape fixtures the parity test compares.
fn fixture_directory() -> PathBuf {
    env::var_os(FIXTURE_DIR).map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../kcc-testkit/fixtures/KN-1811/real-5.1.10")
        },
        PathBuf::from,
    )
}

/// The maps keyed by name in the captured item `item`, whose entries compare as one.
///
/// `components list` answers about a hundred components and their groups; a small fixture
/// carries every field they have, under synthetic names.
fn keyed_maps(item: &str) -> &'static [&'static str] {
    match item {
        "components-list" => &["$[].component", "$[].group"],
        "show-rc-user" => &["$.user"],
        "show-rc-sstp-server" => &["$.sstp-server.config.users"],
        "show-rc-object-group" => &["$.object-group.fqdn"],
        "show-rc-system-set" => &["$.system.set"],
        "show-led-controls" => &["$.control"],
        "show-button-handlers" => &["$.handler"],
        "show-rc-mws" => &["$.mws.wlan"],
        "show-rc-ip-http-proxy" => &["$.ip.http.proxy"],
        "show-rc-nvox" => &["$.nvox.sip", "$.nvox.fxs.port"],
        "show-nvox-fxs-ports" => &["$.ports.port"],
        "show-nvox-cadences" => &["$.cadence"],
        _ => &[],
    }
}

/// The item a fixture may hold a part of.
///
/// `rci-root` is the whole configuration tree and a fixture names only the nodes a check
/// needs, so what only the capture holds is not a difference (a path only the fixture
/// holds still is one).
const PARTIAL_ITEM: &str = "rci-root";

/// Compares every `.json` real-shape fixture with the captured item of the same name, or
/// with its node of `rci-root` when the capture asks no item for it.
fn parity() -> TestResult {
    let Some(directory) = capture::directory()? else {
        return Ok(());
    };
    let fixtures = fixture_directory();
    if !fixtures.is_dir() {
        tracing::info!("no real-shape fixture directory yet: nothing to compare");
        return Ok(());
    }
    let captured = Replay::load(&directory)?;
    if of_another_router(&fixtures, &captured)? {
        tracing::info!("live-skip:fixtures-of-another-router");
        return Ok(());
    }
    let mut names: Vec<PathBuf> = fs::read_dir(&fixtures)?
        .map(|entry| entry.map(|found| found.path()))
        .collect::<Result<_, _>>()?;
    names.sort();
    let mut problems = Vec::new();
    for path in names {
        let Some(item) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".json"))
        else {
            continue;
        };
        let fixture: Value = serde_json::from_str(&fs::read_to_string(&path)?)?;
        match captured
            .json(item)
            .cloned()
            .or_else(|| captured.rooted(item))
        {
            Some(answer) => problems.extend(
                differences(&fixture, &answer, keyed_maps(item), optional_paths(item))
                    .into_iter()
                    .filter(|difference| {
                        item != PARTIAL_ITEM || !difference.ends_with(" only in the capture")
                    })
                    .map(|difference| format!("{item}: {difference}")),
            ),
            None => match captured.refusal(item) {
                Some(refused) if is_refusal(&fixture, refused) => {}
                Some(_) => problems.push(format!(
                    "{item}: not the router's error status with the captured ident and code"
                )),
                None => problems.push(format!("{item}: no JSON item of that name in the capture")),
            },
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "real-shape fixtures differ from the capture:\n{}",
            problems.join("\n")
        )
        .into())
    }
}

/// Whether `fixture` is one node answered with the router's error status whose ident and
/// code are `refused`, as the capture recorded a refused item.
fn is_refusal(fixture: &Value, (ident, code): &(String, String)) -> bool {
    let mut nodes = fixture.as_object().into_iter().flatten();
    let (Some((_, node)), None) = (nodes.next(), nodes.next()) else {
        return false;
    };
    let status = node.get("status").and_then(Value::as_array);
    node.as_object().is_some_and(|members| members.len() == 1)
        && status.is_some_and(|items| {
            items.iter().any(|item| {
                item.get("status").and_then(Value::as_str) == Some("error")
                    && item.get("ident").and_then(Value::as_str) == Some(ident.as_str())
                    && item.get("code").and_then(Value::as_str) == Some(code.as_str())
            })
        })
}

/// Todo 12: every committed real-shape fixture has the paths and kinds of its captured
/// item; todo 22: a fixture of an item the router refused is that error status.
#[test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
fn live_real_shape_fixtures_match_the_capture() -> TestResult {
    parity()
}

/// Todo 12: without a capture directory a read and the parity check log `live-skip` and
/// pass, so a plain run stays green.
#[tokio::test]
async fn without_a_capture_directory_the_harness_skips() -> TestResult {
    if env::var_os(CAPTURE_DIR).is_some() {
        tracing::info!("{CAPTURE_DIR} is set: the ignored tests replay it");
        return Ok(());
    }
    decodes(async |router: &RouterCtx| clients::read_clients(router).await).await?;
    parity()
}

/// Todo 12: shape differences name paths and kinds, never values.
///
/// Array lengths do not count. The masking of map keys that don't match
/// `^[A-Za-z][A-Za-z0-9_-]{0,63}$` is exercised by `"Odd Key 9"` with different kinds
/// on each side.
#[test]
fn shape_differences_name_paths_and_kinds_without_values() {
    let fixture =
        json!({"system": {"uptime": 4_711_u32, "Odd Key 9": 1_i64}, "host": [{"mac": "m"}]});
    let captured = json!({
        "system": {"uptime": "planted-uptime", "Odd Key 9": "y"},
        "host": [{"mac": "a"}, {"mac": "b"}, {"mac": "c"}]
    });

    let found = differences(&fixture, &captured, &[], &[]);

    assert_eq!(
        found,
        [
            "$.system.* (number) only in the fixture",
            "$.system.uptime (number) only in the fixture",
            "$.system.* (string) only in the capture",
            "$.system.uptime (string) only in the capture"
        ]
    );
    assert!(!found.iter().any(|line| line.contains("Odd Key 9")
        || line.contains("planted")
        || line.contains("4711")));
}

/// Todo 19: the entries of a map keyed by name compare as one entry.
///
/// A small fixture with other names and the union of the captured fields matches; a field
/// no entry of the fixture has still differs, and the map's names never appear.
#[test]
fn entries_of_a_name_keyed_map_compare_as_one() {
    let captured = json!([{"component": {
        "planted-component-7": {"queued": true, "installed": "x"},
        "planted-component-8": {"queued": false, "size": "1"}
    }}]);
    let fixture = json!([{"component": {
        "component-1": {"queued": true, "installed": "y", "size": "2"}
    }}]);
    let missing = json!([{"component": {"component-1": {"queued": true}}}]);
    let keyed = &["$[].component"];

    let same = differences(&fixture, &captured, keyed, &[]);
    let found = differences(&missing, &captured, keyed, &[]);
    let unkeyed = differences(&fixture, &captured, &[], &[]);

    assert_eq!(same, Vec::<String>::new());
    assert_eq!(
        found,
        [
            "$[].component.*.installed (string) only in the capture",
            "$[].component.*.size (string) only in the capture"
        ]
    );
    assert_ne!(unkeyed, Vec::<String>::new());
    assert!(!found.iter().any(|line| line.contains("planted")));
}

/// Todo 23: a listed optional path may be absent from either side, nothing else may.
///
/// A path present on one side only fails unless the item lists it; a listed path with
/// another kind on each side still fails, and so does an unlisted path below a listed one.
#[test]
fn only_listed_optional_paths_may_be_one_sided() {
    let fixture = json!({"station": [{"mac": "m", "roam": "roam-1"}]});
    let without = json!({"station": [{"mac": "a"}]});
    let retyped = json!({"station": [{"mac": "a", "roam": 1_u8}]});
    let extra = json!({"station": [{"mac": "a", "roam": "r", "planted-field": true}]});
    let listed = optional_paths("show-associations");

    assert_eq!(listed, ["$.station[].roam"]);
    assert_eq!(
        differences(&fixture, &without, &[], listed),
        Vec::<String>::new()
    );
    assert_eq!(
        differences(&without, &fixture, &[], listed),
        Vec::<String>::new()
    );
    assert_eq!(
        differences(&fixture, &without, &[], &[]),
        ["$.station[].roam (string) only in the fixture"]
    );
    assert_eq!(
        differences(&fixture, &retyped, &[], listed),
        [
            "$.station[].roam (string) only in the fixture",
            "$.station[].roam (number) only in the capture"
        ]
    );
    assert_eq!(
        differences(&fixture, &extra, &[], listed),
        ["$.station[].planted-field (bool) only in the capture"]
    );
}

/// Todo 23: below a listed path that one side lacks nothing differs; where both sides have
/// it, a field below it on one side only still fails.
#[test]
fn paths_below_a_listed_optional_path_follow_it() {
    let entry = json!({"entry": [{"port": 1_u8, "to-port": "2"}]});
    let narrower = json!({"entry": [{"port": 1_u8}]});
    let listed = optional_paths("show-upnp-redirect");

    assert_eq!(listed, ["$.entry"]);
    assert_eq!(
        differences(&entry, &json!({}), &[], listed),
        Vec::<String>::new()
    );
    assert_eq!(
        differences(&entry, &narrower, &[], listed),
        ["$.entry[].to-port (string) only in the fixture"]
    );
    assert_eq!(
        differences(&json!({"entryway": 1_u8}), &json!({}), &[], listed),
        ["$.entryway (number) only in the fixture"]
    );
}
