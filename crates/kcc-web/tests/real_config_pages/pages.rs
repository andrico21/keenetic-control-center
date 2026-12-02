//! The pages of `pages.txt` with the items each must show, the replay source, the grown tables
//! and the report file.

use std::{env, fs::OpenOptions, io::Write as _, path::PathBuf};

use kcc_testkit::capture::replay::Replay;
use serde_json::Value;

use crate::{columns, sources, support::outcome::TestResult};

/// The page table: `<path> | <source> | <item kinds> | <remove>`.
pub(crate) const PAGES: &str = include_str!("pages.txt");

/// The replayed source: the capture when `KCC_LIVE_CAPTURE_DIR` is set.
///
/// # Errors
///
/// The capture or the committed fixtures cannot be read.
pub(crate) fn source() -> TestResult<Replay> {
    Ok(match env::var_os("KCC_LIVE_CAPTURE_DIR") {
        Some(directory) => Replay::load(&PathBuf::from(directory))?,
        None => Replay::committed()?,
    })
}

/// The number of items at `pointer` of `value`.
fn count(value: &Value, pointer: &str) -> usize {
    match value.pointer(pointer) {
        Some(Value::Array(rows)) => rows.len(),
        Some(Value::Object(members)) => members.len(),
        Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)) | None => 0,
    }
}

/// One table page: its path, the items it must show (`None` without a source) and the
/// router's rows for them.
pub(crate) struct Page {
    /// Path of the page.
    pub path: String,
    /// The number of items the configuration has.
    pub wanted: Option<usize>,
    /// The router's rows of those items.
    pub rows: Vec<Value>,
}

/// The pages of the table with the items each must show.
pub(crate) fn pages(replay: &Replay) -> Vec<Page> {
    let rc = replay.rc_tree();
    let mut found: Vec<Page> = PAGES
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.splitn(4, " | ");
            let (path, expression) = (fields.next()?, fields.next()?);
            let found = sources::items(replay, &rc, expression.trim());
            Some(Page {
                path: path.trim().to_owned(),
                wanted: found.as_ref().map(|items| items.count),
                rows: found.map_or_default(|items| items.rows),
            })
        })
        .collect();
    for (name, node) in rc
        .get("interface")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(name, _)| name.starts_with("Wireguard"))
    {
        found.push(Page {
            path: format!("/ui/r/home/vpn/peers/{name}"),
            wanted: Some(count(node, "/wireguard/peer")),
            rows: node
                .pointer("/wireguard/peer")
                .map_or_default(|peers| columns::rows(peers).into_iter().cloned().collect()),
        });
    }
    found
}

/// Appends `section` to the report file `KCC_COVERAGE_REPORT` names, when it is set.
///
/// # Errors
///
/// The file cannot be written.
pub(crate) fn report(section: &str) -> TestResult {
    let Some(path) = env::var_os("KCC_COVERAGE_REPORT") else {
        return Ok(());
    };
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(section.as_bytes())?;
    Ok(file.write_all(b"\n")?)
}

/// The rows a table must hold to run past the pager of its page (a page shows 50).
const PAST_THE_PAGER: usize = 130;

/// The tables the pager checks grow in: the clients (`show ip hotspot`) and the ARP table.
const PAGED: [(&str, &str); 2] = [("show-ip-hotspot", "/host"), ("show-ip-arp", "")];

/// `replay` with each table of [`PAGED`] that fits on one page grown to [`PAST_THE_PAGER`] rows
/// of synthetic identities, so a committed run follows the pager as the capture does.
///
/// The expected count of a page comes from the grown rows, and a capture whose tables
/// already run past a page is left as it is.
pub(crate) fn grown(replay: Replay) -> Replay {
    let mut grown = replay;
    for (name, pointer) in PAGED {
        let Some(mut table) = grown.json(name).cloned() else {
            continue;
        };
        let Some(Value::Array(rows)) = table.pointer_mut(pointer) else {
            continue;
        };
        if rows.len() >= PAST_THE_PAGER.saturating_div(2) {
            continue;
        }
        let template = rows.first().cloned().unwrap_or_default();
        while rows.len() < PAST_THE_PAGER {
            let number = rows.len();
            let mut row = template.clone();
            if let Some(object) = row.as_object_mut() {
                let mac = format!(
                    "02:00:00:00:{:02x}:{:02x}",
                    number.saturating_div(256),
                    number.rem_euclid(256)
                );
                for member in ["mac", "via"] {
                    if object.contains_key(member) {
                        drop(object.insert(member.to_owned(), Value::String(mac.clone())));
                    }
                }
                if object.contains_key("ip") {
                    drop(object.insert(
                        "ip".to_owned(),
                        Value::String(format!("198.51.100.{}", number.rem_euclid(250))),
                    ));
                }
            }
            rows.push(row);
        }
        grown = grown.with_json(name, table);
    }
    grown
}
