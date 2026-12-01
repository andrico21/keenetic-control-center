//! Real-size read answers for the fake router and a walker that follows a read's pages.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test support fails a test by an error or an assertion"
)]

use alloc::collections::BTreeSet;

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Map, Value, json};

use crate::lab::{Lab, TestResult};

/// The default `max_result_bytes`.
pub(crate) const CAP: usize = 32 * 1024;

/// Members a result may carry next to `value`.
pub(crate) const ENVELOPE: [&str; 10] = [
    "op",
    "value",
    "offset",
    "total",
    "kept",
    "next_cursor",
    "truncated",
    "bytes",
    "oversized_row",
    "request_id",
];

/// The real-shape hotspot fixture.
const HOTSPOT: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json");

/// The real-shape continued `components list` fixture.
const COMPONENTS: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/components-list.json");

/// The synthetic MAC of client `index`.
fn mac(index: usize) -> String {
    let high = index
        .checked_div(256)
        .unwrap_or_default()
        .saturating_add(0x40);
    let low = index.checked_rem(256).unwrap_or_default();
    format!("02:00:00:00:{high:02x}:{low:02x}")
}

/// A fake whose hotspot lists `count` clients of the real row shape, each with `extra`.
pub(crate) fn clients_router(count: usize, extra: &Map<String, Value>) -> TestResult<FakeRouter> {
    let hotspot: Value = serde_json::from_str(HOTSPOT)?;
    let row = hotspot
        .pointer("/host/0")
        .and_then(Value::as_object)
        .ok_or("no hotspot row")?;
    let hosts = (0..count)
        .map(|index| {
            let mut host = row.clone();
            host.extend(extra.clone());
            drop(host.insert("mac".to_owned(), json!(mac(index))));
            drop(host.insert(
                "ip".to_owned(),
                json!(format!(
                    "192.0.2.{}",
                    index.checked_rem(250).unwrap_or_default()
                )),
            ));
            drop(host.insert("name".to_owned(), json!(format!("host-{index}"))));
            drop(host.insert("hostname".to_owned(), json!(format!("host-{index}"))));
            Value::Object(host)
        })
        .collect::<Vec<_>>();
    Ok(FakeRouter::builder(Profile::default())
        .show_fixture("ip/hotspot", json!({"host": hosts}))
        .build()?)
}

/// A fake answering `components list` with `count` components of about 2 KB each, the
/// real per-row size.
pub(crate) fn components_router(count: usize) -> TestResult<FakeRouter> {
    let mut answers: Vec<Value> = serde_json::from_str(COMPONENTS)?;
    let list = answers
        .last_mut()
        .and_then(Value::as_object_mut)
        .ok_or("no list answer")?;
    let template = list
        .get("component")
        .and_then(|components| components.get("component-1"))
        .cloned()
        .ok_or("no component")?;
    let components = (0..count)
        .map(|index| {
            let mut component = template.clone();
            for text in ["description", "details"] {
                if let Some(Value::Object(languages)) = component.get_mut(text) {
                    for (language, value) in languages.iter_mut() {
                        *value = json!(format!("{text}-{index}-{language} {}", "t".repeat(60)));
                    }
                }
            }
            (format!("component-{index}"), component)
        })
        .collect::<Map<_, _>>();
    drop(list.insert("component".to_owned(), Value::Object(components)));
    Ok(FakeRouter::builder(Profile::default())
        .continued_fixture("components/list", answers)
        .build()?)
}

/// A fake whose `show dns-proxy` answer holds `count` proxy rows of about 1 KB each.
///
/// The rows sit under `proxy-list`, an object answer with a bulky list that the read does
/// not page (the fake projects `proxy-status` from its configuration, so the list sits
/// under another key).
pub(crate) fn dns_proxy_router(count: usize) -> TestResult<FakeRouter> {
    let proxies = (0..count)
        .map(|index| {
            json!({
                "proxy-name": format!("proxy-{index}"),
                "proxy-config": "c".repeat(1000),
                "proxy-stat": "enabled"
            })
        })
        .collect::<Vec<_>>();
    Ok(FakeRouter::builder(Profile::default())
        .show_fixture("dns-proxy", json!({"proxy-list": proxies}))
        .build()?)
}

/// The rows of one read result: `value`, or `value.rows` of a sessions page.
pub(crate) fn rows(value: &Value) -> TestResult<&Vec<Value>> {
    value
        .get("value")
        .and_then(|inner| inner.as_array().or_else(|| inner.get("rows")?.as_array()))
        .ok_or_else(|| format!("no rows: {value}").into())
}

/// Every page of `tool` from `arguments`, following `next_cursor` until a page has none.
///
/// Each next call passes the previous `next_cursor` as `position` (`cursor`, or the NAT
/// `offset` as a number). Every page fits the default cap and carries only envelope
/// members.
pub(crate) async fn walk(
    lab: &Lab,
    tool: &str,
    arguments: &Value,
    position: &str,
) -> TestResult<Vec<Value>> {
    let mut pages = Vec::new();
    let mut next = None::<String>;
    loop {
        let mut call = arguments.clone();
        if let (Some(cursor), Value::Object(members)) = (&next, &mut call) {
            let given = if position == "offset" {
                json!(cursor.parse::<u32>()?)
            } else {
                json!(cursor)
            };
            drop(members.insert(position.to_owned(), given));
        }
        let page = lab.call(tool, call, false).await?.value()?.clone();
        assert!(page.to_string().len() <= CAP, "page over the cap");
        let members = page.as_object().ok_or("page is not an object")?;
        let extra: BTreeSet<_> = members
            .keys()
            .filter(|key| !ENVELOPE.contains(&key.as_str()))
            .collect();
        assert!(extra.is_empty(), "members next to value: {extra:?}");
        next = page
            .get("next_cursor")
            .and_then(Value::as_str)
            .map(str::to_owned);
        pages.push(page);
        if next.is_none() || pages.len() > 500 {
            return Ok(pages);
        }
    }
}

/// The `key` member of every row of `pages`, asserting no row repeats.
pub(crate) fn distinct(pages: &[Value], key: &str) -> TestResult<BTreeSet<String>> {
    let mut seen = BTreeSet::new();
    for page in pages {
        for row in rows(page)? {
            let member = row.get(key).ok_or_else(|| format!("no {key}"))?.to_string();
            assert!(seen.insert(member), "a {key} repeats across pages");
        }
    }
    Ok(seen)
}
