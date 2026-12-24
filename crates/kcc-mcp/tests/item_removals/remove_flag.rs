//! A `remove: true` on an operation the item table does not list as removing is refused as
//! `invalid_arguments` before anything is planned, so a removal request is never carried out
//! as the add.

use alloc::collections::BTreeSet;

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Map, Value, json};

use crate::lab::{Lab, TestResult, admin};

/// The item table of the domain suite: the last column holds the removing members.
const ITEMS: &str = include_str!("../../../kcc-domain/tests/whole_config/item_ops.txt");

/// The members every call sets itself.
const RESERVED: [&str; 4] = ["host", "op", "confirm", "remove"];

/// The (tool, op) pairs the item table lists with a `+remove` member.
fn removing() -> BTreeSet<(String, String)> {
    ITEMS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split(" |").map(str::trim).nth(8))
        .filter_map(|cell| cell.strip_suffix("+remove"))
        .filter_map(|head| head.split_once(':'))
        .map(|(tool, op)| (tool.to_owned(), op.to_owned()))
        .collect()
}

/// A WireGuard-shaped key made at run time.
fn key() -> String {
    format!("{}B=", "A".repeat(42))
}

/// The JSON type a property of a tool's input schema takes, `null` apart.
fn kind(shape: &Value) -> Option<&str> {
    match shape.get("type")? {
        Value::String(name) => Some(name.as_str()),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .find(|name| *name != "null"),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => None,
    }
}

/// A value a call of `tool` could give `member`, so an add the flag fails to refuse is complete
/// enough to be carried out.
fn sample(tool: &str, member: &str, shape: &Value) -> Option<Value> {
    Some(match kind(shape)? {
        "boolean" => json!(true),
        "integer" => json!(25_u16),
        "array" => json!([30_u8, 6_u8, 62_u8]),
        "string" => json!(match (member, tool) {
            ("name", "kcc_vpn_clients_write") => "Wireguard7".to_owned(),
            ("name", "kcc_schedules_write") => "day".to_owned(),
            ("name", "kcc_storage_write") => "Media0".to_owned(),
            ("value", "kcc_schedules_write") => "start".to_owned(),
            ("value", _) => "192.0.2.0".to_owned(),
            ("mac" | "to_host", _) => "02:00:00:00:36:01".to_owned(),
            ("mask", _) => "255.255.255.0".to_owned(),
            ("public_key", _) => key(),
            ("interface" | "to_interface", _) => "Bridge0".to_owned(),
            ("address" | "begin" | "end" | "network" | "destination" | "gateway" | "source", _) =>
                "192.0.2.9".to_owned(),
            _ => "item-1".to_owned(),
        }),
        _ => return None,
    })
}

/// The call of `op` on `tool` with every member of the tool's schema set and `remove` on.
fn call(tool: &str, op: &str, schema: &Value) -> Value {
    let members = schema.get("properties").and_then(Value::as_object);
    let mut arguments: Map<String, Value> = members
        .into_iter()
        .flatten()
        .filter(|(member, _shape)| !RESERVED.contains(&member.as_str()))
        .filter_map(|(member, shape)| Some((member.clone(), sample(tool, member, shape)?)))
        .collect();
    arguments.extend([
        ("host".to_owned(), json!("lab-1")),
        ("op".to_owned(), json!(op)),
        ("confirm".to_owned(), json!(true)),
        ("remove".to_owned(), json!(true)),
    ]);
    Value::Object(arguments)
}

/// The parser lines the router of `lab` was sent, reads excluded; a line that holds a secret
/// is a write.
fn written(lab: &Lab) -> TestResult<usize> {
    Ok(lab
        .router("lab-1")?
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .map(|line| line.map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .filter(|line| line.as_ref().is_none_or(|text| !text.starts_with("show ")))
        .count())
}

/// Every write tool, every op of its `op` enum that the table does not list with a removing
/// member: a call with `remove: true` is `invalid_arguments` and the router is sent no write.
#[tokio::test]
#[expect(
    clippy::significant_drop_tightening,
    reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
)]
async fn remove_on_an_op_without_a_removal_is_refused_and_sends_nothing() -> TestResult {
    let fake = FakeRouter::builder(Profile::default()).build()?;
    let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
    for line in [
        "interface Wireguard7".to_owned(),
        format!("interface Wireguard7 wireguard peer {}", key()),
        "schedule day".to_owned(),
    ] {
        assert!(lab.router("lab-1")?.configure(&line), "{line}");
    }
    let removing = removing();
    let listed = lab.client.list_all_tools().await?;
    let mut seen = BTreeSet::new();
    let mut walked = 0_usize;
    let mut wrong = Vec::new();
    for tool in listed.iter().filter(|tool| tool.name.ends_with("_write")) {
        seen.extend([tool.name.to_string()]);
        let schema = Value::Object((*tool.input_schema).clone());
        let ops = schema
            .pointer("/properties/op/enum")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        for op in ops {
            if removing.contains(&(tool.name.to_string(), op.to_owned())) {
                continue;
            }
            let before = written(&lab)?;
            let reply = lab
                .call(&tool.name, call(&tool.name, op, &schema), false)
                .await?;
            let sent = written(&lab)?.saturating_sub(before);
            if reply.error() != Some("invalid_arguments") || sent != 0 {
                wrong.push(format!(
                    "{} {op}: {:?}, {sent} written",
                    tool.name,
                    reply.error()
                ));
            }
            walked = walked.saturating_add(1);
        }
    }
    lab.stop().await?;

    for (tool, _op) in &removing {
        assert!(seen.contains(tool), "{tool} is not a listed write tool");
    }
    assert!(walked > 0, "no op was walked");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}
