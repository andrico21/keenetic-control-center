//! Projections of the system options.
//!
//! The `show rc` shapes of a KN-1811 on 5.1.10 captured for caption, zRAM, buttons, USB ports,
//! named settings, the accelerator, conntrack limits and the CDN mode, and the dynamic `show`
//! answers that follow them.
//!
//! Captured: `show rc system caption` `{template}`, `show rc system zram` `{}`, `show rc
//! system button` `[{button, action, handler}]`, `show rc system usb` `[{port}]`, `show rc
//! system set` `{<name>: {value}}`, `show rc ppe` `[{engine}]`, `show rc ip conntrack`,
//! `show rc cloud webui cdn` `{mode}`, `show system caption` `{template, value}` and `show
//! system zram` `{enabled}`. Assumed: a zRAM size as `size`, a USB port's cut power as
//! `power.shutdown`.

use serde_json::{Map, Value, json};

use super::{empty_object, insert_path, matching};

/// Adds the root-level option nodes to the `show rc` tree.
pub(super) fn extend(root: &mut Map<String, Value>, lines: &[Vec<String>]) {
    let engines: Vec<Value> = matching(lines, &["ppe"])
        .filter_map(|words| match words {
            [engine] => Some(json!({"engine": engine})),
            _ => None,
        })
        .collect();
    if !engines.is_empty() {
        insert_path(root, &["ppe"], Value::Array(engines));
    }
    if let Some(mode) = matching(lines, &["cloud", "webui", "cdn"]).find_map(|words| match words {
        [mode] => Some(mode.clone()),
        _ => None,
    }) {
        insert_path(root, &["cloud", "webui", "cdn"], json!({"mode": mode}));
    }
    let limits = conntrack(lines);
    if limits.as_object().is_some_and(|object| !object.is_empty()) {
        insert_path(root, &["ip", "conntrack"], limits);
    }
}

/// The `ip conntrack` limits the lines configure.
fn conntrack(lines: &[Vec<String>]) -> Value {
    let mut limits = Map::new();
    for words in matching(lines, &["ip", "conntrack"]) {
        match words {
            [entry, count] if entry == "max-entries" => {
                insert_path(&mut limits, &["max-entries"], number(count));
            }
            [lockout, disable] if lockout == "lockout" && disable == "disable" => {
                insert_path(&mut limits, &["lockout", "disable"], json!(true));
            }
            [lockout, duration, count] if lockout == "lockout" && duration == "duration" => {
                insert_path(&mut limits, &["lockout", "duration"], number(count));
            }
            [lockout, threshold, public, count]
                if lockout == "lockout" && threshold == "threshold" && public == "public" =>
            {
                insert_path(
                    &mut limits,
                    &["lockout", "threshold", "public"],
                    number(count),
                );
            }
            [sweep, threshold, count] if sweep == "sweep" && threshold == "threshold" => {
                insert_path(&mut limits, &["sweep", "threshold"], number(count));
            }
            _ => {}
        }
    }
    Value::Object(limits)
}

/// A router count as a JSON number.
fn number(text: &str) -> Value {
    text.parse::<u64>().map_or(Value::Null, Value::from)
}

/// Adds the option members of `show rc system`.
pub(super) fn system_fields(fields: &mut Map<String, Value>, lines: &[Vec<String>]) {
    let mut buttons = Vec::new();
    let mut ports = Vec::new();
    let mut named = Map::new();
    for words in matching(lines, &["system"]) {
        match words {
            [caption, template] if caption == "caption" => {
                drop(fields.insert("caption".to_owned(), json!({"template": template})));
            }
            [zram] if zram == "zram" => {
                drop(fields.insert("zram".to_owned(), json!({})));
            }
            [zram, size] if zram == "zram" => {
                drop(fields.insert("zram".to_owned(), json!({"size": number(size)})));
            }
            [button, name, on, action, doing, handler]
                if button == "button" && on == "on" && doing == "do" =>
            {
                buttons.push(json!({"button": name, "action": action, "handler": handler}));
            }
            [usb, port, power, shutdown]
                if usb == "usb" && power == "power" && shutdown == "shutdown" =>
            {
                ports.push(json!({"port": port, "power": {"shutdown": true}}));
            }
            [set, name, value] if set == "set" => {
                drop(named.insert(name.clone(), json!({"value": value})));
            }
            _ => {}
        }
    }
    if !buttons.is_empty() {
        drop(fields.insert("button".to_owned(), Value::Array(buttons)));
    }
    if !ports.is_empty() {
        drop(fields.insert("usb".to_owned(), Value::Array(ports)));
    }
    if !named.is_empty() {
        drop(fields.insert("set".to_owned(), Value::Object(named)));
    }
}

/// The dynamic `show` answer for `path` over its fixture, when `path` is one of the
/// option reads.
pub(super) fn show(lines: &[Vec<String>], path: &str, fixture: Option<&Value>) -> Option<Value> {
    match path {
        "system/caption" => Some(caption(lines, fixture)),
        "system/zram" => Some(if matching(lines, &["system", "zram"]).next().is_some() {
            json!({"enabled": true})
        } else {
            fixture
                .cloned()
                .unwrap_or_else(|| json!({"enabled": false}))
        }),
        "ip/conntrack/lockout" => Some(lockout(lines, fixture)),
        "system/backup/status" => Some(backup_status(lines, fixture)),
        "led/bindings" => Some(led_bindings(lines, fixture?)),
        "button/bindings" => Some(button_bindings(lines, fixture?)),
        _ => None,
    }
}

/// `show system caption`: the configured template and the caption it shows, else the
/// fixture, else the router's default.
fn caption(lines: &[Vec<String>], fixture: Option<&Value>) -> Value {
    let Some(template) =
        matching(lines, &["system", "caption"]).find_map(|words| words.first().cloned())
    else {
        return fixture
            .cloned()
            .unwrap_or_else(|| json!({"template": "default", "value": "caption-1"}));
    };
    let value = match template.as_str() {
        "hostname" => "host-1",
        "hwid" => "hwid-1",
        "product" => "product-1",
        _ => "caption-1",
    };
    json!({"template": template, "value": value})
}

/// `show ip conntrack lockout`: the lockout over its fixture, with the configured limits.
fn lockout(lines: &[Vec<String>], fixture: Option<&Value>) -> Value {
    let mut answer = fixture.cloned().unwrap_or_else(empty_object);
    let limits = conntrack(lines);
    let Some(fields) = answer.as_object_mut() else {
        return answer;
    };
    drop(fields.insert(
        "enabled".to_owned(),
        json!(limits.pointer("/lockout/disable").is_none()),
    ));
    if let Some(entries) = limits.get("max-entries") {
        drop(fields.insert("max-size".to_owned(), entries.clone()));
    }
    answer
}

/// `show system backup status`: whether a backup password line is configured, over the
/// fixture's restore state, else `NO_CONFIGURATION`.
fn backup_status(lines: &[Vec<String>], fixture: Option<&Value>) -> Value {
    let state = fixture
        .and_then(|found| found.get("state"))
        .cloned()
        .unwrap_or_else(|| json!("NO_CONFIGURATION"));
    json!({
        "password-set": matching(lines, &["system", "backup", "password", "set"]).next().is_some(),
        "state": state,
    })
}

/// `show led bindings`: each LED shows its configured control, else its default.
fn led_bindings(lines: &[Vec<String>], fixture: &Value) -> Value {
    let mut answer = fixture.clone();
    for row in answer
        .get_mut("binding")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let led = row
            .get("led")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let shown = matching(lines, &["system", "led", &led, "indicate"])
            .find_map(|words| words.first().cloned())
            .or_else(|| {
                row.get("default_control")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        if let (Some(control), Some(fields)) = (shown, row.as_object_mut()) {
            drop(fields.insert("active_control".to_owned(), Value::String(control)));
        }
    }
    answer
}

/// `show button bindings`: each press runs its configured handler, else its default.
fn button_bindings(lines: &[Vec<String>], fixture: &Value) -> Value {
    let mut answer = fixture.clone();
    for row in answer
        .get_mut("binding")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let text = |key: &str| {
            row.get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let (button, action) = (text("button"), text("action"));
        let shown = matching(lines, &["system", "button", &button, "on", &action, "do"])
            .find_map(|words| words.first().cloned())
            .or_else(|| {
                row.get("default_handler")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        if let (Some(handler), Some(fields)) = (shown, row.as_object_mut()) {
            drop(fields.insert("active_handler".to_owned(), Value::String(handler)));
        }
    }
    answer
}
