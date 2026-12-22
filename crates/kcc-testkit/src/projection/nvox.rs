//! The `nvox` node of `show rc`, in the shapes of a 5.1.10 router.
//!
//! Captured on a KN-1811 5.1.10: `sip.<id>` is a map of the lines; an option with one argument
//! the router names like the option (`login`, `domain`, `keepalive`) is the value itself and any
//! other is an object holding the value under the argument's name (`reg-timeout.timeout`,
//! `parallel.accept.accept`); a switch is `true`; `codec` is a list; `dect.handset[]` rows hold
//! the handset's `ipui` beside its options; `fxs.port.<id>` is a map; the DECT base keeps `pin`
//! and the SIP line its `password` as text. Assumed, because nothing captured has it: the
//! `profile` of a handset, the rows of `cadence-rule`, the options of a phone port beyond the
//! captured ones, the member names of an option the capture did not set and the incoming call
//! filter: `blacklist` and `whitelist` hold the text of their list under `map`, like `digit-map`.
//!
//! The node is absent (the router's "not found") while no line configures anything under `nvox`.

use serde_json::{Map, Value, json};

use super::matching;

/// The options whose value is an object holding it under the argument's name, with that name.
const NESTED: &[(&str, &str)] = &[
    ("audio-protocol", "protocol"),
    ("blacklist", "map"),
    ("digit-map", "map"),
    ("display-name", "name"),
    ("dtmf-mode", "mode"),
    ("reg-timeout", "timeout"),
    ("registration-first-retry", "timeout"),
    ("registration-retry", "timeout"),
    ("registration-uri", "uri"),
    ("session-timer", "timer"),
    ("session-timer-mode", "mode"),
    ("tls-security-mode", "mode"),
    ("echo-canc-mode", "mode"),
    ("pulse-dial-mode", "mode"),
    ("init-timer", "timer"),
    ("led-blinking-timer", "timer"),
    ("unmute-timer", "timer"),
    ("handset-poll-interval", "interval"),
    ("match-length", "length"),
    ("mid-timer", "timeout"),
    ("post-timer", "timeout"),
    ("pre-timer", "timeout"),
    ("intercom-cadence", "cadence"),
    ("paging-cadence", "cadence"),
    ("dial-digit-timer", "timer"),
    ("offhook-timer", "timer"),
    ("tcp-port", "port"),
    ("tls-port", "port"),
    ("udp-port", "port"),
    ("tcp-keepalive", "interval"),
    ("tls-keepalive", "interval"),
    ("td-timeout", "timeout"),
    ("stun-server", "stun"),
    ("outbound-proxy", "proxy"),
    ("forward", "number"),
    ("forward-schedule", "schedule"),
    ("dnd-schedule", "schedule"),
    ("forward-if-busy-schedule", "schedule"),
    ("forward-if-timeout-schedule", "schedule"),
    ("selection-id", "sel-id"),
    ("volume-rx", "volume"),
    ("volume-tx", "volume"),
    ("whitelist", "map"),
];

/// The options with several arguments, and the names of those.
const PAIRS: &[(&str, &[&str])] = &[
    (
        "echo-canc-thresholds",
        &["mute_threshold", "unmute_threshold"],
    ),
    ("forward-if-timeout", &["number", "timeout"]),
    ("cadence-rule", &["rule", "cadence", "digitmap"]),
    ("rtp-port", &["port", "end-port"]),
];

/// The value of the option `option` with the arguments `args`.
fn value(parent: &str, option: &str, args: &[String]) -> Value {
    // A router prints a word as typed: a number with a leading zero stays text.
    let number = |text: &String| {
        text.parse::<u64>()
            .ok()
            .filter(|parsed| parsed.to_string() == *text)
            .map_or_else(|| json!(text), Value::from)
    };
    if let Some((_, names)) = PAIRS.iter().find(|(word, _)| *word == option) {
        let given: Vec<&String> = args.iter().filter(|word| *word != "through").collect();
        let members: Map<String, Value> = names
            .iter()
            .zip(given)
            .map(|(name, word)| ((*name).to_owned(), number(word)))
            .collect();
        return Value::Object(members);
    }
    match (args, NESTED.iter().find(|(word, _)| *word == option)) {
        ([], _) => Value::Bool(true),
        ([only], Some((_, name))) => json!({ *name: number(only) }),
        ([only], None) if parent == "parallel" => json!({ option: only }),
        ([only], None) => number(only),
        (many, _) => Value::Array(many.iter().map(|word| json!(word)).collect()),
    }
}

/// Puts the option `words` (its keyword, then its arguments) into `node`. The rows of a list
/// option (`codec`, `cadence-rule`) are appended; any other option replaces its value.
fn put(node: &mut Map<String, Value>, parent: &str, words: &[String]) {
    let [option, args @ ..] = words else {
        return;
    };
    let value = value(parent, option, args);
    if matches!(option.as_str(), "codec" | "cadence-rule") {
        let row = if option == "codec" {
            args.first().map_or(Value::Null, |word| json!(word))
        } else {
            value
        };
        let rows = node.entry(option.clone()).or_insert_with(|| json!([]));
        if let Some(list) = rows.as_array_mut() {
            list.push(row);
        }
    } else {
        drop(node.insert(option.clone(), value));
    }
}

/// Runs `act` on the map at `path` below `node`, making the maps on the way.
fn within(
    node: &mut Map<String, Value>,
    path: &[&str],
    act: &mut dyn FnMut(&mut Map<String, Value>),
) {
    let Some((first, rest)) = path.split_first() else {
        act(node);
        return;
    };
    let slot = node.entry(*first).or_insert_with(|| json!({}));
    if !slot.is_object() {
        *slot = json!({});
    }
    if let Value::Object(inner) = slot {
        within(inner, rest, act);
    }
}

/// The `nvox` node, or `None` while nothing is configured under it.
pub(super) fn node(lines: &[Vec<String>]) -> Option<Value> {
    let mut root = Map::new();
    let mut handsets: Vec<Map<String, Value>> = Vec::new();
    for words in matching(lines, &["nvox"]) {
        match words {
            [sip, id, tail @ ..] if sip == "sip" => {
                within(&mut root, &["sip", id], &mut |entry| {
                    put(entry, "sip", tail);
                });
            }
            [fxs, port, id, tail @ ..] if fxs == "fxs" && port == "port" => {
                within(&mut root, &["fxs", "port", id], &mut |entry| {
                    put(entry, "port", tail);
                });
            }
            [dect, base, tail @ ..] if dect == "dect" && base == "base" => {
                within(&mut root, &["dect", "base"], &mut |entry| {
                    put(entry, "base", tail);
                });
            }
            [dect, handset, ipui, tail @ ..] if dect == "dect" && handset == "handset" => {
                let position = handsets
                    .iter()
                    .position(|row| row.get("ipui") == Some(&json!(ipui)));
                if position.is_none() {
                    handsets.push(Map::from_iter([("ipui".to_owned(), json!(ipui))]));
                }
                let index = position.unwrap_or_else(|| handsets.len().saturating_sub(1));
                if let Some(members) = handsets.get_mut(index) {
                    put(members, "handset", tail);
                }
            }
            [family, tail @ ..] if !tail.is_empty() => {
                within(&mut root, &[family], &mut |entry| put(entry, family, tail));
            }
            _ => {}
        }
    }
    if !handsets.is_empty() {
        let rows: Vec<Value> = handsets.into_iter().map(Value::Object).collect();
        within(&mut root, &["dect"], &mut |entry| {
            drop(entry.insert("handset".to_owned(), Value::Array(rows.clone())));
        });
    }
    (!root.is_empty()).then_some(Value::Object(root))
}
