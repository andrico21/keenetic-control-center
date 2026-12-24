//! DNS projections in the shapes of a 5.1.10 router.
//!
//! `show rc dns-proxy` keeps each encrypted upstream as an object whose members are the
//! catalog's argument names (`address`, `port` as a number, `fqdn`, `interface` for TLS:
//! captured; `url`, `format` for HTTPS: observed once on KN-1811 5.1.10, not in the retained
//! captures), and only the arguments the line gives; `hash` and `domain` follow the same
//! rule (assumed). A protocol without upstreams has no member. `rebind-protect` is the
//! keyword of its line set `true` (captured as `{"auto": true}`), and absent without a line.
//! `show rc ip name-server` rows are `{address, domain, interface}` with only the given
//! arguments; an empty domain stays an empty string. `show dns-proxy` answers
//! `proxy-status` rows whose `proxy-tls.server-tls` and `proxy-https.server-https` list the
//! upstreams with every field as text (`""` when unset) and the port as a number.

use serde_json::{Map, Value, json};

use super::matching;

/// The keywords that start an optional argument pair of a TLS upstream line, with the
/// member (the catalog's argument name) each pair fills.
const TLS_PAIRS: &[(&str, &str)] = &[
    ("sni", "fqdn"),
    ("spki", "hash"),
    ("on", "interface"),
    ("domain", "domain"),
];

/// The same for an HTTPS upstream line, whose catalog form is `sni <hash>`.
const HTTPS_PAIRS: &[(&str, &str)] = &[("sni", "hash"), ("on", "interface"), ("domain", "domain")];

/// The TLS port the router uses when a line gives none.
const DEFAULT_PORT: u16 = 853;

/// Projects the `dns-proxy` node of `show rc`: the encrypted upstreams that are configured and
/// the rebind protection.
pub(super) fn configured(lines: &[Vec<String>]) -> Value {
    let mut proxy = Map::new();
    let tls: Vec<Value> = matching(lines, &["dns-proxy", "tls", "upstream"])
        .filter_map(tls_row)
        .map(Value::Object)
        .collect();
    let https: Vec<Value> = matching(lines, &["dns-proxy", "https", "upstream"])
        .filter_map(https_row)
        .map(Value::Object)
        .collect();
    for (kind, rows) in [("tls", tls), ("https", https)] {
        if !rows.is_empty() {
            drop(proxy.insert(kind.to_owned(), json!({ "upstream": rows })));
        }
    }
    if let Some(mode) =
        matching(lines, &["dns-proxy", "rebind-protect"]).find_map(|words| words.first())
    {
        let member = Map::from_iter([(mode.clone(), Value::Bool(true))]);
        drop(proxy.insert("rebind-protect".to_owned(), Value::Object(member)));
    }
    let mut filter = Map::new();
    if let Some(assign) = filter_assignments(lines) {
        drop(filter.insert("assign".to_owned(), assign));
    }
    if let Some(profiles) = filter_profiles(lines) {
        drop(filter.insert("profile".to_owned(), profiles));
    }
    if !filter.is_empty() {
        drop(proxy.insert("filter".to_owned(), Value::Object(filter)));
    }
    Value::Object(proxy)
}

/// The `filter.profile` rows `{name, description}` of the custom profiles (assumed shape:
/// the capture holds no profile); `None` without one.
fn filter_profiles(lines: &[Vec<String>]) -> Option<Value> {
    let mut rows: Vec<Map<String, Value>> = Vec::new();
    for words in matching(lines, &["dns-proxy", "filter", "profile"]) {
        let Some((name, rest)) = words.split_first() else {
            continue;
        };
        if !rows.iter().any(|row| row.get("name") == Some(&json!(name))) {
            rows.push(Map::from_iter([("name".to_owned(), json!(name))]));
        }
        if let ([keyword, text], Some(row)) = (
            rest,
            rows.iter_mut()
                .find(|row| row.get("name") == Some(&json!(name))),
        ) && keyword == "description"
        {
            drop(row.insert("description".to_owned(), json!(text)));
        }
    }
    (!rows.is_empty()).then(|| Value::Array(rows.into_iter().map(Value::Object).collect()))
}

/// The `filter.assign` members of `show rc dns-proxy`: for a host or an interface, the rows
/// `{host|interface, profile|preset}` of its profile and preset assignments; `None` while the
/// router assigns nothing.
fn filter_assignments(lines: &[Vec<String>]) -> Option<Value> {
    let mut assign = Map::new();
    for words in matching(lines, &["dns-proxy", "filter", "assign"]) {
        let [target, kind, key, name] = words else {
            continue;
        };
        if !matches!(target.as_str(), "host" | "interface")
            || !matches!(kind.as_str(), "profile" | "preset")
        {
            continue;
        }
        let by_target = assign
            .entry(target.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let rows = by_target
            .as_object_mut()
            .map(|members| members.entry(kind.clone()).or_insert_with(|| json!([])))
            .and_then(Value::as_array_mut);
        if let Some(list) = rows {
            list.push(json!({ target.as_str(): key, kind.as_str(): name }));
        }
    }
    (!assign.is_empty()).then_some(Value::Object(assign))
}

/// The `ip name-server` rows of `show rc`, or `None` when none is configured.
pub(super) fn name_servers(lines: &[Vec<String>]) -> Option<Value> {
    let rows: Vec<Value> = matching(lines, &["ip", "name-server"])
        .filter_map(|words| {
            let (address, rest) = words.split_first()?;
            let mut row = Map::new();
            drop(row.insert("address".to_owned(), json!(address)));
            if let Some((domain, tail)) = rest.split_first() {
                drop(row.insert("domain".to_owned(), json!(domain)));
                if let [on, interface] = tail
                    && on == "on"
                {
                    drop(row.insert("interface".to_owned(), json!(interface)));
                }
            }
            Some(Value::Object(row))
        })
        .collect();
    (!rows.is_empty()).then_some(Value::Array(rows))
}

/// Projects `show dns-proxy`: one `proxy-status` row listing every configured upstream.
pub(super) fn shown(lines: &[Vec<String>]) -> Value {
    let text =
        |row: &Map<String, Value>, key: &str| row.get(key).cloned().unwrap_or_else(|| json!(""));
    let tls: Vec<Value> = matching(lines, &["dns-proxy", "tls", "upstream"])
        .filter_map(tls_row)
        .map(|row| {
            json!({"address": text(&row, "address"),
                "port": row.get("port").cloned().unwrap_or_else(|| json!(DEFAULT_PORT)),
                "sni": text(&row, "fqdn"), "spki": text(&row, "hash"),
                "interface": text(&row, "interface"), "domain": text(&row, "domain")})
        })
        .collect();
    let https: Vec<Value> = matching(lines, &["dns-proxy", "https", "upstream"])
        .filter_map(https_row)
        .map(|row| {
            json!({"uri": text(&row, "url"),
                "format": row.get("format").cloned().unwrap_or_else(|| json!("dnsm")),
                "spki": text(&row, "hash"), "interface": text(&row, "interface"),
                "domain": text(&row, "domain")})
        })
        .collect();
    let servers = |key: &str, rows: Vec<Value>| {
        if rows.is_empty() {
            json!({})
        } else {
            json!({ key: rows })
        }
    };
    json!({"proxy-status": [{
        "proxy-name": "System",
        "proxy-config": "proxy-config-0",
        "proxy-stat": "proxy-stat-0",
        "proxy-tls": servers("server-tls", tls),
        "proxy-tls-filters": {"server-tls": []},
        "proxy-https": servers("server-https", https),
        "proxy-https-filters": {"server-https": []},
    }]})
}

/// The `show rc` row of one `dns-proxy tls upstream` line.
fn tls_row(words: &[String]) -> Option<Map<String, Value>> {
    let (address, mut rest) = words.split_first()?;
    let mut row = Map::new();
    drop(row.insert("address".to_owned(), json!(address)));
    if let Some((port, tail)) = rest.split_first()
        && let Ok(number) = port.parse::<u16>()
    {
        drop(row.insert("port".to_owned(), json!(number)));
        rest = tail;
    }
    pairs(&mut row, rest, TLS_PAIRS).then_some(row)
}

/// The `show rc` row of one `dns-proxy https upstream` line.
fn https_row(words: &[String]) -> Option<Map<String, Value>> {
    let (url, mut rest) = words.split_first()?;
    let mut row = Map::new();
    drop(row.insert("url".to_owned(), json!(url)));
    if let Some((format, tail)) = rest.split_first()
        && matches!(format.as_str(), "dnsm" | "json")
    {
        drop(row.insert("format".to_owned(), json!(format)));
        rest = tail;
    }
    pairs(&mut row, rest, HTTPS_PAIRS).then_some(row)
}

/// Adds the optional `keyword value` pairs of `rest` named in `known` to `row`; `false`
/// for any other word.
fn pairs(row: &mut Map<String, Value>, rest: &[String], known: &[(&str, &str)]) -> bool {
    rest.chunks(2).all(|pair| match pair {
        [keyword, value] => known
            .iter()
            .find(|(word, _)| word == keyword)
            .map(|(_, member)| drop(row.insert((*member).to_owned(), json!(value))))
            .is_some(),
        _ => false,
    })
}
