//! Secret-safe JSON projections of mutable CLI configuration.

mod access;
mod access_list;
mod apps;
mod dns;
mod dns_entries;
mod dyndns;
mod entware;
mod hosts;
mod hotspot_filter;
mod hotspot_policy;
mod interface;
mod management;
mod mesh;
mod mesh_settings;
mod monitor;
mod net_rows;
mod ntce;
mod ntp;
mod nvox;
mod options;
mod policy;
mod remote;
mod schedule;
mod segment_options;
mod service;
mod system;
mod tracking;
mod vpn_server;
mod wlan;

use kcc_config::config_text::{Ast, Token, flatten};
use serde_json::{Map, Value, json};

use self::{
    hosts::{hotspot, leases, users},
    interface::interfaces,
    system::{clock_show, system, system_show},
};

/// Builds mutable `show rc` or `show sc` fields.
pub(super) fn configuration(ast: &Ast) -> Value {
    let command_lines = lines(ast);
    let mut root = Map::new();
    insert_path(
        &mut root,
        &["ip", "dhcp", "host"],
        dhcp_hosts(&command_lines),
    );
    insert_path(
        &mut root,
        &["ip", "route"],
        net_rows::routes(&command_lines),
    );
    insert_path(
        &mut root,
        &["ipv6", "route"],
        net_rows::routes_v6(&command_lines),
    );
    insert_path(
        &mut root,
        &["ip", "static"],
        net_rows::forwards(&command_lines),
    );
    insert_path(&mut root, &["ip", "nat"], net_rows::nat(&command_lines));
    insert_path(
        &mut root,
        &["ip", "policy"],
        policy::project(&command_lines),
    );
    insert_path(&mut root, &["dns-proxy"], dns::configured(&command_lines));
    if let Some(servers) = dns::name_servers(&command_lines) {
        insert_path(&mut root, &["ip", "name-server"], servers);
    }
    if let Some(rows) = dns_entries::routes(&command_lines) {
        insert_path(&mut root, &["dns-proxy", "route"], rows);
    }
    if let Some(rows) = dns_entries::hosts(&command_lines) {
        insert_path(&mut root, &["ip", "host"], rows);
    }
    if let Some(groups) = dns_entries::object_groups(&command_lines) {
        insert_path(&mut root, &["object-group"], groups);
    }
    entware::extend(&mut root, &command_lines);
    if let Some(profiles) = dyndns::project(&command_lines) {
        insert_path(&mut root, &["dyndns"], profiles);
    }
    insert_path(&mut root, &["user"], users(&command_lines));
    insert_path(&mut root, &["service"], service::project(&command_lines));
    insert_path(&mut root, &["system"], system(&command_lines));
    insert_path(
        &mut root,
        &["access-list"],
        access_list::project(&command_lines),
    );
    insert_path(&mut root, &["interface"], interfaces(&command_lines));
    if let Some(found) = tracking::node(&command_lines) {
        insert_path(&mut root, &["track"], found);
    }
    let networks = wlan::project(&command_lines);
    if !networks.is_empty() {
        insert_path(&mut root, &["mws", "wlan"], Value::Object(networks));
    }
    mesh_settings::extend_mws(&mut root, &command_lines);
    mesh_settings::extend_components(&mut root, &command_lines);
    management::extend(&mut root, &command_lines);
    remote::extend(&mut root, &command_lines);
    vpn_server::extend(&mut root, &command_lines);
    insert_path(&mut root, &["ntp"], ntp::project(&command_lines));
    if let Some(found) = ntce::node(&command_lines) {
        insert_path(&mut root, &["ntce"], found);
    }
    apps::extend(&mut root, &command_lines);
    if let Some(found) = nvox::node(&command_lines) {
        insert_path(&mut root, &["nvox"], found);
    }
    if let Some(found) = access::project(&command_lines) {
        insert_path(&mut root, &["access"], found);
    }
    options::extend(&mut root, &command_lines);
    insert_path(
        &mut root,
        &["schedule"],
        schedule::configured(&command_lines),
    );
    insert_path(
        &mut root,
        &["ip", "hotspot"],
        hotspot_policy::project(&command_lines),
    );
    if let Some(filter) = hotspot_filter::node(&command_lines) {
        insert_path(&mut root, &["ip", "hotspot", "filter"], filter);
    }
    options(&mut root, &command_lines);
    Value::Object(root)
}

/// Lists the custom DNS filter profile `name` in `tree` without any line of it, as the
/// router keeps a removed one.
pub(crate) fn list_filter_profile(tree: &mut Value, name: &str) {
    let mut node = tree;
    for member in ["dns-proxy", "filter", "profile", name] {
        let Some(members) = node.as_object_mut() else {
            return;
        };
        node = members
            .entry(member.to_owned())
            .or_insert_with(empty_object);
    }
    if let Some(profile) = node.as_object_mut() {
        let _listed: &mut Value = profile
            .entry("intercept".to_owned())
            .or_insert_with(|| json!({"enable": true}));
    }
}

/// Adds the speed limit, multicast and IPv6 subnet nodes of `show rc`.
fn options(root: &mut Map<String, Value>, command_lines: &[Vec<String>]) {
    let nodes = [
        (
            &["ip", "traffic-shape"][..],
            segment_options::traffic_shape(command_lines),
        ),
        (&["mdns"][..], segment_options::mdns(command_lines)),
        (
            &["igmp-proxy"][..],
            segment_options::igmp_proxy(command_lines),
        ),
        (
            &["ipv6", "subnet"][..],
            segment_options::ipv6_subnets(command_lines),
        ),
    ];
    for (path, node) in nodes {
        if let Some(found) = node {
            insert_path(root, path, found);
        }
    }
    insert_path(
        root,
        &["pppoe", "pass"],
        segment_options::pppoe_pass(command_lines),
    );
}

/// Builds one dynamic ordinary show answer.
pub(super) fn show(ast: &Ast, path: &str, fixture: Option<&Value>) -> Option<Value> {
    let command_lines = lines(ast);
    if let Some(answer) = options::show(&command_lines, path, fixture) {
        return Some(answer);
    }
    match path {
        "cifs" => Some(overlay(
            fixture.cloned().unwrap_or_else(empty_object),
            apps::cifs_shown(&command_lines),
        )),
        "mws/member" => Some(mesh::members(&command_lines, fixture)),
        "dyndns" => Some(dyndns::shown(&command_lines)),
        "track/object" => Some(tracking::shown(&command_lines)),
        "monitor/capture/interface/status" => Some(monitor::shown(&command_lines, fixture)),
        "schedule" => Some(schedule::shown(fixture, &command_lines)),
        "ip/hotspot" => Some(hotspot(&command_lines, fixture)),
        "ip/dhcp/bindings" => Some(leases(&command_lines, fixture)),
        "ip/route" => Some(append_rows(fixture, net_rows::table(&command_lines))),
        "ipv6/route" => Some(json!({"route6": append_rows(
            fixture.map(|found| found.get("route6").unwrap_or(found)),
            net_rows::table_v6(&command_lines),
        )})),
        "dns-proxy" => Some(overlay(
            fixture.cloned().unwrap_or_else(empty_object),
            dns::shown(&command_lines),
        )),
        "interface" => {
            let listed = fixture.cloned().unwrap_or_else(empty_object);
            let mut configured =
                interface::keyed::keyed_like(&listed, interface::shown(&command_lines));
            interface::status::keep_listed_members(&listed, &mut configured);
            Some(overlay(listed, configured))
        }
        "system" => Some(overlay(
            fixture.cloned().unwrap_or_else(empty_object),
            system_show(&command_lines),
        )),
        "clock/date" => Some(overlay(
            fixture.cloned().unwrap_or_else(empty_object),
            clock_show(&command_lines),
        )),
        _ => None,
    }
}

/// Flattens an AST while replacing NS3 payloads with presence markers.
fn lines(ast: &Ast) -> Vec<Vec<String>> {
    flatten(ast)
        .into_iter()
        .map(|line| {
            line.tokens
                .into_iter()
                .flat_map(|token| match token {
                    Token::Word(word) => vec![word],
                    Token::Ns3(_) => vec!["ns3".to_owned()],
                    _ => Vec::new(),
                })
                .collect()
        })
        .collect()
}

/// Projects static leases as the router's `show rc ip dhcp host` rows.
fn dhcp_hosts(command_lines: &[Vec<String>]) -> Value {
    Value::Array(
        matching(command_lines, &["ip", "dhcp", "host"])
            .filter_map(|words| match words {
                [mac, address] => Some(json!({"mac":mac,"ip":address})),
                _ => None,
            })
            .collect(),
    )
}

/// Iterates command tails matching a literal prefix.
pub(super) fn matching<'lines>(
    command_lines: &'lines [Vec<String>],
    prefix: &'lines [&str],
) -> impl Iterator<Item = &'lines [String]> + 'lines {
    command_lines.iter().filter_map(move |line| {
        let matched = line
            .iter()
            .map(String::as_str)
            .zip(prefix.iter().copied())
            .all(|(word, expected)| word == expected)
            && line.len() >= prefix.len();
        matched.then(|| line.get(prefix.len()..)).flatten()
    })
}

/// Inserts a value beneath an object path.
fn insert_path(root: &mut Map<String, Value>, path: &[&str], value: Value) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    if rest.is_empty() {
        drop(root.insert((*first).to_owned(), value));
        return;
    }
    let entry = root.entry((*first).to_owned()).or_insert_with(empty_object);
    if let Value::Object(object) = entry {
        insert_path(object, rest, value);
    }
}

/// Recursively overlays dynamic fields onto fixture fields.
fn overlay(mut fixture: Value, dynamic: Value) -> Value {
    match (&mut fixture, dynamic) {
        (Value::Object(target), Value::Object(source)) => {
            for (key, value) in source {
                let merged = match target.remove(&key) {
                    Some(old) => overlay(old, value),
                    None => value,
                };
                drop(target.insert(key, merged));
            }
            fixture
        }
        (_, replacement) => replacement,
    }
}

/// Appends dynamic rows to fixture rows.
fn append_rows(fixture: Option<&Value>, dynamic: Value) -> Value {
    let mut rows = fixture
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Value::Array(mut additions) = dynamic {
        rows.append(&mut additions);
    }
    Value::Array(rows)
}

/// Constructs an empty object value.
fn empty_object() -> Value {
    Value::Object(Map::new())
}
