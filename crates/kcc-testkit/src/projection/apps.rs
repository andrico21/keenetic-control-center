//! The application nodes of `show rc` and `show cifs`: the SMB server, `WebDAV`, DLNA, the torrent
//! client, `udpxy` and the printers.
//!
//! Captured on a KN-1811 5.1.10: `show rc cifs` is `{cifs: {automount, permissive}}` with a flag
//! present only while it is on, and `show cifs` is `{automount, enabled, map-hidden, permissive}`
//! with four booleans; `show rc printer` is `{printer: {}}` while no printer is configured.
//! Assumed from the catalog (the router keeps no share, directory or other setting) and, for
//! `ip.http.webdav`, from the captured `show rc ip http proxy` (no webdav node was captured):
//! `security-level` as the object `{<level>: true}`, `cifs.share` as a map keyed by
//! label of `{mount, description}`, `WebDAV`'s `enable` and `permissive` flags, `dlna` as `{port,
//! display-name, directory[]{directory,
//! media-type}}`, `torrent` as `{directory, peer-port, rpc-port{port, public}, io-priority}`,
//! `udpxy` as `{port, interface}` and `printer` as a map keyed by id of the flags that are on. A
//! node the running configuration lacks is absent (the router's "not found").

use serde_json::{Map, Value, json};

use super::{insert_path, matching};

/// Adds the application nodes of `show rc` the configuration holds.
pub(super) fn extend(root: &mut Map<String, Value>, lines: &[Vec<String>]) {
    if let Some(found) = cifs(lines) {
        insert_path(root, &["cifs"], found);
    }
    if matching(lines, &["ip", "http", "webdav"]).next().is_some() {
        insert_path(root, &["ip", "http", "webdav"], webdav(lines));
    }
    if let Some(found) = dlna(lines) {
        insert_path(root, &["dlna"], found);
    }
    if let Some(found) = torrent(lines) {
        insert_path(root, &["torrent"], found);
    }
    if let Some(found) = udpxy(lines) {
        insert_path(root, &["udpxy"], found);
    }
    let printers = printers(lines);
    if !printers.is_empty() {
        insert_path(root, &["printer"], Value::Object(printers));
    }
}

/// Whether a line of the configuration begins with `prefix`.
fn configured(lines: &[Vec<String>], prefix: &[&str]) -> bool {
    matching(lines, prefix).next().is_some()
}

/// The `cifs` node.
fn cifs(lines: &[Vec<String>]) -> Option<Value> {
    if !configured(lines, &["cifs"]) {
        return None;
    }
    let mut node = Map::new();
    let mut shares = Map::new();
    for words in matching(lines, &["cifs"]) {
        match words {
            [flag] if matches!(flag.as_str(), "automount" | "permissive" | "map-hidden") => {
                drop(node.insert(flag.clone(), Value::Bool(true)));
            }
            [share, label, mount, rest @ ..] if share == "share" => {
                let mut entry = Map::new();
                drop(entry.insert("mount".to_owned(), json!(mount)));
                if let Some(description) = rest.first() {
                    drop(entry.insert("description".to_owned(), json!(description)));
                }
                drop(shares.insert(label.clone(), Value::Object(entry)));
            }
            _ => {}
        }
    }
    if !shares.is_empty() {
        drop(node.insert("share".to_owned(), Value::Object(shares)));
    }
    Some(Value::Object(node))
}

/// The `show cifs` answer: the four booleans, `enabled` being the service line.
pub(super) fn cifs_shown(lines: &[Vec<String>]) -> Value {
    let on = |flag: &str| matching(lines, &["cifs"]).any(|words| words == [flag]);
    json!({
        "automount": on("automount"),
        "enabled": configured(lines, &["service", "cifs"]),
        "map-hidden": on("map-hidden"),
        "permissive": on("permissive"),
    })
}

/// The `ip http webdav` node.
fn webdav(lines: &[Vec<String>]) -> Value {
    let mut node = Map::new();
    for words in matching(lines, &["ip", "http", "webdav"]) {
        match words {
            [flag] if matches!(flag.as_str(), "enable" | "permissive") => {
                drop(node.insert(flag.clone(), Value::Bool(true)));
            }
            [level, value] if level == "security-level" => {
                let mut flag = Map::new();
                drop(flag.insert(value.clone(), Value::Bool(true)));
                drop(node.insert(level.clone(), Value::Object(flag)));
            }
            _ => {}
        }
    }
    Value::Object(node)
}

/// A number as JSON, or the text when it is not one.
fn number(text: &str) -> Value {
    text.parse::<u64>()
        .map_or_else(|_| json!(text), Value::from)
}

/// The `dlna` node.
fn dlna(lines: &[Vec<String>]) -> Option<Value> {
    if !configured(lines, &["dlna"]) {
        return None;
    }
    let mut node = Map::new();
    let mut directories = Vec::new();
    for words in matching(lines, &["dlna"]) {
        match words {
            [port, value] if port == "port" => {
                drop(node.insert(port.clone(), number(value)));
            }
            [name, value] if name == "display-name" => {
                drop(node.insert(name.clone(), json!(value)));
            }
            [directory, path, rest @ ..] if directory == "directory" => {
                let mut row = Map::new();
                drop(row.insert("directory".to_owned(), json!(path)));
                if let Some(media) = rest.first() {
                    drop(row.insert("media-type".to_owned(), json!(media)));
                }
                directories.push(Value::Object(row));
            }
            _ => {}
        }
    }
    if !directories.is_empty() {
        drop(node.insert("directory".to_owned(), Value::Array(directories)));
    }
    Some(Value::Object(node))
}

/// The `torrent` node.
fn torrent(lines: &[Vec<String>]) -> Option<Value> {
    if !configured(lines, &["torrent"]) {
        return None;
    }
    let mut node = Map::new();
    for words in matching(lines, &["torrent"]) {
        match words {
            [member, value] if matches!(member.as_str(), "directory" | "io-priority") => {
                drop(node.insert(member.clone(), json!(value)));
            }
            [member, value] if member == "peer-port" => {
                drop(node.insert(member.clone(), number(value)));
            }
            [member, value, rest @ ..] if member == "rpc-port" => {
                let public = rest.first().is_some_and(|word| word == "public");
                drop(node.insert(
                    member.clone(),
                    json!({"port": number(value), "public": public}),
                ));
            }
            _ => {}
        }
    }
    Some(Value::Object(node))
}

/// The `udpxy` node.
fn udpxy(lines: &[Vec<String>]) -> Option<Value> {
    if !configured(lines, &["udpxy"]) {
        return None;
    }
    let mut node = Map::new();
    for words in matching(lines, &["udpxy"]) {
        match words {
            [port, value] if port == "port" => {
                drop(node.insert(port.clone(), number(value)));
            }
            [interface, value] if interface == "interface" => {
                drop(node.insert(interface.clone(), json!(value)));
            }
            _ => {}
        }
    }
    Some(Value::Object(node))
}

/// The `printer` node: each configured printer with the flags that are on.
fn printers(lines: &[Vec<String>]) -> Map<String, Value> {
    let mut found = Map::new();
    for words in matching(lines, &["printer"]) {
        let Some((id, rest)) = words.split_first() else {
            continue;
        };
        let entry = found.entry(id.clone()).or_insert_with(|| json!({}));
        if let (Some(members), [flag]) = (entry.as_object_mut(), rest) {
            drop(members.insert(flag.clone(), Value::Bool(true)));
        }
    }
    found
}
