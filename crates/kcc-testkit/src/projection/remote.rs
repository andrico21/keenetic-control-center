//! Cloud and proxy running-configuration projections.
//!
//! A published web application is shown as KN-1811 on 5.1.10 shows it (captured): `auth`,
//! `domain.ndns`, `security-level.<level>`, `ssl.redirect` as flags and `upstream.{proto,
//! upstream, port}` with the port as text; the booked names are assumed.

use serde_json::{Map, Value, json};

use super::{insert_path, matching};

/// Projects mutable cloud exposure, booked names and HTTP proxies.
pub(super) fn extend(root: &mut Map<String, Value>, lines: &[Vec<String>]) {
    for words in matching(lines, &["cloud", "control2", "security-level"]) {
        if let [level] = words {
            insert_path(root, &["cloud", "control2", "security-level"], json!(level));
        }
    }
    let mut names = Vec::new();
    for words in matching(lines, &["ndns", "book-name"]) {
        if let [name, domain, ..] = words {
            names.push(json!({"name":name,"domain":domain}));
        }
    }
    insert_path(root, &["ndns", "book-name"], Value::Array(names));
    insert_path(root, &["ip", "http", "proxy"], json!({}));
    for words in matching(lines, &["ip", "http", "proxy"]) {
        match words {
            [name] => insert_path(root, &["ip", "http", "proxy", name], json!({})),
            [name, upstream, protocol, host, port] if upstream == "upstream" => {
                if port.parse::<u16>().is_ok() {
                    insert_path(
                        root,
                        &["ip", "http", "proxy", name, "upstream"],
                        json!({"proto":protocol,"upstream":host,"port":port}),
                    );
                }
            }
            [name, option] if option == "auth" => {
                insert_path(root, &["ip", "http", "proxy", name, "auth"], json!(true));
            }
            [name, option, level] if option == "security-level" => {
                insert_path(
                    root,
                    &["ip", "http", "proxy", name, "security-level", level],
                    json!(true),
                );
            }
            [name, option, flag] if option == "domain" || option == "ssl" => {
                insert_path(
                    root,
                    &["ip", "http", "proxy", name, option, flag],
                    json!(true),
                );
            }
            _ => {}
        }
    }
}
