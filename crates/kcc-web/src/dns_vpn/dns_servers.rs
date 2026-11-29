//! The servers the router asks: DNS over TLS and over HTTPS from the configured
//! `dns-proxy` upstream rows, plain servers from the `ip name-server` rows, each with the
//! key that removes it.
//!
//! A 5.1.10 router keeps an encrypted upstream as an object row named by the catalog's
//! arguments (`address`, `port`, `fqdn`, ... and `url`, `format`, ...) and shows none in
//! `show dns-proxy`; the word rows of an earlier `show dns-proxy` are read for a protocol
//! the configuration lists none of.

use kcc_domain::dns::{DnsChange, UpstreamCollection};
use serde_json::Value;

use super::dns_read::DnsState;
use crate::page_kit::request::Params;

/// How the router reaches a DNS server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS.
    Https,
    /// Plain DNS.
    Plain,
}

impl Protocol {
    /// The query word of the protocol.
    const fn slug(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Https => "https",
            Self::Plain => "plain",
        }
    }
}

/// What names one server on the router: its protocol, the server, and the arguments that
/// tell its rows apart (a TLS port; a plain server's domain and interface).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Key {
    /// The protocol.
    protocol: Protocol,
    /// The address or URL.
    server: String,
    /// The TLS port, when the router lists one.
    port: Option<u16>,
    /// The plain server's domain, `""` included.
    domain: Option<String>,
    /// The plain server's interface.
    interface: Option<String>,
}

impl Key {
    /// The key a removal request names, or `None` for a malformed one.
    pub(crate) fn from_params(values: &Params) -> Option<Self> {
        let protocol = match values.text("protocol") {
            "tls" => Protocol::Tls,
            "https" => Protocol::Https,
            "plain" => Protocol::Plain,
            _ => return None,
        };
        let server = values.text("server");
        let port = match values.get("port") {
            Some(text) => Some(text.parse().ok()?),
            None => None,
        };
        (!server.is_empty()).then(|| Self {
            protocol,
            server: server.to_owned(),
            port,
            domain: values.get("domain").map(str::to_owned),
            interface: values.get("interface").map(str::to_owned),
        })
    }

    /// The query pairs of the key.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = vec![
            ("protocol", self.protocol.slug().to_owned()),
            ("server", self.server.clone()),
        ];
        pairs.extend(self.port.map(|port| ("port", port.to_string())));
        pairs.extend(self.domain.clone().map(|domain| ("domain", domain)));
        pairs.extend(
            self.interface
                .clone()
                .map(|interface| ("interface", interface)),
        );
        pairs
    }

    /// The address or URL, as the confirmation asks for it.
    pub(crate) fn server(&self) -> &str {
        &self.server
    }

    /// The DNS operation that adds and removes servers of this protocol.
    pub(crate) const fn operation(&self) -> &'static str {
        match self.protocol {
            Protocol::Tls => "tls_upstream",
            Protocol::Https => "https_upstream",
            Protocol::Plain => "name_server",
        }
    }

    /// The change that removes the server.
    pub(crate) fn removal(&self) -> DnsChange {
        match self.protocol {
            Protocol::Tls => DnsChange::RemoveTlsUpstream {
                address: self.server.clone(),
                port: self.port,
            },
            Protocol::Https => DnsChange::RemoveHttpsUpstream {
                url: self.server.clone(),
            },
            Protocol::Plain => DnsChange::RemoveNameServer {
                address: self.server.clone(),
                domain: self.domain.clone(),
                interface: self.interface.clone(),
            },
        }
    }
}

/// One server row: the key, and the further arguments the row shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Server {
    /// What names the server.
    key: Key,
    /// The further arguments as CLI words, `None` without any.
    options: Option<String>,
}

impl Server {
    /// The protocol.
    pub(crate) const fn protocol(&self) -> Protocol {
        self.key.protocol
    }

    /// What names the server.
    pub(crate) const fn key(&self) -> &Key {
        &self.key
    }

    /// The further arguments as CLI words, `None` without any.
    pub(crate) fn options(&self) -> Option<&str> {
        self.options.as_deref()
    }
}

/// The servers of `state`: TLS, HTTPS, then plain.
pub(crate) fn servers(state: &DnsState) -> Vec<Server> {
    let proxy = state.configuration().dns_proxy.as_ref();
    let mut found = Vec::new();
    for (protocol, shown) in [
        (Protocol::Tls, state.proxy().tls.as_ref()),
        (Protocol::Https, state.proxy().https.as_ref()),
    ] {
        let member = if protocol == Protocol::Tls {
            "/tls/upstream"
        } else {
            "/https/upstream"
        };
        let rows: Vec<Server> = items(proxy.and_then(|tree| tree.pointer(member)))
            .into_iter()
            .filter_map(|row| upstream(protocol, row))
            .collect();
        if rows.is_empty() {
            found.extend(words(protocol, shown));
        } else {
            found.extend(rows);
        }
    }
    let ip = state.configuration().ip.as_ref();
    found.extend(
        items(ip.and_then(|tree| tree.get("name-server")))
            .into_iter()
            .filter_map(plain),
    );
    found
}

/// One configured encrypted upstream row.
fn upstream(protocol: Protocol, row: &Value) -> Option<Server> {
    let (server, port, pairs): (_, _, &[(&str, &str)]) = if protocol == Protocol::Tls {
        let port = text(row, "port").and_then(|value| value.parse().ok());
        let pairs = &[
            ("port", ""),
            ("fqdn", "sni"),
            ("hash", "spki"),
            ("interface", "on"),
            ("domain", "domain"),
        ];
        (text(row, "address")?, port, pairs)
    } else {
        let pairs = &[
            ("format", ""),
            ("hash", "sni"),
            ("interface", "on"),
            ("domain", "domain"),
        ];
        (text(row, "url")?, None, pairs)
    };
    let options: Vec<String> = pairs
        .iter()
        .filter_map(|(member, keyword)| {
            let value = text(row, member).filter(|found| !found.is_empty())?;
            Some(if keyword.is_empty() {
                value
            } else {
                format!("{keyword} {value}")
            })
        })
        .collect();
    let key = Key {
        protocol,
        server,
        port,
        domain: None,
        interface: None,
    };
    Some(Server {
        key,
        options: (!options.is_empty()).then(|| options.join(" ")),
    })
}

/// The word rows `show dns-proxy` listed on earlier firmware: the server, then its
/// further arguments; a TLS port is the word after the address.
fn words(protocol: Protocol, shown: Option<&UpstreamCollection>) -> Vec<Server> {
    shown
        .into_iter()
        .flat_map(|collection| collection.upstream.iter())
        .filter_map(|row| {
            let (server, rest) = row.split_first()?;
            let port = rest
                .first()
                .filter(|_| protocol == Protocol::Tls)
                .and_then(|word| word.parse().ok());
            let key = Key {
                protocol,
                server: server.clone(),
                port,
                domain: None,
                interface: None,
            };
            let options = (!rest.is_empty()).then(|| rest.join(" "));
            Some(Server { key, options })
        })
        .collect()
}

/// One `ip name-server` row: an object with `address`, or the address alone.
fn plain(row: &Value) -> Option<Server> {
    let server = text(row, "address").or_else(|| row.as_str().map(str::to_owned))?;
    let domain = text(row, "domain");
    let interface = text(row, "interface");
    let mut options = Vec::new();
    options.extend(domain.clone().filter(|found| !found.is_empty()));
    options.extend(interface.as_ref().map(|found| format!("on {found}")));
    let key = Key {
        protocol: Protocol::Plain,
        server,
        port: None,
        domain,
        interface,
    };
    Some(Server {
        key,
        options: (!options.is_empty()).then(|| options.join(" ")),
    })
}

/// The items of `value`: an array's members, or an object as the only item.
fn items(value: Option<&Value>) -> Vec<&Value> {
    match value {
        Some(Value::Array(members)) => members.iter().collect(),
        Some(object @ Value::Object(_)) => vec![object],
        Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)) | None => {
            Vec::new()
        }
    }
}

/// The member `name` of `row` as text, when it is a string or a number.
fn text(row: &Value, name: &str) -> Option<String> {
    match row.get(name)? {
        Value::String(found) => Some(found.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    }
}

#[cfg(test)]
#[path = "dns_servers_tests.rs"]
mod tests;
