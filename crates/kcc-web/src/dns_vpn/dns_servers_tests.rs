//! The servers listing over the configured rows of a 5.1.10 router and the word rows of an
//! earlier `show dns-proxy`.
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
use kcc_domain::dns::{DnsChange, DnsConfiguration, DnsProxyState};
use serde_json::{Value, json};

use super::{Key, Protocol, servers};
use crate::{dns_vpn::dns_read::DnsState, page_kit::request::Params};

/// The DNS state of `proxy` and `config`.
fn state(proxy: Value, config: Value) -> DnsState {
    DnsState::new(
        "test",
        serde_json::from_value::<DnsProxyState>(proxy).unwrap_or_default(),
        serde_json::from_value::<DnsConfiguration>(config).unwrap_or_default(),
    )
}

/// The protocol, server and options of every row.
fn rows(found: &DnsState) -> Vec<(Protocol, String, Option<String>)> {
    servers(found)
        .into_iter()
        .map(|server| {
            (
                server.protocol(),
                server.key().server().to_owned(),
                server.options().map(str::to_owned),
            )
        })
        .collect()
}

/// Todo 25: the configured rows of a 5.1.10 router are listed with their words.
///
/// An empty field shows nothing, a plain server shows its domain and interface, and the
/// word rows of `show dns-proxy` are not read beside them.
#[test]
fn configured_rows_are_listed_with_their_arguments() {
    let found = state(
        json!({"tls": {"upstream": [["198.51.100.99"]]}, "proxy-status": []}),
        json!({
            "dns-proxy": {
                "tls": {"upstream": [
                    {"address": "192.0.2.67", "port": 853_u16, "fqdn": "dot-1.example.invalid",
                        "interface": "ISP"},
                    {"address": "198.51.100.67"}
                ]},
                "https": {"upstream": [
                    {"url": "https://doh-1.example.invalid/dns-query", "format": "dnsm"},
                    {"url": "https://doh-2.example.invalid/dns-query", "interface": ""}
                ]}
            },
            "ip": {"name-server": [
                {"address": "192.0.2.53"},
                {"address": "198.51.100.53", "domain": "lan-1.example.invalid"},
                {"address": "198.51.100.54", "domain": "", "interface": "ISP"},
                true
            ]}
        }),
    );
    assert_eq!(
        rows(&found),
        [
            (
                Protocol::Tls,
                "192.0.2.67".to_owned(),
                Some("853 sni dot-1.example.invalid on ISP".to_owned())
            ),
            (Protocol::Tls, "198.51.100.67".to_owned(), None),
            (
                Protocol::Https,
                "https://doh-1.example.invalid/dns-query".to_owned(),
                Some("dnsm".to_owned())
            ),
            (
                Protocol::Https,
                "https://doh-2.example.invalid/dns-query".to_owned(),
                None
            ),
            (Protocol::Plain, "192.0.2.53".to_owned(), None),
            (
                Protocol::Plain,
                "198.51.100.53".to_owned(),
                Some("lan-1.example.invalid".to_owned())
            ),
            (
                Protocol::Plain,
                "198.51.100.54".to_owned(),
                Some("on ISP".to_owned())
            ),
        ]
    );
}

/// Todo 25: without configured rows the word rows of an earlier `show dns-proxy` are listed.
///
/// A TLS port is read from the word after the address.
#[test]
fn shown_word_rows_are_listed_without_configured_rows() {
    let found = state(
        json!({
            "tls": {"upstream": [["9.9.9.9", "853", "sni", "dns.quad9.net"]]},
            "https": {"upstream": [["https://dns.example/dns-query"]]}
        }),
        json!({}),
    );
    assert_eq!(
        rows(&found),
        [
            (
                Protocol::Tls,
                "9.9.9.9".to_owned(),
                Some("853 sni dns.quad9.net".to_owned())
            ),
            (
                Protocol::Https,
                "https://dns.example/dns-query".to_owned(),
                None
            ),
        ]
    );
    let removals: Vec<DnsChange> = servers(&found)
        .iter()
        .map(|server| server.key().removal())
        .collect();
    assert_eq!(
        removals,
        [
            DnsChange::RemoveTlsUpstream {
                address: "9.9.9.9".to_owned(),
                port: Some(853)
            },
            DnsChange::RemoveHttpsUpstream {
                url: "https://dns.example/dns-query".to_owned()
            },
        ]
    );
}

/// Todo 25: each row's key goes through its query and back unchanged.
///
/// It names the row's removal and operation, and a malformed query names no key.
#[test]
fn keys_go_through_their_query_and_name_the_removal() {
    let found = state(
        json!({}),
        json!({
            "dns-proxy": {"tls": {"upstream": [{"address": "192.0.2.67", "port": 853_u16}]}},
            "ip": {"name-server": [{"address": "198.51.100.54", "domain": "", "interface": "ISP"}]}
        }),
    );
    let listed = servers(&found);
    for server in &listed {
        let pairs = server
            .key()
            .pairs()
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        assert_eq!(
            Key::from_params(&Params::of(pairs)).as_ref(),
            Some(server.key())
        );
    }
    let changes: Vec<(&str, DnsChange)> = listed
        .iter()
        .map(|server| (server.key().operation(), server.key().removal()))
        .collect();
    assert_eq!(
        changes,
        [
            (
                "tls_upstream",
                DnsChange::RemoveTlsUpstream {
                    address: "192.0.2.67".to_owned(),
                    port: Some(853)
                }
            ),
            (
                "name_server",
                DnsChange::RemoveNameServer {
                    address: "198.51.100.54".to_owned(),
                    domain: Some(String::new()),
                    interface: Some("ISP".to_owned())
                }
            ),
        ]
    );
    for malformed in [
        vec![("protocol", "udp"), ("server", "192.0.2.53")],
        vec![("protocol", "plain"), ("server", "")],
        vec![("protocol", "tls"), ("server", "192.0.2.67"), ("port", "x")],
    ] {
        let pairs = malformed
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        assert_eq!(Key::from_params(&Params::of(pairs)), None);
    }
}
