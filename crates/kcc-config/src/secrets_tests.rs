//! Coverage for every registered secret-bearing command path.

use super::{REDACTED, redact};
use crate::config_text::{flatten, parse};

/// Confirms every registry entry is redacted without changing benign arguments.
///
/// # Panics
///
/// Panics when a registry path leaks its fixture secret or benign content changes.
#[test]
fn redacts_complete_registry() {
    let input = concat!(
        "interface WifiMaster0/AccessPoint0\n authentication wpa-psk ns3 alpha\n!\n",
        "interface PPPoE0\n authentication password ns3 beta\n!\n",
        "interface Bridge0\n iapp key ns3 gamma\n web-api password delta\n!\n",
        "ipsec preshared-key epsilon\n",
        "wireguard private-key zeta\n",
        "wireguard peer peer0 preshared-key eta\n",
        "interface Wireguard0\n wireguard obfs-key obfuscated-interface\n wireguard peer peer0 obfs-key obfuscated-peer\n!\n",
        "crypto ike key office theta any\n",
        "user admin password md5 iota\n",
        "user admin password nt kappa\n",
        "user admin password plain lambda\n",
        "chilli radiussecret mu\n",
        "chilli uamsecret nu\n",
        "chilli macpasswd xi\n",
        "wpa-eap radius secret omicron\n",
        "snmp community pi\n",
        "ip http proxy upstream password rho\n",
        "kabinet password psi\n",
        "nvox dect base pin sigma\n",
        "nvox sip office password tau\n",
        "dyndns profile office password upsilon\n",
        "nextdns authenticate login-1 phi\n",
        "interface Bridge0\n chilli login 02:00:00:00:00:01 username user-1 password chi\n!\n",
        "nextdns authenticate login-2 omega digamma\n",
        "nextdns authtoken koppa\n",
        "mws wlan wlan0 wpa psk sampi\n",
        "mws wlan wlan0 wpa eap radius secret stigma\n",
        "mws wlan wlan0 wep key 1 heta default\n",
        "mws wlan wlan0 ft iapp key san\n",
        "mws wlan wlan0 wep key 2 default\n",
        "interface Bridge0\n sim pin sho\n wps peer receive qoph\n!\n",
        "system description visible\n",
    );
    let parsed = parse(input);
    assert!(parsed.is_ok(), "registry fixture must parse");
    let lines: Vec<String> = parsed
        .as_ref()
        .map(redact)
        .map_or_default(|ast| flatten(&ast))
        .into_iter()
        .map(|line| line.to_string())
        .collect();
    // 26 commands and 25 secrets before the registry learned the PIN of `nextdns
    // authenticate`, the NextDNS token, the mesh Wi-Fi keys, the SIM and WPS PINs: eight more
    // commands that each hold a secret, and `wep key <id> default`, which holds none.
    assert_eq!(lines.len(), 35, "all commands remain present");
    assert_eq!(
        lines.iter().filter(|line| line.contains(REDACTED)).count(),
        33,
        "every registered secret is replaced: {lines:?}"
    );
    assert_eq!(
        lines.last().map(String::as_str),
        Some("system description visible")
    );
    for secret in [
        "alpha",
        "beta",
        "gamma",
        "delta",
        "epsilon",
        "zeta",
        "eta",
        "theta",
        "iota",
        "kappa",
        "lambda",
        "mu",
        "nu",
        "xi",
        "omicron",
        "pi",
        "rho",
        "obfuscated-interface",
        "obfuscated-peer",
        "sigma",
        "tau",
        "upsilon",
        "phi",
        "chi",
        "psi",
        "omega",
        "digamma",
        "koppa",
        "sampi",
        "stigma",
        "heta",
        "san",
        "sho",
        "qoph",
    ] {
        assert!(
            lines
                .iter()
                .all(|line| !line.split_whitespace().any(|word| word == secret)),
            "secret {secret} must be absent"
        );
    }
}

/// Todo 31: a WireGuard peer the router writes with its name (`wireguard peer <key>
/// <name>`) has its preshared and obfuscation keys redacted like one written without.
///
/// A real KN-1811 on 5.1.10 names its peers, so the flattened path has one word more
/// between `peer` and the key than the registry's first form: the secret stayed in every
/// redacted copy, plan and preview.
///
/// # Panics
///
/// Panics when a peer's key stays readable or a benign word is replaced.
#[test]
fn a_named_wireguard_peer_has_its_keys_redacted() {
    let input = concat!(
        "interface Wireguard0\n wireguard peer peerkey0 peername0\n  preshared-key alpha\n  obfs-key beta\n  comment visible\n !\n!\n",
        "interface Wireguard1\n wireguard peer peerkey1\n  preshared-key gamma\n !\n!\n",
    );
    let parsed = parse(input);
    assert!(parsed.is_ok(), "peer fixture must parse");
    let lines: Vec<String> = parsed
        .as_ref()
        .map(redact)
        .map_or_default(|ast| flatten(&ast))
        .into_iter()
        .map(|line| line.to_string())
        .collect();
    for secret in ["alpha", "beta", "gamma"] {
        assert!(
            lines
                .iter()
                .all(|line| !line.split_whitespace().any(|word| word == secret)),
            "secret {secret} must be absent: {lines:?}"
        );
    }
    assert_eq!(
        lines.iter().filter(|line| line.contains(REDACTED)).count(),
        3,
        "exactly the three keys are replaced: {lines:?}"
    );
    assert!(
        lines.iter().any(|line| line.ends_with("comment visible")),
        "benign words stay: {lines:?}"
    );
}

/// A booking's transfer code (hexadecimal) is redacted; its access mode and a booking
/// without either are not.
///
/// # Panics
///
/// Panics when the code leaks or a benign word is redacted.
#[test]
fn a_transfer_code_is_redacted_and_an_access_mode_is_not() {
    let code = format!("{}{}", "c0de".repeat(4), 9_u8);
    let input = format!(
        "ndns book-name label-1 zone-1 {code}\nndns book-name label-2 zone-2 direct ipv6 cloud\nndns book-name label-3 zone-3\n"
    );
    let parsed = parse(&input);
    assert!(parsed.is_ok(), "the fixture parses");
    let lines: Vec<String> = parsed
        .as_ref()
        .map(redact)
        .map_or_default(|ast| flatten(&ast))
        .into_iter()
        .map(|line| line.to_string())
        .collect();
    let shown = lines.join("\n");
    assert!(!shown.contains(&code), "the code is masked: {shown}");
    assert_eq!(
        lines,
        [
            format!("ndns book-name label-1 zone-1 {REDACTED}"),
            "ndns book-name label-2 zone-2 direct ipv6 cloud".to_owned(),
            "ndns book-name label-3 zone-3".to_owned(),
        ]
    );
}

/// The server of a PPP connection and the far end of an IP tunnel are private endpoints: the
/// router prints them in clear, the registry hides them, and the lines beside them stay.
///
/// # Panics
///
/// Panics when an endpoint leaks or a benign line changes.
#[test]
fn redacts_the_server_and_the_far_end_of_a_tunnel() {
    let input = concat!(
        "interface PPTP0\n peer endpoint-one.example.test\n authentication identity user-1\n!\n",
        "interface Gre0\n tunnel source 192.0.2.5\n tunnel destination 198.51.100.7\n!\n",
        "interface Bridge0\n peer-isolation\n!\n",
    );
    let parsed = parse(input);
    assert!(parsed.is_ok(), "tunnel fixture must parse");
    let lines: Vec<String> = parsed
        .as_ref()
        .map(redact)
        .map_or_default(|ast| flatten(&ast))
        .into_iter()
        .map(|line| line.to_string())
        .collect();
    let text = lines.join("\n");
    for secret in ["endpoint-one.example.test", "198.51.100.7"] {
        assert!(!text.contains(secret), "{secret} leaked: {lines:?}");
    }
    for kept in [
        "authentication identity user-1",
        "tunnel source 192.0.2.5",
        "peer-isolation",
    ] {
        assert!(text.contains(kept), "{kept} changed: {lines:?}");
    }
    assert_eq!(
        lines.iter().filter(|line| line.contains(REDACTED)).count(),
        2,
        "only the two endpoints are replaced: {lines:?}"
    );
}
