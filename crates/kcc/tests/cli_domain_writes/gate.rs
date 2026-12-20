//! The permission and scope gate of the new write commands: refusals happen before any
//! router request and are audited.

use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{lab::Lab, support::TestResult};

/// One write of each new family, as a viewer would try it, and each removal of an item the
/// router lists.
const WRITES: &[&[&str]] = &[
    &["clients", "default-policy", "--deny"],
    &[
        "dhcp",
        "pool",
        "Pool23",
        "--begin",
        "192.0.2.80",
        "--end",
        "192.0.2.120",
        "--gateway",
        "192.0.2.1",
        "--interface",
        "Bridge0",
        "--dns",
        "192.0.2.1",
    ],
    &["segments", "delete", "23"],
    &["policies", "create", "Policy9"],
    &[
        "policies",
        "dns-route",
        "Policy9",
        "--group",
        "list-1",
        "--interface",
        "ISP",
    ],
    &[
        "routes",
        "tracking",
        "ip-routing",
        "1",
        "--interface",
        "ISP",
    ],
    &["routes", "tracking", "ip-routing", "1", "--remove"],
    &[
        "routes",
        "tracking",
        "attach",
        "1",
        "--interface",
        "Bridge0",
        "--group",
        "1",
        "--decrement",
        "10",
    ],
    &[
        "routes",
        "tracking",
        "detach",
        "1",
        "--interface",
        "Bridge0",
        "--group",
        "1",
    ],
    &["firewall", "bind", "WebAcl", "--interface", "ISP"],
    &["firewall", "ipv6", "bind", "WebAcl", "--interface", "ISP"],
    &[
        "firewall",
        "ipv6",
        "bind",
        "WebAcl",
        "--interface",
        "ISP",
        "--remove",
    ],
    &[
        "firewall",
        "ipv6",
        "rule",
        "WebAcl",
        "--protocol",
        "tcp",
        "--source",
        "any",
        "--destination",
        "any",
    ],
    &[
        "firewall",
        "ipv6",
        "rule",
        "WebAcl",
        "--protocol",
        "tcp",
        "--source",
        "any",
        "--destination",
        "any",
        "--remove",
    ],
    &["nat", "ipv6", "pinhole", "02:00:00:00:00:01"],
    &["nat", "ipv6", "pinhole", "02:00:00:00:00:01", "--remove"],
    &["--yes", "services", "port", "telnet", "2323"],
    &[
        "--confirm-destructive",
        "lab-1",
        "storage",
        "eject",
        "Media0",
    ],
    &["storage", "mkdir", "Media0:/new"],
    &["storage", "rmdir", "Media0:/new"],
    &[
        "--confirm-destructive",
        "lab-1",
        "storage",
        "erase",
        "Media0:/notes.txt",
    ],
    &[
        "--confirm-destructive",
        "lab-1",
        "storage",
        "copy",
        "Media0:/notes.txt",
        "Media0:/copy.txt",
    ],
    &["storage", "view", "Media0:/notes.txt"],
    &["storage", "access-set", "Media0:/docs", "user-1", "read"],
    &["storage", "access-remove", "Media0:/docs", "user-1"],
    &[
        "schedules",
        "action",
        "night",
        "stop",
        "--minute",
        "0",
        "--hour",
        "7",
        "--days",
        "127",
    ],
    &["--yes", "keendns", "cloud-level", "private"],
    &["--confirm-destructive", "lab-1", "components", "commit"],
    &["dns", "static-host", "nas.lan", "192.0.2.40"],
    &["vpn", "create", "Wireguard3"],
    &["vpn", "secret", "ike", "office"],
    &["vpn-server", "service", "sstp", "on"],
    &["vpn-server", "password", "vpn-user"],
    &[
        "--yes",
        "interfaces",
        "security-level",
        "Bridge0",
        "private",
    ],
    &["wan", "create", "Ethernet9"],
    &[
        "wifi",
        "band-steering",
        "--ap",
        "WifiMaster0/AccessPoint0",
        "on",
    ],
    &["mesh", "acquire", "Extender5"],
    &["config", "keep-alive"],
    &["dhcp", "remove-static-lease", "--mac", "02:00:00:00:36:01"],
    &["dhcp", "remove-pool", "Pool23"],
    &["schedules", "remove", "night"],
    &[
        "schedules",
        "remove-action",
        "night",
        "stop",
        "--minute",
        "0",
        "--hour",
        "7",
        "--days",
        "127",
    ],
    &[
        "vpn",
        "remove-wireguard-peer",
        "Wireguard3",
        "--public-key",
        "peer-key",
    ],
    &[
        "nat",
        "remove-forward",
        "--interface",
        "Bridge0",
        "--to-interface",
        "ISP",
    ],
    &[
        "clients",
        "speed-limit",
        "--mac",
        "02:00:00:00:44:01",
        "--rate",
        "5000",
    ],
    &[
        "clients",
        "remove-speed-limit",
        "--mac",
        "02:00:00:00:44:01",
    ],
    &["clients", "speed-limit-unregistered", "--rate", "5000"],
    &["clients", "remove-speed-limit-unregistered"],
    &[
        "segments",
        "speed-limit",
        "--interface",
        "Bridge0",
        "--rate",
        "5000",
    ],
    &["segments", "remove-speed-limit", "--interface", "Bridge0"],
    &["ntce", "qos", "on"],
    &["nvox", "set", "sip-common.udp-port", "5061"],
    &["nvox", "line-remove", "line-1"],
    &["ntce", "profile", "remove", "profile-1"],
    &[
        "ntce",
        "assign",
        "host",
        "--mac",
        "02:00:00:00:56:01",
        "--profile",
        "profile-1",
    ],
    &["segments", "mdns", "--relay", "off"],
    &["segments", "igmp-proxy", "--fast-leave", "on"],
    &[
        "segments",
        "igmp-role",
        "--interface",
        "Bridge0",
        "--role",
        "fork",
        "on",
    ],
    &["segments", "pppoe-pass", "--wan", "ISP", "--lan", "Bridge0"],
    &["segments", "remove-pppoe-pass"],
    &["segments", "ipv6-subnet", "Home", "--interface", "Bridge0"],
    &["segments", "remove-ipv6-subnet", "Home"],
    &[
        "dns",
        "filter-assign",
        "--interface",
        "Bridge0",
        "--profile",
        "profile-1",
        "--remove",
    ],
    &[
        "dyndns",
        "create",
        "alpha",
        "--service",
        "noip",
        "--domain",
        "a.example.invalid",
    ],
    &["dyndns", "remove", "alpha"],
    &["dyndns", "domain", "alpha", "b.example.invalid"],
    &["wifi", "acl", "type", "WifiMaster1/AccessPoint0", "none"],
    &[
        "wifi",
        "acl",
        "add",
        "WifiMaster1/AccessPoint0",
        "02:00:00:00:00:01",
    ],
    &[
        "wifi",
        "acl",
        "remove",
        "WifiMaster1/AccessPoint0",
        "02:00:00:00:00:01",
    ],
    &["wifi", "acl", "clear", "WifiMaster1/AccessPoint0"],
    &[
        "wifi",
        "uplink",
        "connect",
        "WifiMaster0/WifiStation0",
        "ssid-5",
        "--security",
        "open",
    ],
    &["wifi", "uplink", "forget", "WifiMaster0/WifiStation0"],
    &["wifi", "uplink", "wps", "WifiMaster0/WifiStation0"],
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewer_writes_exit_10_and_send_nothing() -> TestResult {
    let lab = Lab::spawn("role = \"viewer\"").await?;
    for args in WRITES {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "kcc {args:?}: {run:?}");
        assert!(
            run.stderr
                .contains(&tr(Locale::En, keys::CLI_ERROR_POLICY, None)),
            "{}",
            run.stderr
        );
        assert_eq!(
            lab.fake.request_count(),
            0,
            "kcc {args:?}: {:?}",
            lab.fake.request_log()
        );
    }
    let entries = read_entries(&lab.env.state_dir())?;
    assert_eq!(entries.len(), WRITES.len(), "{entries:?}");
    assert!(
        entries
            .iter()
            .all(|entry| entry.action == "cli.refused" && entry.outcome == "forbidden"),
        "{entries:?}"
    );
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_scope_writes_exit_10_and_send_nothing() -> TestResult {
    let lab = Lab::spawn("role = \"operator\"\nrouter_scope = [\"prod-*\"]").await?;
    for args in WRITES {
        let run = lab.run(args)?;
        assert_eq!(run.code, 10_i32, "kcc {args:?}: {run:?}");
        assert_eq!(
            lab.fake.request_count(),
            0,
            "kcc {args:?}: {:?}",
            lab.fake.request_log()
        );
    }
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diagnostics_outside_the_scope_exit_10_and_send_nothing() -> TestResult {
    let lab = Lab::spawn("role = \"viewer\"\nrouter_scope = [\"prod-*\"]").await?;
    let run = lab.run(&["diagnostics", "ping", "192.0.2.1"])?;
    assert_eq!(run.code, 10_i32, "{run:?}");
    assert_eq!(lab.fake.request_count(), 0, "{:?}", lab.fake.request_log());
    lab.shutdown().await
}
