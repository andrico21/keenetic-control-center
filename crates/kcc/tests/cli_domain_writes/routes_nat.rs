//! Route and NAT removals on the rows a 5.1.10 router keeps.
//!
//! A route, a port forward and a translated interface are removed by their key, and a key
//! the router does not list exits 4 with nothing sent.

use core::error::Error;

use kcc_testkit::FaultInjection;

use super::{lab::Lab, support::Run};

/// The removals the fake router received.
fn removals(lab: &Lab) -> usize {
    lab.fake
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| line.starts_with("no "))
        .count()
}

/// Todo 33: `kcc routes remove` removes the route the router keeps (with `auto`, `reject`
/// and a note) by its key and exits 0; a gateway the router does not list exits 4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_is_removed_by_its_key_and_an_unlisted_one_exits_four() -> Result<(), Box<dyn Error>>
{
    let lab = Lab::spawn("").await?;
    let kept = "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP auto reject text-9";
    assert!(lab.fake.configure(kept));
    let key = |gateway: &'static str| {
        [
            "--router",
            "lab-1",
            "routes",
            "remove",
            "--destination",
            "198.51.100.0",
            "--mask",
            "255.255.255.0",
            "--gateway",
            gateway,
            "--interface",
            "ISP",
        ]
    };

    let refused = lab.run(&key("192.0.2.253"))?;

    assert_eq!(refused.code, 4_i32, "{refused:?}");
    assert_eq!(removals(&lab), 0, "nothing sent");
    assert!(lab.fake.running_config_text().contains(kept));

    let removed = lab.run(&key("192.0.2.254"))?;

    assert_eq!(removed.code, 0_i32, "{removed:?}");
    assert!(
        !lab.fake
            .running_config_text()
            .contains("ip route 198.51.100.0")
    );
    lab.shutdown().await?;
    Ok(())
}

/// Todo 33: `kcc nat remove-forward` and `remove-interface` remove what the router lists
/// and exit 4, sending nothing, for what it does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_and_an_interface_are_removed_by_their_key_and_unlisted_ones_exit_four()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    assert!(
        lab.fake
            .configure("ip static tcp ISP 8443 192.0.2.44 443 text-1")
    );
    assert!(lab.fake.configure("ip nat Bridge0"));
    let forward = |port: &'static str| {
        [
            "--router",
            "lab-1",
            "nat",
            "remove-forward",
            "--protocol",
            "tcp",
            "--interface",
            "ISP",
            "--port",
            port,
            "--to-address",
            "192.0.2.44",
            "--to-port",
            "443",
        ]
    };

    let unlisted = lab.run(&forward("9443"))?;
    let untranslated = lab.run(&["--router", "lab-1", "nat", "remove-interface", "Bridge1"])?;

    assert_eq!(unlisted.code, 4_i32, "{unlisted:?}");
    assert_eq!(untranslated.code, 4_i32, "{untranslated:?}");
    assert_eq!(removals(&lab), 0, "nothing sent");
    let forwarded = lab.run(&forward("8443"))?;
    let translated = lab.run(&["--router", "lab-1", "nat", "remove-interface", "Bridge0"])?;

    assert_eq!(forwarded.code, 0_i32, "{forwarded:?}");
    assert_eq!(translated.code, 0_i32, "{translated:?}");
    let running = lab.fake.running_config_text();
    assert!(!running.contains("ip static"), "{running}");
    assert!(!running.contains("ip nat Bridge0"), "{running}");
    lab.shutdown().await?;
    Ok(())
}

/// The IPv4 rows the route tests configure: one network through two gateways on `ISP`, and
/// the first gateway on `Bridge0`.
const V4_ROWS: [&str; 3] = [
    "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP",
    "ip route 198.51.100.0 255.255.255.0 192.0.2.253 ISP",
    "ip route 198.51.100.0 255.255.255.0 192.0.2.254 Bridge0",
];

/// The IPv6 rows, in the same arrangement.
const V6_ROWS: [&str; 3] = [
    "ipv6 route 2001:db8:7::/64 ISP 2001:db8::1",
    "ipv6 route 2001:db8:7::/64 ISP 2001:db8::2",
    "ipv6 route 2001:db8:7::/64 Bridge0 2001:db8::1",
];

/// `kcc routes remove` naming the network and the `members` (`--gateway`, `--interface`)
/// given, of the family `ipv6` selects.
fn remove(ipv6: bool, members: &[&str]) -> Vec<String> {
    let mut command: Vec<String> = ["--router", "lab-1", "routes", "remove", "--destination"]
        .map(str::to_owned)
        .into();
    if ipv6 {
        command.extend(["2001:db8:7::/64".to_owned(), "--ipv6".to_owned()]);
    } else {
        command.extend([
            "198.51.100.0".to_owned(),
            "--mask".to_owned(),
            "255.255.255.0".to_owned(),
        ]);
    }
    command.extend(members.iter().map(|member| (*member).to_owned()));
    command
}

/// Runs `command` in `lab`.
fn run(lab: &Lab, command: &[String]) -> Result<Run, Box<dyn Error>> {
    let words: Vec<&str> = command.iter().map(String::as_str).collect();
    lab.run(&words)
}

/// Stack review S2: a route key names one row or `kcc routes remove` exits 4.
///
/// A key that names more than one route exits 4 with nothing sent, in both families; the
/// full key removes exactly one row, and a partial key that names one row removes that row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_key_names_one_row_or_exits_four() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for line in V4_ROWS.iter().chain(&V6_ROWS) {
        assert!(lab.fake.configure(line), "{line}");
    }
    for (ipv6, members) in [
        (false, vec!["--interface", "ISP"]),
        (false, vec![]),
        (false, vec!["--gateway", "192.0.2.254"]),
        (true, vec!["--interface", "ISP"]),
        (true, vec![]),
        (true, vec!["--gateway", "2001:db8::1"]),
    ] {
        let refused = run(&lab, &remove(ipv6, &members))?;

        assert_eq!(refused.code, 4_i32, "{ipv6} {members:?}: {refused:?}");
    }
    assert_eq!(removals(&lab), 0, "nothing sent");
    let before = lab.fake.running_config_text();
    for line in V4_ROWS.iter().chain(&V6_ROWS) {
        assert!(before.contains(line), "{line} stays: {before}");
    }

    for (ipv6, members) in [
        (
            false,
            vec!["--gateway", "192.0.2.254", "--interface", "ISP"],
        ),
        (false, vec!["--gateway", "192.0.2.253"]),
        (true, vec!["--gateway", "2001:db8::1", "--interface", "ISP"]),
        (true, vec!["--gateway", "2001:db8::2"]),
    ] {
        let removed = run(&lab, &remove(ipv6, &members))?;

        assert_eq!(removed.code, 0_i32, "{ipv6} {members:?}: {removed:?}");
    }
    let after = lab.fake.running_config_text();
    assert!(after.contains(V4_ROWS[2]), "{after}");
    assert!(after.contains(V6_ROWS[2]), "{after}");
    for line in [V4_ROWS[0], V4_ROWS[1], V6_ROWS[0], V6_ROWS[1]] {
        assert!(!after.contains(line), "{line} is gone: {after}");
    }
    lab.shutdown().await?;
    Ok(())
}

/// A route on another network, named by its interface only: the words of that line are not
/// the first words of the row's line.
const V4_OTHER: &str = "ip route 203.0.113.0 255.255.255.0 192.0.2.7 Bridge1";

/// Stack review S2: a removal by a unique partial key that the router acknowledges and does
/// not apply exits 6, never 0 with the row present.
///
/// Keys that are the first words of their row's line (a gateway on IPv4, an interface on
/// IPv6) and keys that are not (an interface on IPv4, a gateway on IPv6) are tried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_route_key_the_router_ignores_exits_six() -> Result<(), Box<dyn Error>> {
    let lab = Lab::with_faults("", FaultInjection::default().silent_noop_path("parse")).await?;
    for line in V4_ROWS.iter().chain(&V6_ROWS).chain(&[V4_OTHER]) {
        assert!(lab.fake.configure(line), "{line}");
    }

    let other: Vec<String> = [
        "--router",
        "lab-1",
        "routes",
        "remove",
        "--destination",
        "203.0.113.0",
        "--mask",
        "255.255.255.0",
        "--interface",
        "Bridge1",
    ]
    .map(str::to_owned)
    .into();
    let keys = [
        remove(false, &["--gateway", "192.0.2.253"]),
        remove(true, &["--gateway", "2001:db8::2"]),
        remove(true, &["--interface", "Bridge0"]),
        other,
    ];
    for command in &keys {
        let ignored = run(&lab, command)?;

        assert_eq!(ignored.code, 6_i32, "{command:?}: {ignored:?}");
    }
    let running = lab.fake.running_config_text();
    for line in [V4_ROWS[1], V4_OTHER, V6_ROWS[1], V6_ROWS[2]] {
        assert!(running.contains(line), "{line} stays: {running}");
    }
    lab.shutdown().await?;
    Ok(())
}
