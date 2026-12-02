//! Route and NAT removals on the rows a 5.1.10 router keeps.
//!
//! A route, a port forward and a translated interface are removed by their key, and a key
//! the router does not list exits 4 with nothing sent.

use core::error::Error;

use super::lab::Lab;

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
