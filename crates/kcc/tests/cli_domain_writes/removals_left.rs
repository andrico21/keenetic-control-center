//! Todo 49: a custom DNS filter profile, one allowed address of a WireGuard peer and a mesh
//! member are removed from the command line.

use core::error::Error;

use super::lab::Lab;

/// A WireGuard-shaped key made at run time.
fn key() -> String {
    format!("{}B=", "A".repeat(42))
}

/// Runs `kcc --router lab-1 <args>`.
fn run(lab: &Lab, args: &[&str]) -> Result<i32, Box<dyn Error>> {
    let mut all = vec!["--router", "lab-1"];
    all.extend(args.iter().copied());
    Ok(lab.run(&all)?.code)
}

/// The `no` lines the router was sent.
fn removals(lab: &Lab) -> Vec<String> {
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
        .collect()
}

/// A lab holding two filter profiles, a peer with two allowed addresses and two mesh members.
async fn holding() -> Result<Lab, Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let peer = key();
    for line in [
        "dns-proxy filter profile kids".to_owned(),
        "dns-proxy filter profile guests".to_owned(),
        "interface Wireguard7".to_owned(),
        format!("interface Wireguard7 wireguard peer {peer}"),
        format!("interface Wireguard7 wireguard peer {peer} allow-ips 192.0.2.0 255.255.255.0"),
        format!("interface Wireguard7 wireguard peer {peer} allow-ips 198.51.100.0 255.255.255.0"),
        "mws acquire member-49-a".to_owned(),
        "mws acquire member-49-b".to_owned(),
    ] {
        assert!(lab.fake.configure(&line), "{line}");
    }
    Ok(lab)
}

/// The removal of the allowed address `address` of the peer `peer`.
fn allowed<'call>(peer: &'call str, address: &'call str) -> Vec<&'call str> {
    vec![
        "vpn",
        "remove-wireguard-allowed-ip",
        "Wireguard7",
        "--public-key",
        peer,
        "--address",
        address,
        "--mask",
        "255.255.255.0",
    ]
}

/// The removal of the mesh member `member`, confirmed with `typed` and the router id.
fn member<'call>(member: &'call str, typed: &'call str) -> Vec<&'call str> {
    vec![
        "--confirm-destructive",
        "lab-1",
        "mesh",
        "remove-member",
        member,
        "--confirm-member",
        typed,
    ]
}

/// Todo 49: each removal exits 0, sends its one line and leaves the other items.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profiles_allowed_addresses_and_mesh_members_are_removed() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;
    let peer = key();

    for args in [
        vec!["dns", "remove-filter-profile", "kids"],
        allowed(&peer, "192.0.2.0"),
        member("member-49-a", "member-49-a"),
    ] {
        assert_eq!(run(&lab, &args)?, 0_i32, "{args:?}");
    }

    let sent = removals(&lab);
    assert_eq!(sent.len(), 3, "{sent:?}");
    let running = lab.fake.running_config_text();
    assert!(!running.contains("filter profile kids"), "{running}");
    assert!(running.contains("filter profile guests"), "{running}");
    assert!(!running.contains("allow-ips 192.0.2.0"), "{running}");
    assert!(running.contains("allow-ips 198.51.100.0"), "{running}");
    assert!(!running.contains("acquire member-49-a"), "{running}");
    assert!(running.contains("acquire member-49-b"), "{running}");
    lab.shutdown().await?;
    Ok(())
}

/// Todo 49: an item the router does not list exits 4, and a mesh removal without its
/// confirmations exits 10; neither sends anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlisted_or_unconfirmed_removal_sends_nothing() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;
    let peer = key();

    for args in [
        vec!["dns", "remove-filter-profile", "work"],
        allowed(&peer, "203.0.113.0"),
        member("member-49-z", "member-49-z"),
    ] {
        assert_eq!(run(&lab, &args)?, 4_i32, "{args:?}");
    }
    for args in [
        member("member-49-a", "member-49-b"),
        vec![
            "mesh",
            "remove-member",
            "member-49-a",
            "--confirm-member",
            "member-49-a",
        ],
    ] {
        assert_eq!(run(&lab, &args)?, 10_i32, "{args:?}");
    }

    assert_eq!(removals(&lab), Vec::<String>::new(), "nothing sent");
    lab.shutdown().await?;
    Ok(())
}
