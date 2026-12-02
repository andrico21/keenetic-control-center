//! DNS server writes on the rows a 5.1.10 router keeps.
//!
//! An HTTPS upstream added and verified, servers removed by their key, a removal the router
//! ignores reported.

use core::error::Error;

use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_testkit::FaultInjection;

use super::lab::Lab;

/// A DNS-over-HTTPS resolver of the tests.
const URL: &str = "https://doh-1.example.invalid/dns-query";

/// Todo 25: `kcc dns https-upstream` exits 0 when the router keeps the upstream as a
/// `{url, format}` row (it failed with "not applied" on such a router).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_doh_server_on_the_router_row_shape_exits_zero() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;

    let run = lab.run(&[
        "--router",
        "lab-1",
        "dns",
        "https-upstream",
        URL,
        "--format",
        "dnsm",
    ])?;

    assert_eq!(run.code, 0_i32, "{run:?}");
    assert!(
        lab.fake
            .running_config_text()
            .contains(&format!("dns-proxy https upstream {URL} dnsm"))
    );
    lab.shutdown().await?;
    Ok(())
}

/// Todo 25: `kcc dns remove-https-upstream`, `remove-tls-upstream` and
/// `remove-name-server` remove one server each, named by its key, and exit 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn servers_are_removed_by_their_key() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for line in [
        "dns-proxy https upstream https://doh-1.example.invalid/dns-query dnsm on ISP",
        "dns-proxy tls upstream 192.0.2.67 853 sni dot-1.example.invalid",
        "ip name-server 198.51.100.54 \"\" on ISP",
        "ip name-server 198.51.100.54 \"\" on Bridge0",
    ] {
        assert!(lab.fake.configure(line), "{line}");
    }

    for args in [
        vec!["dns", "remove-https-upstream", URL],
        vec!["dns", "remove-tls-upstream", "192.0.2.67", "--port", "853"],
        vec![
            "dns",
            "remove-name-server",
            "198.51.100.54",
            "--domain",
            "",
            "--interface",
            "ISP",
        ],
    ] {
        let mut all = vec!["--router", "lab-1"];
        all.extend(args.iter().copied());
        let run = lab.run(&all)?;
        assert_eq!(run.code, 0_i32, "{args:?}: {run:?}");
    }

    let running = lab.fake.running_config_text();
    assert!(!running.contains("https upstream"), "{running}");
    assert!(!running.contains("tls upstream"), "{running}");
    assert!(!running.contains("\"\" on ISP"), "{running}");
    assert!(running.contains("\"\" on Bridge0"), "{running}");
    lab.shutdown().await?;
    Ok(())
}

/// Todo 25: `kcc dns tls-upstream` without `--port` gets the router's default port, 853.
///
/// On a router that ignores the write, the address held on port 1853 now exits 6 (it
/// exited 0).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dot_server_without_a_port_beside_another_port_exits_six() -> Result<(), Box<dyn Error>> {
    let lab = Lab::with_faults("", FaultInjection::default().silent_noop_path("parse")).await?;
    assert!(lab.fake.configure("dns-proxy tls upstream 192.0.2.67 1853"));

    let run = lab.run(&["--router", "lab-1", "dns", "tls-upstream", "192.0.2.67"])?;

    assert_eq!(run.code, 6_i32, "{run:?}");
    assert!(
        run.stderr
            .contains(&tr(Locale::En, keys::CLI_ERROR_NOT_APPLIED, None)),
        "{}",
        run.stderr
    );
    lab.shutdown().await?;
    Ok(())
}

/// Todo 25: `kcc dns remove-*` of a server the router does not list exits 4.
///
/// Nothing is sent (it printed "applied"). The cases are an unknown address, a plain
/// server whose address the router lists only on an interface, and an HTTPS server that is
/// not configured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_server_the_router_does_not_list_exits_four() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let bound = "ip name-server 198.51.100.54 \"\" on ISP";
    assert!(lab.fake.configure(bound));

    for args in [
        ["dns", "remove-name-server", "192.0.2.99"],
        ["dns", "remove-name-server", "198.51.100.54"],
        ["dns", "remove-https-upstream", URL],
    ] {
        let mut all = vec!["--router", "lab-1"];
        all.extend(args);
        let run = lab.run(&all)?;
        assert_eq!(run.code, 4_i32, "{args:?}: {run:?}");
    }

    let removals = lab
        .fake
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
        .count();
    assert_eq!(removals, 0, "nothing sent");
    assert!(lab.fake.running_config_text().contains(bound));
    lab.shutdown().await?;
    Ok(())
}

/// Todo 25: a removal the router acknowledges but does not apply exits 6 with "not
/// applied".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_the_router_ignores_exits_six() -> Result<(), Box<dyn Error>> {
    let lab = Lab::with_faults("", FaultInjection::default().silent_noop_path("parse")).await?;
    assert!(lab.fake.configure("ip name-server 192.0.2.53"));

    let run = lab.run(&[
        "--router",
        "lab-1",
        "dns",
        "remove-name-server",
        "192.0.2.53",
    ])?;

    assert_eq!(run.code, 6_i32, "{run:?}");
    assert!(
        run.stderr
            .contains(&tr(Locale::En, keys::CLI_ERROR_NOT_APPLIED, None)),
        "{}",
        run.stderr
    );
    assert!(
        lab.fake
            .running_config_text()
            .contains("ip name-server 192.0.2.53")
    );
    lab.shutdown().await?;
    Ok(())
}

/// Todo 34: `kcc dns rebind-protect` sets `auto`, `strict` and `off` on a router that keeps
/// the real shape (`rebind-protect auto`), each read back, and refuses another mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rebind_protection_is_set_both_ways_and_an_unknown_mode_is_refused()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    assert!(lab.fake.configure("dns-proxy rebind-protect auto"));
    for (mode, expected) in [
        ("off", None),
        ("strict", Some("rebind-protect strict")),
        ("auto", Some("rebind-protect auto")),
    ] {
        let run = lab.run(&["--router", "lab-1", "dns", "rebind-protect", mode])?;

        assert_eq!(run.code, 0_i32, "{mode}: {run:?}");
        let running = lab.fake.running_config_text();
        match expected {
            Some(line) => assert!(running.contains(line), "{mode}: {running}"),
            None => assert!(!running.contains("rebind-protect"), "{mode}: {running}"),
        }
    }
    let before = lab.fake.running_config_text();

    let unknown = lab.run(&["--router", "lab-1", "dns", "rebind-protect", "loose"])?;

    assert_eq!(unknown.code, 2_i32, "{unknown:?}");
    assert_eq!(lab.fake.running_config_text(), before, "nothing sent");
    lab.shutdown().await?;
    Ok(())
}
