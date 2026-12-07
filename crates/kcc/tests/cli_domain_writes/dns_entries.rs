//! DNS records, domain lists and routes by domain list on the CLI: each removed by its key,
//! a route added with its flags, and an unlisted key or a second add refused unsent.

use core::error::Error;

use kcc_testkit::Handle;

use super::lab::Lab;

/// The lines the router holds before each test.
const HELD: [&str; 6] = [
    "ip host nas.example.invalid 192.0.2.10",
    "object-group fqdn list-1",
    "object-group fqdn list-1 include a.example.invalid",
    "object-group fqdn list-1 exclude c.example.invalid",
    "object-group fqdn list-2",
    "dns-proxy route object-group list-1 198.51.100.1 Wireguard0 auto reject",
];

/// The parser lines `router` was sent, reads excluded.
fn written(router: &Handle) -> Vec<String> {
    router
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// A lab whose router holds [`HELD`].
async fn holding() -> Result<Lab, Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for line in HELD {
        assert!(lab.fake.configure(line), "{line}");
    }
    Ok(lab)
}

/// Todo 32: `kcc dns remove-static-host`, `remove-fqdn-group` (whole, `--include`,
/// `--exclude`) and `remove-route` remove one entry each by its key and exit 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entries_are_removed_by_their_key() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;

    for args in [
        vec![
            "dns",
            "remove-static-host",
            "nas.example.invalid",
            "192.0.2.10",
        ],
        vec![
            "dns",
            "remove-fqdn-group",
            "list-1",
            "--include",
            "a.example.invalid",
        ],
        vec![
            "dns",
            "remove-fqdn-group",
            "list-1",
            "--exclude",
            "c.example.invalid",
        ],
        vec!["dns", "remove-route", "list-1", "--interface", "Wireguard0"],
        vec!["dns", "remove-fqdn-group", "list-2"],
    ] {
        let mut all = vec!["--router", "lab-1"];
        all.extend(args.iter().copied());
        let run = lab.run(&all)?;
        assert_eq!(run.code, 0_i32, "{args:?}: {run:?}");
    }

    let running = lab.fake.running_config_text();
    for gone in [
        "ip host",
        "fqdn list-1 include",
        "fqdn list-1 exclude",
        "dns-proxy route",
        "list-2",
    ] {
        assert!(!running.contains(gone), "{gone}: {running}");
    }
    assert!(running.contains("object-group fqdn list-1"), "{running}");
    lab.shutdown().await?;
    Ok(())
}

/// Todo 32: a whole-list removal that also names an included and an excluded domain, or a
/// description, exits 2 (usage) and sends nothing; only the bare command takes the list off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whole_list_removal_with_another_member_is_refused() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;
    let before = written(&lab.fake);

    for args in [
        vec![
            "dns",
            "remove-fqdn-group",
            "list-1",
            "--include",
            "a.example.invalid",
            "--exclude",
            "c.example.invalid",
        ],
        vec![
            "dns",
            "remove-fqdn-group",
            "list-2",
            "--description",
            "text",
        ],
    ] {
        let mut all = vec!["--router", "lab-1"];
        all.extend(args.iter().copied());
        let run = lab.run(&all)?;
        assert_eq!(run.code, 2_i32, "{args:?}: {run:?}");
    }

    assert_eq!(written(&lab.fake), before, "nothing sent");
    let running = lab.fake.running_config_text();
    for kept in [
        "object-group fqdn list-1 include a.example.invalid",
        "object-group fqdn list-1 exclude c.example.invalid",
        "object-group fqdn list-2",
    ] {
        assert!(running.contains(kept), "{kept}: {running}");
    }
    lab.shutdown().await?;
    Ok(())
}

/// Todo 32: `kcc dns route --auto --reject` sends the route with both keywords and exits
/// 0; the same list and interface again exits 4 and sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_is_added_once_with_its_flags() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;
    let args = [
        "--router",
        "lab-1",
        "dns",
        "route",
        "list-2",
        "--interface",
        "Wireguard1",
        "--auto",
        "--reject",
    ];

    let added = lab.run(&args)?;
    let before = written(&lab.fake);
    let again = lab.run(&args)?;

    assert_eq!(added.code, 0_i32, "{added:?}");
    assert!(
        before.contains(&"dns-proxy route object-group list-2 Wireguard1 auto reject".to_owned())
    );
    assert_eq!(again.code, 4_i32, "{again:?}");
    assert_eq!(written(&lab.fake), before, "nothing sent");
    lab.shutdown().await?;
    Ok(())
}

/// Todo 32: a removal of a record, list, entry or route the router does not list, and a
/// second add of a listed list, exit 4 and send nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlisted_removal_or_a_listed_add_exits_four() -> Result<(), Box<dyn Error>> {
    let lab = holding().await?;
    let before = written(&lab.fake);

    for args in [
        vec![
            "dns",
            "remove-static-host",
            "nas.example.invalid",
            "192.0.2.11",
        ],
        vec!["dns", "remove-fqdn-group", "list-9"],
        vec![
            "dns",
            "remove-fqdn-group",
            "list-1",
            "--include",
            "c.example.invalid",
        ],
        vec!["dns", "remove-route", "list-1", "--interface", "Wireguard1"],
        vec!["dns", "fqdn-group", "list-1"],
    ] {
        let mut all = vec!["--router", "lab-1"];
        all.extend(args.iter().copied());
        let run = lab.run(&all)?;
        assert_eq!(run.code, 4_i32, "{args:?}: {run:?}");
    }

    assert_eq!(written(&lab.fake), before, "nothing sent");
    lab.shutdown().await?;
    Ok(())
}

/// `kcc dns filter-assign --remove` takes one client's filter off by the name the router lists.
///
/// The neighbour's row stays, and a client or a name the router does not list is refused
/// before anything is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_filter_is_removed_by_the_row_the_router_lists() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for line in [
        "dns-proxy filter assign host preset 02:00:00:00:25:01 preset-1",
        "dns-proxy filter assign host preset 02:00:00:00:25:02 preset-1",
    ] {
        assert!(lab.fake.configure(line), "{line}");
    }
    let before = written(&lab.fake);

    for args in [
        ["--host", "02:00:00:00:25:09", "--preset", "preset-1"],
        ["--host", "02:00:00:00:25:01", "--preset", "preset-2"],
        ["--host", "02:00:00:00:25:01", "--profile", "preset-1"],
    ] {
        let mut all = vec!["dns", "filter-assign", "--remove"];
        all.extend(args);
        let run = lab.run(&all)?;
        assert_ne!(run.code, 0_i32, "{args:?}: {run:?}");
    }
    assert_eq!(written(&lab.fake), before, "nothing sent");

    drop(lab.json(&[
        "dns",
        "filter-assign",
        "--remove",
        "--host",
        "02:00:00:00:25:01",
        "--preset",
        "preset-1",
    ])?);

    let running = lab.fake.running_config_text();
    assert!(!running.contains("02:00:00:00:25:01 preset-1"), "{running}");
    assert!(running.contains("02:00:00:00:25:02 preset-1"), "{running}");
    lab.shutdown().await?;
    Ok(())
}
