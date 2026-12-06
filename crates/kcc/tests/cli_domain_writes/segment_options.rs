//! Todo 44 (B3): the segment options on the command line.
//!
//! Each option command writes what it names and `segments options` lists it, each removal exits
//! 0 for a listed item and 4 for one the router does not list, and a content filter is taken
//! off by its interface.

use core::error::Error;

use super::{
    lab::Lab,
    speed_options::{lines, run},
};

/// Todo 44 (B3): the options are written one command each and read back by
/// `segments options`; each removal exits 0 for a listed item and 4 for one that is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_segment_options_are_set_read_and_removed() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;

    for args in [
        vec!["segments", "mdns", "--relay", "off", "--enforce", "on"],
        vec![
            "segments",
            "igmp-proxy",
            "--fast-leave",
            "on",
            "--igmp-version",
            "igmp-v2",
        ],
        vec![
            "segments",
            "igmp-role",
            "--interface",
            "Bridge0",
            "--role",
            "downstream",
            "on",
        ],
        vec![
            "segments",
            "pppoe-pass",
            "--wan",
            "GigabitEthernet0/1",
            "--lan",
            "Bridge0",
        ],
        vec![
            "segments",
            "ipv6-subnet",
            "Home",
            "--interface",
            "Bridge0",
            "--mode",
            "slaac",
            "--prefix-length",
            "64",
        ],
    ] {
        assert_eq!(run(&lab, &args)?, 0_i32, "{args:?}");
    }

    let running = lab.fake.running_config_text();
    for held in [
        "reflector disable",
        "reflector enforce",
        "fast-leave",
        "force igmp-v2",
        "igmp downstream",
        "pppoe pass through GigabitEthernet0/1 Bridge0",
        "ipv6 subnet Home",
        "prefix length 64",
    ] {
        assert!(running.contains(held), "{held}: {running}");
    }
    let shown = lab.run(&["--router", "lab-1", "--json", "segments", "options"])?;
    assert_eq!(shown.code, 0_i32, "{shown:?}");
    assert!(shown.stdout.contains("\"Home\""), "{}", shown.stdout);

    assert_eq!(
        run(&lab, &["segments", "remove-ipv6-subnet", "Guest"])?,
        4_i32
    );
    for args in [
        vec!["segments", "remove-ipv6-subnet", "Home"],
        vec!["segments", "remove-pppoe-pass"],
    ] {
        assert_eq!(run(&lab, &args)?, 0_i32, "{args:?}");
    }
    assert_eq!(
        run(&lab, &["segments", "remove-pppoe-pass"])?,
        4_i32,
        "none is left"
    );
    let left = lab.fake.running_config_text();
    assert!(!left.contains("ipv6 subnet Home"), "{left}");
    assert!(!left.contains("pppoe pass"), "{left}");
    lab.shutdown().await
}

/// Todo 44 (B3): the content filter of an interface is taken off with `--remove`, the filter
/// of another interface staying.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_content_filter_is_taken_off_by_its_interface() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for line in [
        "dns-proxy filter assign interface profile Bridge0 profile-1",
        "dns-proxy filter assign interface profile Bridge1 profile-2",
    ] {
        assert!(lab.fake.configure(line), "{line}");
    }

    assert_eq!(
        run(
            &lab,
            &[
                "dns",
                "filter-assign",
                "--interface",
                "Bridge0",
                "--profile",
                "profile-1",
                "--remove"
            ]
        )?,
        0_i32
    );

    assert_eq!(
        lines(&lab.fake, "filter assign"),
        ["dns-proxy filter assign interface profile Bridge1 profile-2"]
    );
    assert_eq!(
        run(
            &lab,
            &[
                "dns",
                "filter-assign",
                "--interface",
                "Bridge0",
                "--profile",
                "profile-1",
                "--remove"
            ]
        )?,
        4_i32,
        "the assignment is gone"
    );
    lab.shutdown().await
}

/// Todo 44 (B4): a limit on the segment kcc reaches the router through needs `--yes`, setting
/// or removing it, and an unconfirmed run sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_on_the_management_segment_needs_yes_and_sends_nothing_without_it()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let set = [
        "segments",
        "speed-limit",
        "--interface",
        "Bridge0",
        "--rate",
        "4000",
    ];

    assert_eq!(run(&lab, &set)?, 10_i32, "the unconfirmed set");
    assert_eq!(lines(&lab.fake, "traffic-shape"), Vec::<String>::new());
    assert_eq!(
        run(
            &lab,
            &[
                "--yes",
                "segments",
                "speed-limit",
                "--interface",
                "Bridge0",
                "--rate",
                "4000"
            ]
        )?,
        0_i32
    );

    let remove = ["segments", "remove-speed-limit", "--interface", "Bridge0"];
    assert_eq!(run(&lab, &remove)?, 10_i32, "the unconfirmed removal");
    assert_eq!(
        lines(&lab.fake, "traffic-shape"),
        ["traffic-shape rate 4000"]
    );
    lab.shutdown().await
}
