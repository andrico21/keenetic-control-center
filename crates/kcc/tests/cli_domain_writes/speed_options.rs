//! Todo 44: the speed limits on the command line.
//!
//! Each command writes what it names and reads it back, a removal names the one row the router
//! lists and exits 4 for one it does not (sending nothing), and a rate out of range is refused
//! before any request.

use core::error::Error;

use kcc_testkit::Handle;

use super::lab::Lab;

/// The lines of the running configuration of `router` that mention `word`, trimmed.
pub(crate) fn lines(router: &Handle, word: &str) -> Vec<String> {
    router
        .running_config_text()
        .lines()
        .map(str::trim)
        .filter(|line| line.contains(word))
        .map(str::to_owned)
        .collect()
}

/// The parser lines `router` was sent, reads excluded.
pub(crate) fn written(router: &Handle) -> Vec<String> {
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

/// Runs `kcc --router lab-1 <args>` and returns its exit code.
pub(crate) fn run(lab: &Lab, args: &[&str]) -> Result<i32, Box<dyn Error>> {
    let mut all = vec!["--router", "lab-1"];
    all.extend(args.iter().copied());
    Ok(lab.run(&all)?.code)
}

/// Todo 44 (B4): a client's limit is written by its MAC address and removed by it, the
/// neighbour's limit stays, and an unlisted client's removal exits 4 and sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_limit_is_set_and_removed_by_its_mac() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    assert!(
        lab.fake
            .configure("ip traffic-shape host 02:00:00:00:44:02 rate 2000")
    );

    assert_eq!(
        run(
            &lab,
            &[
                "clients",
                "speed-limit",
                "--mac",
                "02:00:00:00:44:01",
                "--rate",
                "5000"
            ]
        )?,
        0_i32
    );
    assert_eq!(
        lines(&lab.fake, "traffic-shape"),
        [
            "ip traffic-shape host 02:00:00:00:44:02 rate 2000",
            "ip traffic-shape host 02:00:00:00:44:01 rate 5000"
        ]
    );

    let before = written(&lab.fake).len();
    assert_eq!(
        run(
            &lab,
            &[
                "clients",
                "remove-speed-limit",
                "--mac",
                "02:00:00:00:44:09"
            ]
        )?,
        4_i32,
        "a client the router lists no limit for"
    );
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");

    assert_eq!(
        run(
            &lab,
            &[
                "clients",
                "remove-speed-limit",
                "--mac",
                "02:00:00:00:44:01"
            ]
        )?,
        0_i32
    );
    assert_eq!(
        lines(&lab.fake, "traffic-shape"),
        ["ip traffic-shape host 02:00:00:00:44:02 rate 2000"]
    );
    lab.shutdown().await
}

/// Todo 44 (B4): the limit of every unregistered client and a segment's are set and removed,
/// and a rate outside the range is refused before any request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unregistered_and_segment_limits_and_the_rate_range() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;

    assert_eq!(
        run(
            &lab,
            &["clients", "speed-limit-unregistered", "--rate", "1000"]
        )?,
        10_i32,
        "setting the limit of every unregistered client needs --yes"
    );
    assert_eq!(
        run(
            &lab,
            &[
                "--yes",
                "clients",
                "speed-limit-unregistered",
                "--rate",
                "1000"
            ]
        )?,
        0_i32
    );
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
                "4000",
                "--upstream",
                "500"
            ]
        )?,
        0_i32
    );
    assert_eq!(
        lines(&lab.fake, "traffic-shape"),
        [
            "traffic-shape rate 4000 asymmetric 500",
            "ip traffic-shape unknown-host rate 1000"
        ]
    );

    let before = written(&lab.fake).len();
    assert_ne!(
        run(
            &lab,
            &["clients", "speed-limit-unregistered", "--rate", "0"]
        )?,
        0_i32
    );
    assert_ne!(
        run(
            &lab,
            &["clients", "speed-limit-unregistered", "--rate", "100000001"]
        )?,
        0_i32
    );
    assert_eq!(
        written(&lab.fake).len(),
        before,
        "the refused rates sent no line"
    );

    assert_eq!(
        run(&lab, &["clients", "remove-speed-limit-unregistered"])?,
        0_i32
    );
    assert_eq!(
        run(
            &lab,
            &[
                "--yes",
                "segments",
                "remove-speed-limit",
                "--interface",
                "Bridge0"
            ]
        )?,
        0_i32
    );
    assert_eq!(lines(&lab.fake, "traffic-shape"), Vec::<String>::new());
    lab.shutdown().await
}
