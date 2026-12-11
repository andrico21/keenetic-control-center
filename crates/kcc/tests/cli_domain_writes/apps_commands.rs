//! `kcc apps`: file sharing and media.
//!
//! Each change is written and read back; a removal names the row the router lists and exits 4
//! for one it does not, whatever opens files to more of the network needs `--yes` (exit 10
//! without it), and a hostile word is refused unsent.

use core::error::Error;

use kcc_testkit::{
    FakeRouter, FakeRouterBuilder,
    model::{Firmware, Model, Profile},
};
use serde_json::json;

use super::{
    lab::Lab,
    speed_options::{lines, run, written},
};

/// A KN-3810, whose catalog has every application.
fn router() -> Result<FakeRouterBuilder, Box<dyn Error>> {
    Ok(FakeRouter::builder(Profile::new(
        Model::Kn3810,
        Firmware::V5_1,
    )?))
}

/// A lab over the KN-3810.
async fn media() -> Result<Lab, Box<dyn Error>> {
    let builder = router()?;
    Lab::with_builder("", builder).await
}

/// A share is added and removed by its listed label; the other share stays, an unlisted label or
/// another letter case exits 4 and sends nothing, and a hostile label or place exits 4 unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_share_is_added_and_removed_by_its_listed_label() -> Result<(), Box<dyn Error>> {
    let lab = media().await?;
    assert!(lab.fake.configure("cifs share keep volume-1:/keep"));

    let added = run(
        &lab,
        &[
            "apps",
            "share",
            "add",
            "docs",
            "volume-1:/docs",
            "--description",
            "My documents",
        ],
    )?;
    let sent = written(&lab.fake).len();
    let case = run(&lab, &["apps", "share", "remove", "Docs"])?;
    let hostile = run(&lab, &["apps", "share", "add", "a;b", "volume-1:/x"])?;
    let climbing = run(&lab, &["apps", "share", "add", "up", "volume-1:/../x"])?;
    let removed = run(&lab, &["apps", "share", "remove", "docs"])?;
    let again = run(&lab, &["apps", "share", "remove", "docs"])?;

    assert_eq!(added, 0_i32);
    assert_eq!(
        (case, hostile, climbing, again),
        (4_i32, 4_i32, 4_i32, 4_i32)
    );
    assert_eq!(
        written(&lab.fake).len(),
        sent + 1,
        "only the removal was sent"
    );
    assert_eq!(removed, 0_i32);
    assert_eq!(
        lines(&lab.fake, "share "),
        ["share keep volume-1:/keep".to_owned()]
    );
    let shown = lab.run(&["--router", "lab-1", "apps", "show"])?;
    assert_eq!(shown.code, 0_i32);
    assert!(shown.stdout.contains("\"keep\""), "{}", shown.stdout);
    Ok(())
}

/// A service and an option that exposes files are management changes: `--yes` is required (exit 10
/// without it, nothing sent), and an ordinary option needs none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_opens_files_to_more_of_the_network_needs_yes() -> Result<(), Box<dyn Error>> {
    let lab = media().await?;
    let commands: [&[&str]; 5] = [
        &["apps", "service", "cifs", "on"],
        &["apps", "service", "CIFS", "off"],
        &["apps", "switch", "cifs-permissive", "on"],
        &["apps", "set", "webdav-security-level", "PUBLIC"],
        &["apps", "set", "torrent-rpc-port", "8090 public"],
    ];

    let mut refused = Vec::new();
    for args in commands {
        refused.push(run(&lab, args)?);
    }
    let sent = written(&lab.fake);
    let ordinary = run(&lab, &["apps", "switch", "cifs-map-hidden", "on"])?;
    let mut confirmed = vec!["--yes"];
    confirmed.extend(commands[2]);
    let applied = run(&lab, &confirmed)?;

    assert_eq!(refused, [10_i32; 5]);
    assert_eq!(sent, Vec::<String>::new());
    assert_eq!((ordinary, applied), (0_i32, 0_i32));
    assert_eq!(lines(&lab.fake, "map-hidden"), ["map-hidden".to_owned()]);
    assert_eq!(lines(&lab.fake, "permissive"), ["permissive".to_owned()]);
    Ok(())
}

/// A setting is set and returned to the router's default; a value it does not take, a word the
/// command does not know and a setting that is not set exit 4 and send nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setting_is_set_and_returned_to_its_default() -> Result<(), Box<dyn Error>> {
    let lab = media().await?;

    let applied = run(&lab, &["apps", "set", "dlna-port", "8200"])?;
    let before = written(&lab.fake).len();
    let bad = run(&lab, &["apps", "set", "dlna-port", "70000"])?;
    let unknown = run(&lab, &["apps", "set", "dlna-colour", "1"])?;
    let cleared = run(&lab, &["apps", "reset", "dlna-port"])?;
    let again = run(&lab, &["apps", "reset", "dlna-port"])?;
    let none = run(&lab, &["apps", "reset", "torrent-peer-port"])?;

    assert_eq!(applied, 0_i32);
    assert_eq!((bad, unknown), (4_i32, 4_i32));
    assert_eq!(
        written(&lab.fake).len(),
        before + 1,
        "only the reset was sent"
    );
    assert_eq!((cleared, again, none), (0_i32, 4_i32, 4_i32));
    assert_eq!(lines(&lab.fake, "dlna port"), Vec::<String>::new());
    Ok(())
}

/// A DLNA directory is added and removed whole and a printer's switch names the printer the
/// router lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_and_a_printer_switch_name_what_the_router_lists() -> Result<(), Box<dyn Error>>
{
    let builder = router()?.show_fixture("printers", json!({"printer-1": {"id": "printer-1"}}));
    let lab = Lab::with_builder("", builder).await?;

    let added = run(&lab, &["apps", "directory", "add", "volume-1:/video"])?;
    let twice = run(&lab, &["apps", "directory", "add", "volume-1:/video"])?;
    let printer = run(
        &lab,
        &[
            "apps",
            "switch",
            "printer-status-polling",
            "on",
            "--printer",
            "printer-1",
        ],
    )?;
    let unlisted = run(
        &lab,
        &[
            "apps",
            "switch",
            "printer-status-polling",
            "on",
            "--printer",
            "printer-9",
        ],
    )?;
    let without = run(&lab, &["apps", "switch", "printer-status-polling", "on"])?;
    let removed = run(&lab, &["apps", "directory", "remove", "volume-1:/video"])?;

    assert_eq!((added, twice), (0_i32, 4_i32));
    assert_eq!((printer, unlisted, without), (0_i32, 4_i32, 4_i32));
    assert_eq!(removed, 0_i32);
    assert_eq!(
        lines(&lab.fake, "status-polling"),
        ["status-polling".to_owned()]
    );
    assert_eq!(lines(&lab.fake, "directory"), Vec::<String>::new());
    Ok(())
}
