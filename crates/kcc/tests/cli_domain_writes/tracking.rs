//! VRRP tracking and routes by domain list of connection policies on the command line.
//!
//! A router that reports KeeneticOS 5.2: the lines sent, the confirmation a management change
//! needs, and a name the router does not list refused with nothing sent.

use core::error::Error;

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use super::{
    lab::Lab,
    speed_options::{run, written},
};

/// A lab whose router reports KeeneticOS 5.2 and keeps the configuration `lines`.
async fn lab(lines: &[&str]) -> Result<Lab, Box<dyn Error>> {
    let version = json!({
        "title": "5.2.2", "release": "5.02.C.2.0-1", "model": "Keenetic Ultra", "device": "Ultra",
        "hw_id": "KN-1811", "hw_version": "10000000", "hw_type": "router",
        "sandbox": "stable", "vendor": "Keenetic", "manufacturer": "Keenetic Ltd.",
        "series": "KN", "region": "EA",
        "ndm": {"exact": "0-00000000", "cdate": "1 Jan 2026"},
        "ndw": {"components": "base", "features": "wifi2ghz"}
    });
    let builder = FakeRouter::builder(Profile::default()).show_fixture("version", version);
    let lab = Lab::with_builder("", builder).await?;
    for line in lines {
        assert!(lab.fake.configure(line), "{line}");
    }
    Ok(lab)
}

/// A route by domain list is added, listed and removed, and a list the router does not keep
/// exits 4 with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_route_by_domain_list_is_added_listed_and_removed() -> Result<(), Box<dyn Error>> {
    let lab = lab(&["object-group fqdn list-1", "ip policy Policy9"]).await?;
    let route = |group: &'static str, remove: bool| {
        let mut args = vec![
            "policies",
            "dns-route",
            "Policy9",
            "--group",
            group,
            "--interface",
            "ISP",
            "--auto",
        ];
        if remove {
            args.push("--remove");
        }
        args
    };
    let before = written(&lab.fake).len();

    assert_eq!(run(&lab, &route("list-2", false))?, 4_i32);
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(run(&lab, &route("list-1", false))?, 0_i32);
    let listed = lab.json(&["policies", "dns-routes"])?;
    assert!(listed.to_string().contains("list-1"), "{listed}");
    assert!(
        lab.fake
            .running_config_text()
            .contains("dns-proxy route object-group list-1 ISP auto")
    );
    assert_eq!(run(&lab, &route("list-1", true))?, 0_i32);

    assert!(
        !lab.fake
            .running_config_text()
            .contains("dns-proxy route object-group")
    );
    lab.shutdown().await
}

/// An object is added and removed; attaching it to a VRRP group is a management change that
/// needs `--yes`, and an object the router does not keep exits 4 with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tracking_object_is_added_attached_and_removed() -> Result<(), Box<dyn Error>> {
    let lab = lab(&["interface Bridge0 vrrp group 1"]).await?;
    assert_eq!(
        run(
            &lab,
            &[
                "routes",
                "tracking",
                "ip-routing",
                "1",
                "--interface",
                "ISP"
            ]
        )?,
        0_i32
    );
    let attach = |yes: bool, id: &'static str| {
        let mut args = Vec::new();
        if yes {
            args.push("--yes");
        }
        args.extend([
            "routes",
            "tracking",
            "attach",
            id,
            "--interface",
            "Bridge0",
            "--group",
            "1",
            "--decrement",
            "10",
        ]);
        args
    };
    let before = written(&lab.fake).len();

    assert_eq!(run(&lab, &attach(true, "9"))?, 4_i32);
    assert_ne!(
        run(&lab, &attach(false, "1"))?,
        0_i32,
        "a management change asks first"
    );
    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(run(&lab, &attach(true, "1"))?, 0_i32);
    let listed = lab.json(&["routes", "tracking", "list"])?;
    assert!(listed.to_string().contains("decrement"), "{listed}");
    assert_eq!(
        run(
            &lab,
            &[
                "--yes",
                "routes",
                "tracking",
                "detach",
                "1",
                "--interface",
                "Bridge0",
                "--group",
                "1"
            ]
        )?,
        0_i32
    );
    assert_eq!(
        run(&lab, &["routes", "tracking", "ip-routing", "1", "--remove"])?,
        0_i32
    );

    assert!(!lab.fake.running_config_text().contains("track ip-routing"));
    lab.shutdown().await
}

/// Removing an object a VRRP group has attached is a management change: it needs `--yes` and
/// sends nothing without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_an_attached_tracking_object_needs_confirmation() -> Result<(), Box<dyn Error>> {
    let lab = lab(&[
        "track ip-routing 1 interface ISP",
        "interface Bridge0 vrrp group 1 track 1 decrement 10",
    ])
    .await?;
    let remove = |yes: bool| {
        let mut args = Vec::new();
        if yes {
            args.push("--yes");
        }
        args.extend(["routes", "tracking", "ip-routing", "1", "--remove"]);
        args
    };
    let before = written(&lab.fake).len();

    assert_ne!(
        run(&lab, &remove(false))?,
        0_i32,
        "a management change asks first"
    );

    assert_eq!(written(&lab.fake).len(), before, "nothing was sent");
    assert_eq!(run(&lab, &remove(true))?, 0_i32);
    assert!(!lab.fake.running_config_text().contains("track ip-routing"));
    lab.shutdown().await
}
