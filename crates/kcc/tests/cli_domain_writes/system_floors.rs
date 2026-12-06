//! System option commands where a lost safe default or a missed gate would hurt.
//!
//! A port link change on a router whose bridge lists only VLANs, a button handler that
//! restarts the router in any letter case, a name in another letter case than the router
//! lists, a change that waits for a restart, and a connection table too small to work.

use core::error::Error;

use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use super::lab::Lab;

/// The parser lines `lab`'s router was sent after its first `before` requests.
fn sent_since(lab: &Lab, before: u64) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(lab
        .fake
        .request_log()
        .iter()
        .skip(usize::try_from(before)?)
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect())
}

/// A router that lists the destructive handlers in lower and upper case.
fn lists_handlers_in_other_cases() -> kcc_testkit::FakeRouterBuilder {
    let handler =
        json!({"protected": true, "short_description": "Synthetic.", "switch_related": false});
    FakeRouter::builder(Profile::default()).show_fixture(
        "button/handlers",
        json!({"handler": {"reboot": handler, "FACTORYRESET": handler}}),
    )
}

/// A link change on a router whose bridge lists only VLANs is a management change.
///
/// Without `--yes` it asks and sends nothing; with it the change runs inside the recovery
/// timer, whichever spelling names the port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_speed_asks_first_and_runs_in_the_timer_when_the_bridge_lists_only_vlans()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::behind_vlans().await?;
    let before = lab.fake.request_count();

    let asked = lab.run(&[
        "--router",
        "lab-1",
        "interfaces",
        "speed",
        "GigabitEthernet0/2",
        "10",
    ])?;

    assert_eq!(asked.code, 10_i32, "{asked:?}");
    assert!(
        sent_since(&lab, before)?
            .iter()
            .all(|line| !line.contains("speed")),
        "nothing was sent before the confirmation"
    );
    for spelling in ["2", "GigabitEthernet0/2"] {
        let mark = lab.fake.request_count();
        let run = lab.run(&[
            "--router",
            "lab-1",
            "--yes",
            "interfaces",
            "speed",
            spelling,
            "10",
        ])?;
        assert_eq!(run.code, 0_i32, "{spelling}: {run:?}");
        let sent = sent_since(&lab, mark)?;
        assert_eq!(
            sent.len(),
            3,
            "{spelling}: the timer is armed and disarmed: {sent:?}"
        );
        assert_eq!(
            sent.get(1).map(String::as_str),
            Some("interface GigabitEthernet0/2 speed 10"),
            "{spelling}"
        );
    }
    lab.shutdown().await?;
    Ok(())
}

/// A destructive handler needs the destructive confirmation whatever its letter case, and the
/// destructive permission, which an operator lacks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handler_that_restarts_the_router_needs_the_confirmation_in_any_letter_case()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::with_builder("", lists_handlers_in_other_cases()).await?;
    let operator =
        Lab::with_builder("role = \"operator\"", lists_handlers_in_other_cases()).await?;

    for handler in ["reboot", "FACTORYRESET"] {
        let before = lab.fake.request_count();
        let refused = lab.run(&[
            "--router", "lab-1", "system", "button", "FN1", "hold", handler,
        ])?;
        assert_ne!(refused.code, 0_i32, "{handler}: {refused:?}");
        assert!(
            sent_since(&lab, before)?
                .iter()
                .all(|line| !line.contains("system button")),
            "{handler}: nothing was sent without the confirmation"
        );

        let confirmed = lab.run(&[
            "--router",
            "lab-1",
            "--confirm-destructive",
            "lab-1",
            "system",
            "button",
            "FN1",
            "hold",
            handler,
        ])?;
        assert_eq!(confirmed.code, 0_i32, "{handler}: {confirmed:?}");
        assert!(
            lab.fake
                .running_config_text()
                .contains(&format!("system button FN1 on hold do {handler}")),
            "{handler}"
        );

        let operator_mark = operator.fake.request_count();
        let forbidden = operator.run(&[
            "--router",
            "lab-1",
            "--confirm-destructive",
            "lab-1",
            "system",
            "button",
            "FN1",
            "hold",
            handler,
        ])?;
        assert_ne!(forbidden.code, 0_i32, "{handler}: {forbidden:?}");
        assert!(
            sent_since(&operator, operator_mark)?
                .iter()
                .all(|line| !line.contains("system button")),
            "{handler}: an operator sends nothing"
        );
    }
    lab.shutdown().await?;
    operator.shutdown().await?;
    Ok(())
}

/// A name the router lists in another letter case than typed is refused before anything is
/// sent; the listed spelling goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_led_named_in_another_letter_case_is_refused_unsent() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = lab.fake.request_count();

    let variant = lab.run(&["--router", "lab-1", "system", "led", "fn_1", "BackupWan"])?;

    assert_ne!(variant.code, 0_i32, "{variant:?}");
    assert!(
        sent_since(&lab, before)?
            .iter()
            .all(|line| !line.contains("system led")),
        "nothing was sent"
    );
    let listed = lab.run(&["--router", "lab-1", "system", "led", "FN_1", "BackupWan"])?;
    assert_eq!(listed.code, 0_i32, "{listed:?}");
    lab.shutdown().await?;
    Ok(())
}

/// A setting that applies after a restart says so and never restarts the router.
///
/// The CDN mode, zRAM and the accelerator say so in the document and in the human output; a
/// setting that applies at once says nothing of the kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setting_that_waits_for_a_restart_says_so_and_never_restarts_the_router()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = lab.fake.request_count();

    for args in [
        &["system", "cdn", "non-local"][..],
        &["system", "zram", "on"],
        &["system", "accelerator", "hardware", "on"],
    ] {
        let mut json_args = vec!["--router", "lab-1"];
        json_args.extend_from_slice(args);
        let document = lab.json(&json_args)?;
        assert_eq!(
            document.get("restart_required"),
            Some(&json!(true)),
            "{args:?}: {document}"
        );
    }
    let human = lab.run(&["--router", "lab-1", "system", "cdn", "disable"])?;
    assert_eq!(human.code, 0_i32, "{human:?}");
    assert!(
        human.stderr.contains(&tr(
            Locale::En,
            keys::WEB_SYSTEM_OPTIONS_RESTART_NOTICE,
            None
        )),
        "{human:?}"
    );
    let at_once = lab.json(&[
        "--router",
        "lab-1",
        "system",
        "conntrack",
        "lockout-duration",
        "90",
    ])?;
    assert_eq!(at_once.get("restart_required"), None, "{at_once}");
    assert!(
        sent_since(&lab, before)?
            .iter()
            .all(|line| !line.contains("reboot") && !line.contains("system mode")),
        "kcc never restarts the router"
    );
    lab.shutdown().await?;
    Ok(())
}

/// A connection table below the floor is refused before anything is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_table_below_the_floor_is_refused_unsent() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = lab.fake.request_count();

    let run = lab.run(&[
        "--router",
        "lab-1",
        "system",
        "conntrack",
        "max-entries",
        "100",
    ])?;

    assert_ne!(run.code, 0_i32, "{run:?}");
    assert!(
        sent_since(&lab, before)?
            .iter()
            .all(|line| !line.contains("conntrack")),
        "nothing was sent"
    );
    lab.shutdown().await?;
    Ok(())
}
