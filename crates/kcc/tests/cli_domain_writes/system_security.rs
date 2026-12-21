//! The lockout and backup commands of `kcc system`: a management change that asks first, a
//! backup password that only a file or a prompt carries, and the destructive commit.

use core::{error::Error, str};
use std::process;

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::Value;

use super::lab::Lab;

/// A KN-1811 reporting KeeneticOS 5.2.2.
async fn lab() -> Result<Lab, Box<dyn Error>> {
    Lab::with_builder(
        "",
        FakeRouter::builder(Profile::default()).firmware("5.2.2", "5.02.C.2.0-0"),
    )
    .await
}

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lockout_policy_asks_first_runs_in_the_timer_and_is_removed() -> Result<(), Box<dyn Error>>
{
    let lab = lab().await?;
    let policy = [
        "--router",
        "lab-1",
        "system",
        "lockout",
        "HTTP",
        "--threshold",
        "5",
        "--duration",
        "30",
        "--window",
        "2",
    ];
    let before = lab.fake.request_count();
    let asked = lab.run(&policy)?;
    assert_eq!(asked.code, 10_i32, "{asked:?}");
    assert!(
        sent_since(&lab, before)?
            .iter()
            .all(|line| !line.contains("lockout-policy")),
        "nothing was sent before the confirmation"
    );

    let mark = lab.fake.request_count();
    let mut confirmed = vec!["--yes"];
    confirmed.extend(policy);
    let run = lab.run(&confirmed)?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    let sent = sent_since(&lab, mark)?;
    assert_eq!(
        sent.iter()
            .filter(|line| line.contains("lockout-policy"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["ip http lockout-policy 5 30 2"]
    );
    assert!(
        sent.first().is_some_and(|line| line.contains("fail-safe")),
        "the change runs inside the recovery timer: {sent:?}"
    );
    let listed = lab.json(&["system", "lockouts"])?;
    let http = listed
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row.get("service") == Some(&Value::from("http")))
        })
        .ok_or("the policy is listed")?;
    assert_eq!(
        http.pointer("/configured/threshold"),
        Some(&Value::from(5_u32))
    );

    let reset_mark = lab.fake.request_count();
    let removed = lab.run(&[
        "--router", "lab-1", "--yes", "system", "lockout", "http", "--reset",
    ])?;
    assert_eq!(removed.code, 0_i32, "{removed:?}");
    assert_eq!(
        sent_since(&lab, reset_mark)?
            .iter()
            .filter(|line| line.contains("lockout-policy"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["ip http lockout-policy 0"],
        "the reset is the manual's return to the default, not the `no` form that disables detection"
    );
    assert!(!lab.fake.running_config_text().contains("lockout-policy"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_policy_number_is_refused_before_the_router_hears_it() -> Result<(), Box<dyn Error>> {
    let lab = lab().await?;
    let before = lab.fake.request_count();
    for (threshold, duration) in [("0", "30"), ("21", "30"), ("3", "30"), ("5", "61")] {
        let run = lab.run(&[
            "--router",
            "lab-1",
            "--yes",
            "system",
            "lockout",
            "ssh",
            "--threshold",
            threshold,
            "--duration",
            duration,
            "--window",
            "300",
        ])?;
        assert_ne!(run.code, 0_i32, "{threshold} {duration}: {run:?}");
    }
    let partial = lab.run(&[
        "--router",
        "lab-1",
        "--yes",
        "system",
        "lockout",
        "ssh",
        "--threshold",
        "5",
    ])?;
    assert_ne!(partial.code, 0_i32, "{partial:?}");
    assert!(
        sent_since(&lab, before)?
            .iter()
            .all(|line| !line.contains("lockout-policy")),
        "nothing reached the router"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_backup_password_comes_from_a_file_and_is_printed_nowhere() -> Result<(), Box<dyn Error>>
{
    let lab = lab().await?;
    let secret = format!("bk-cli-{}", process::id());
    let file = lab.env.write("backup-password", &secret)?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;
    let set = lab.run(&[
        "--router",
        "lab-1",
        "--password-file",
        path,
        "system",
        "backup-password",
    ])?;
    assert_eq!(set.code, 0_i32, "{set:?}");
    assert!(!set.stdout.contains(&secret) && !set.stderr.contains(&secret));
    assert!(!lab.fake.running_config_text().contains(&secret));
    assert!(!lab.audit_text()?.contains(&secret));
    let status = lab.json(&["system", "backup-status"])?;
    assert_eq!(status.get("protected"), Some(&Value::from(true)));
    assert!(!status.to_string().contains(&secret));

    let stored = lab.fake.running_config_text();
    let other = lab
        .env
        .write("other-backup-password", &format!("{secret}x"))?;
    let other_path = other.to_str().ok_or("non-UTF-8 path")?;
    let again = lab.run(&[
        "--router",
        "lab-1",
        "--password-file",
        other_path,
        "system",
        "backup-password",
    ])?;
    assert_ne!(again.code, 0_i32, "a second password is refused: {again:?}");
    assert_eq!(
        lab.fake.running_config_text(),
        stored,
        "the second password is refused unsent"
    );

    let cleared = lab.run(&["--router", "lab-1", "system", "backup-password", "--reset"])?;
    assert_eq!(cleared.code, 0_i32, "{cleared:?}");
    assert!(
        !lab.fake
            .running_config_text()
            .contains("system backup password")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_image_and_the_restored_backup_follow_their_gates() -> Result<(), Box<dyn Error>> {
    let lab = lab().await?;
    let none = lab.run(&[
        "--router",
        "lab-1",
        "system",
        "backup-image",
        "Media0:/backup.bin",
    ])?;
    assert_ne!(none.code, 0_i32, "no password: {none:?}");
    assert!(!lab.fake.file_listed("Media0:/backup.bin"));

    assert!(lab.fake.configure("system backup password set abc"));
    let made = lab.run(&[
        "--router",
        "lab-1",
        "system",
        "backup-image",
        "Media0:/backup.bin",
    ])?;
    assert_eq!(made.code, 0_i32, "{made:?}");
    assert!(lab.fake.file_listed("Media0:/backup.bin"));

    lab.fake.restore_backup("RESTORED");
    let unconfirmed = lab.run(&["--router", "lab-1", "system", "backup-discard"])?;
    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");
    assert_eq!(
        lab.json(&["system", "backup-status"])?.get("state"),
        Some(&Value::from("RESTORED")),
        "the discard waits for the confirmation"
    );
    let discarded = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "system",
        "backup-discard",
    ])?;
    assert_eq!(discarded.code, 0_i32, "{discarded:?}");
    assert_eq!(
        lab.json(&["system", "backup-status"])?.get("state"),
        Some(&Value::from("NO_CONFIGURATION"))
    );

    lab.fake.restore_backup("RESTORED");
    let before = lab.fake.request_count();
    let asked = lab.run(&["--router", "lab-1", "system", "backup-commit"])?;
    assert_eq!(asked.code, 10_i32, "{asked:?}");
    assert!(
        sent_since(&lab, before)?
            .iter()
            .all(|line| !line.contains("system backup commit")),
        "the commit waits for the confirmation"
    );
    let applied = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "system",
        "backup-commit",
    ])?;
    assert_eq!(applied.code, 0_i32, "{applied:?}");
    assert!(
        sent_since(&lab, before)?
            .iter()
            .any(|line| line == "system backup commit")
    );
    assert!(
        str::from_utf8(applied.stdout.as_bytes()).is_ok(),
        "the answer is text"
    );
    Ok(())
}
