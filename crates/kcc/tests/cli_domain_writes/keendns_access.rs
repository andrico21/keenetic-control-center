//! `kcc keendns` remote access, entry removal and the transfer code.
//!
//! The access mode is a management change on a listed entry, and a transfer code is shown once
//! to a role that may reveal secrets and appears in no audit entry, argument or router request.

use kcc_app::permissions::Permission;
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::FaultInjection;
use serde_json::{Value, json};

use super::{lab::Lab, support::TestResult};

/// The lines the router was sent, reads excluded.
fn written(lab: &Lab) -> Vec<String> {
    lab.fake
        .request_log()
        .iter()
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// A lab whose router publishes `app-1` and `app-2`.
async fn publishing(faults: FaultInjection) -> TestResult<Lab> {
    let lab = Lab::with_faults("", faults).await?;
    for line in ["ip http proxy app-1", "ip http proxy app-2"] {
        assert!(lab.fake.configure(line), "{line}");
    }
    Ok(lab)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_access_mode_is_a_management_change_on_a_listed_entry() -> TestResult {
    let lab = publishing(FaultInjection::default()).await?;

    let unconfirmed = lab.run(&["keendns", "set-access", "app-1", "unrestricted"])?;
    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");
    assert!(written(&lab).is_empty(), "nothing was sent");

    drop(lab.json(&["--yes", "keendns", "set-access", "app-1", "password"])?);
    let running = lab.fake.running_config_text();
    assert!(
        running.contains("ip http proxy app-1 security-level public"),
        "{running}"
    );
    assert!(running.contains("ip http proxy app-1 auth"), "{running}");
    assert!(!running.contains("app-2 security-level"), "{running}");

    drop(lab.json(&["--yes", "keendns", "set-access", "app-1", "none"])?);
    let closed = lab.fake.running_config_text();
    assert!(
        closed.contains("ip http proxy app-1 security-level private"),
        "{closed}"
    );
    assert!(!closed.contains("app-1 auth"), "{closed}");

    let access = lab.json(&["keendns", "access"])?;
    let modes: Vec<(&str, &str)> = access
        .as_array()
        .ok_or("access is not an array")?
        .iter()
        .filter_map(|row| Some((row.get("name")?.as_str()?, row.get("mode")?.as_str()?)))
        .collect();
    assert_eq!(modes, [("app-1", "none"), ("app-2", "none")], "{access}");

    let before = written(&lab);
    let ghost = lab.run(&["--yes", "keendns", "set-access", "ghost", "none"])?;
    assert_ne!(ghost.code, 0_i32, "{ghost:?}");
    assert_eq!(written(&lab), before, "an unlisted entry sends nothing");
    lab.shutdown().await
}

/// A refused line of a password-protected mode never publishes the entry: the first line goes
/// first, the entry is private when the second is refused, and the output says what is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_line_of_an_access_mode_never_publishes_the_entry_and_says_so() -> TestResult {
    for (refused, left) in [
        (
            "ip http proxy app-1 auth",
            keys::DOMAINS_KEENDNS_ACCESS_UNCHANGED,
        ),
        (
            "security-level public",
            keys::DOMAINS_KEENDNS_ACCESS_RESTORED,
        ),
    ] {
        let lab = publishing(FaultInjection::default().fail_parse_matching(refused, 1)).await?;

        let outcome = lab.run(&["--yes", "keendns", "set-access", "app-1", "password"])?;

        assert_ne!(outcome.code, 0_i32, "{refused}: {outcome:?}");
        let running = lab.fake.running_config_text();
        assert!(
            !running.contains("app-1 security-level public"),
            "{refused}: published: {running}"
        );
        assert!(!running.contains("app-1 auth"), "{refused}: {running}");
        let said = tr_named(Locale::En, left, "app-1");
        assert!(
            outcome.stderr.contains(&said),
            "{refused}: {said:?} not in {outcome:?}"
        );
        lab.shutdown().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_is_removed_by_name_and_an_unlisted_one_is_refused() -> TestResult {
    let lab = publishing(FaultInjection::default()).await?;
    let unconfirmed = lab.run(&["keendns", "remove-proxy", "app-1"])?;
    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");

    drop(lab.json(&["--yes", "keendns", "remove-proxy", "app-1"])?);
    let running = lab.fake.running_config_text();
    assert!(!running.contains("app-1"), "{running}");
    assert!(running.contains("ip http proxy app-2"), "{running}");

    let again = lab.run(&["--yes", "keendns", "remove-proxy", "app-1"])?;
    assert_ne!(again.code, 0_i32, "{again:?}");
    lab.shutdown().await
}

/// A transfer code made at run time: hexadecimal, like the router's, and unlike any value
/// committed in the repository.
fn marker() -> String {
    format!("{:032x}", u128::from(u64::MAX) * 7_919)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_issued_transfer_code_is_shown_once_and_kept_out_of_the_audit_log() -> TestResult {
    let code = marker();
    let lab = Lab::with_faults("", FaultInjection::default().transfer_code(code.clone())).await?;

    let issued = lab.json(&["--yes", "keendns", "transfer-code"])?;

    assert_eq!(issued.get("transfer_code"), Some(&json!(code)), "{issued}");
    assert!(
        !lab.audit_text()?.contains(&code),
        "the audit log holds the code"
    );
    assert!(
        !lab.fake.running_config_text().contains(&code),
        "the configuration holds the code"
    );
    assert!(
        lab.fake
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten())
            .all(|line| !line.contains(&code)),
        "a request line holds the code"
    );
    lab.shutdown().await
}

/// Without `--yes` the command asks first and sends nothing; with it the human output shows
/// the code once on stdout, and neither stream nor the audit log shows it twice or elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transfer_code_asks_first_and_the_human_output_shows_it_once() -> TestResult {
    let code = marker();
    let lab = Lab::with_faults("", FaultInjection::default().transfer_code(code.clone())).await?;

    let unconfirmed = lab.run(&["keendns", "transfer-code"])?;
    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");
    assert!(
        !unconfirmed.stdout.contains(&code) && !unconfirmed.stderr.contains(&code),
        "a refused ask shows no code"
    );
    assert!(
        lab.fake
            .request_log()
            .iter()
            .all(|record| !format!("{record:?}").contains("get-update")),
        "nothing was asked of the router"
    );

    let issued = lab.run(&["--yes", "keendns", "transfer-code"])?;

    assert_eq!(issued.code, 0_i32, "{issued:?}");
    assert_eq!(issued.stdout.matches(&code).count(), 1, "{issued:?}");
    assert!(!issued.stderr.contains(&code), "{issued:?}");
    assert!(
        !lab.audit_text()?.contains(&code),
        "the audit holds the code"
    );
    lab.shutdown().await
}

/// A confirmed transfer code (`--yes`) still needs `RevealSecrets` as well as `Write`: without
/// it the role is refused and the router is not contacted at all, with it the code is issued.
///
/// The confirmation is asked for first, so a run without `--yes` is refused with the same exit
/// code and proves nothing about the permission.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_transfer_code_needs_reveal_secrets_as_well_as_write() -> TestResult {
    let code = marker();
    for (role, issued) in [
        (vec![Permission::Read], false),
        (vec![Permission::Write], false),
        (vec![Permission::Read, Permission::Write], false),
        (
            vec![
                Permission::Read,
                Permission::Write,
                Permission::RevealSecrets,
            ],
            true,
        ),
    ] {
        let lab = Lab::with_faults(
            "role = \"holder\"",
            FaultInjection::default().transfer_code(code.clone()),
        )
        .await?;
        lab.add_role("holder", role.clone())?;

        let run = lab.run(&["--yes", "keendns", "transfer-code"])?;

        if issued {
            assert_eq!(run.code, 0_i32, "{role:?}: {run:?}");
            assert_eq!(run.stdout.matches(&code).count(), 1, "{role:?}: {run:?}");
        } else {
            assert_eq!(run.code, 10_i32, "{role:?}: {run:?}");
            assert!(!run.stdout.contains(&code) && !run.stderr.contains(&code));
            assert_eq!(
                lab.fake.request_log().len(),
                0,
                "{role:?}: the refusal contacted the router"
            );
        }
        lab.shutdown().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_booking_reads_its_transfer_code_from_the_password_file_only() -> TestResult {
    let code = marker();
    let lab = Lab::spawn("").await?;
    let file = lab.env.write("booking.code", &code)?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;

    let booked = lab.run(&[
        "--password-file",
        path,
        "keendns",
        "book",
        "label-1",
        "example.invalid",
        "--transfer-code",
    ])?;

    assert_eq!(booked.code, 0_i32, "{booked:?}");
    for (what, text) in [("stdout", &booked.stdout), ("stderr", &booked.stderr)] {
        assert!(!text.contains(&code), "{what} leaks the code");
    }
    assert!(
        !lab.audit_text()?.contains(&code),
        "the audit log leaks the code"
    );
    let running = lab.fake.running_config_text();
    assert!(!running.contains(&code), "{running}");
    assert!(
        running.contains("ndns book-name label-1 example.invalid"),
        "{running}"
    );
    assert!(
        lab.fake
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten())
            .all(|line| !line.contains(&code)),
        "the recorded request lines leak the code"
    );
    let status: Value = lab.json(&["keendns", "status"])?;
    assert!(!status.to_string().contains(&code), "{status}");
    lab.shutdown().await
}
