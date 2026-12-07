//! The profile password reaches the router and nothing else: not a log, an audit entry, a
//! plan, an error, a read or the running configuration.

use std::{fs, process};

use kcc_app::{audit::AUDIT_FILE_NAME, workflow::WorkflowError};
use kcc_domain::dyndns::{apply_create, change_request, plan, plan_create, read, setting::Setting};
use kcc_testkit::{FaultInjection, leak::contains_secret};
use secrecy::SecretString;

use crate::{
    helpers::{account, name, spec},
    support::{Fixture, PROFILES, TestResult, TraceCapture},
};

/// A password that carries a quote and a backslash, built at run time.
fn planted() -> String {
    format!("pw \"{}\" \\ end", process::id())
}

/// Creating a profile with a password and then changing it leaves no plaintext in any sink,
/// and the router keeps an encoded value only.
#[tokio::test]
async fn the_profile_password_is_absent_from_every_public_sink() -> TestResult {
    for firmware in PROFILES {
        let trace = TraceCapture::install();
        let fixture = Fixture::spawn(firmware).await?;
        let secret = planted();
        let created = spec("alpha", "noip", "alpha.example.invalid")?
            .with_account(account("user-1")?, Some(SecretString::from(secret.clone())));
        let operation = plan_create(fixture.context(), &created).await?;
        assert!(!contains_secret(&format!("{operation:?}"), &secret));
        assert!(!contains_secret(
            &serde_json::to_string(&operation.requests)?,
            &secret
        ));
        let mut changes = fixture.changes().await?;
        let result = apply_create(&mut changes, fixture.context(), &created)
            .await
            .map_err(|error| format!("{error:?}"))?;
        assert!(!contains_secret(&format!("{result:?}"), &secret));
        assert!(!contains_secret(&serde_json::to_string(&result)?, &secret));

        let later = format!("{secret}-again");
        let change = plan::plan_set(
            fixture.context(),
            &name("alpha")?,
            &Setting::Password(SecretString::from(later.clone())),
        )
        .await?;
        let request = change_request(&change);
        assert!(!contains_secret(
            &format!("{change:?} {request:?}"),
            &secret
        ));
        assert!(!contains_secret(&format!("{change:?} {request:?}"), &later));
        assert!(!contains_secret(&serde_json::to_string(&request)?, &later));
        drop(changes.apply_cli(request).await?);

        let read = read::profiles(fixture.context()).await?;
        for sink in [
            format!("{read:?}"),
            serde_json::to_string(&read)?,
            fixture.handle().running_config_text(),
            format!("{:?}", fixture.handle().request_log()),
            String::from_utf8(fs::read(fixture.state_dir().join(AUDIT_FILE_NAME))?)?,
            trace.text().map_err(|error| error.to_string())?,
        ] {
            assert!(!contains_secret(&sink, &secret), "{firmware:?}");
            assert!(!contains_secret(&sink, &later), "{firmware:?}");
        }
        assert!(
            fixture
                .handle()
                .running_config_text()
                .contains("password ns3")
        );
        assert!(read.first().is_some_and(|profile| profile.password_set));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A refused password line names no password in its error, and a refused plan names none.
#[tokio::test]
async fn a_refused_password_line_does_not_echo_the_password() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().fail_parse_matching("password", 1),
        )
        .await?;
        let secret = planted();
        let created = spec("alpha", "noip", "alpha.example.invalid")?
            .with_account(account("user-1")?, Some(SecretString::from(secret.clone())));
        let mut changes = fixture.changes().await?;

        let outcome = apply_create(&mut changes, fixture.context(), &created).await;

        let shown = format!("{outcome:?}");
        assert!(shown.contains("Removed"), "{shown}");
        assert!(!contains_secret(&shown, &secret), "{firmware:?}");
        let refused = plan::plan_set(
            fixture.context(),
            &name("alpha")?,
            &Setting::Password(SecretString::from("a\nb".to_owned())),
        )
        .await;
        assert!(!contains_secret(&format!("{refused:?}"), "a\nb"));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that acknowledges the password line and keeps the old password does not verify
/// the change: the read-back wants a stored password that differs from the one before.
#[tokio::test]
async fn a_password_the_router_acknowledges_without_storing_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        let first = format!("plain{}", process::id());
        for line in [
            "dyndns profile alpha type noip".to_owned(),
            "dyndns profile alpha domain alpha.example.invalid".to_owned(),
            format!("dyndns profile alpha password {first}"),
        ] {
            assert!(fixture.handle().configure(&line), "{firmware:?}");
        }
        let later = format!("{first}-again");
        let change = plan::plan_set(
            fixture.context(),
            &name("alpha")?,
            &Setting::Password(SecretString::from(later.clone())),
        )
        .await?;
        let mut changes = fixture.changes().await?;

        let outcome = changes.apply_cli(change_request(&change)).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {}",
            contains_secret(&format!("{outcome:?}"), &later)
        );
        assert!(!contains_secret(&format!("{outcome:?}"), &later));
        fixture.shutdown().await?;
    }
    Ok(())
}
