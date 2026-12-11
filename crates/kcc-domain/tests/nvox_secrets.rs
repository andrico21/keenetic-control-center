//! A SIP password and the DECT PIN reach the router and nothing else: not a log, an audit entry,
//! a plan, an error, a read or the running configuration.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "nvox_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod nvox_support;
mod support;

use std::{fs, process};

use kcc_app::{audit::AUDIT_FILE_NAME, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::nvox::{self, setting::Change};
use kcc_testkit::{FaultInjection, leak::contains_secret};
use secrecy::SecretString;

use crate::{
    nvox_support::{seed, seeded},
    support::{Fixture, PROFILES, TestResult, TraceCapture},
};

/// A password that carries a quote and a backslash, built at run time.
fn planted() -> String {
    format!("pw \"{}\" \\ end", process::id())
}

/// Setting a SIP password, and then another, leaves no plaintext in any sink; the router keeps an
/// encoded value only and the model says only that one is set.
#[tokio::test]
async fn the_sip_password_is_absent_from_every_public_sink() -> TestResult {
    for firmware in PROFILES {
        let trace = TraceCapture::install();
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let first = planted();
        let later = format!("{first}-again");
        let mut changes = fixture.changes().await?;
        let mut sinks = Vec::new();
        for secret in [&first, &later] {
            let plan = nvox::plan_option(
                fixture.context(),
                "sip.password",
                Some("line-1"),
                &Change::SetSecret(SecretString::from(secret.clone())),
            )
            .await?;
            let request = nvox::change_request(&plan)?;
            sinks.push(format!("{plan:?} {request:?}"));
            sinks.push(serde_json::to_string(&plan.requests)?);
            sinks.push(serde_json::to_string(&request)?);
            let result = changes.apply_cli(request).await?;
            sinks.push(format!("{result:?}"));
            sinks.push(serde_json::to_string(&result)?);
        }
        let read = nvox::read_configuration(fixture.context()).await?;
        sinks.extend([
            format!("{read:?}"),
            serde_json::to_string(&read)?,
            fixture.handle().running_config_text(),
            format!("{:?}", fixture.handle().request_log()),
            String::from_utf8(fs::read(fixture.state_dir().join(AUDIT_FILE_NAME))?)?,
            trace.text().map_err(|error| error.to_string())?,
        ]);

        for sink in &sinks {
            assert!(!contains_secret(sink, &first), "{firmware:?}");
            assert!(!contains_secret(sink, &later), "{firmware:?}");
        }
        assert!(
            fixture
                .handle()
                .running_config_text()
                .contains("password ns3")
        );
        let line = read
            .item(nvox::scope::Scope::Sip, "line-1")
            .ok_or("the line")?;
        assert_eq!(
            read.held(
                nvox::spec::find("sip.password").ok_or("the option")?,
                Some(line)
            ),
            Some(&nvox::configured::Held::Flag(true))
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A refused password line names no password in its error, and a refused plan names none.
#[tokio::test]
async fn a_refused_password_line_does_not_echo_the_password() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().fail_parse_matching("password", 1);
        let fixture = seeded(firmware, faults).await?;
        let secret = planted();
        let plan = nvox::plan_option(
            fixture.context(),
            "sip.password",
            Some("line-1"),
            &Change::SetSecret(SecretString::from(secret.clone())),
        )
        .await?;
        let mut changes = fixture.changes().await?;

        let outcome = nvox::apply(&mut changes, &plan).await;
        let refused = nvox::plan_option(
            fixture.context(),
            "sip.password",
            Some("line-1"),
            &Change::SetSecret(SecretString::from("a\nb".to_owned())),
        )
        .await;

        assert!(outcome.is_err(), "{firmware:?}");
        assert!(
            !contains_secret(&format!("{outcome:?}"), &secret),
            "{firmware:?}"
        );
        assert!(
            !contains_secret(&format!("{refused:?}"), "a\nb"),
            "{firmware:?}"
        );
        assert!(refused.is_err(), "{firmware:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that acknowledges the password line and keeps the old password does not verify the
/// change: the read-back wants a stored password that differs from the one before.
#[tokio::test]
async fn a_password_the_router_acknowledges_without_storing_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        let first = format!("plain{}", process::id());
        seed(&fixture, &["nvox sip line-1 login user-1"]);
        assert!(
            fixture
                .handle()
                .configure(&format!("nvox sip line-1 password {first}"))
        );
        let plan = nvox::plan_option(
            fixture.context(),
            "sip.password",
            Some("line-1"),
            &Change::SetSecret(SecretString::from(format!("{first}-again"))),
        )
        .await?;
        let mut changes = fixture.changes().await?;

        let outcome = nvox::apply(&mut changes, &plan).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The DECT PIN is a credential with the catalog's management class: the plan is a management
/// change, nothing holds the PIN, and the read says only that one is set.
#[tokio::test]
async fn the_dect_pin_is_a_management_change_and_never_kept() -> TestResult {
    let fixture = seeded(PROFILES[1], FaultInjection::default()).await?;
    let pin = format!("{}", process::id());
    let plan = nvox::plan_option(
        fixture.context(),
        "dect-base.pin",
        None,
        &Change::SetSecret(SecretString::from(pin.clone())),
    )
    .await?;
    let mut changes = fixture.changes().await?;
    let permitted = nvox::apply(&mut changes, &plan).await;
    let read = nvox::read_configuration(fixture.context()).await?;

    assert_eq!(plan.risk, Risk::Management);
    assert!(permitted.is_ok(), "{permitted:?}");
    assert!(!contains_secret(&serde_json::to_string(&read)?, &pin));
    assert!(!contains_secret(&format!("{plan:?}"), &pin));
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
