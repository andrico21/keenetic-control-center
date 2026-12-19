//! A failed ndw4 exchange is logged as the request that ended it, the status class it got and the
//! class of the failure, and the line carries no value of the router's answers or the credentials.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::tests_outside_test_module,
    reason = "this integration-test crate contains only tests"
)]

use core::error::Error;

use kcc_rci::{
    OutboundPolicy, RciError,
    auth::Credentials,
    auth_options::{Mode, Options},
};
use kcc_testkit::{
    auth_fixture::{self, Ndw4Header, Options as Fixture},
    log_capture,
    ndw4_finish::Ndw4Finish,
    outbound::connect_manager_with_options,
};
use secrecy::SecretString;
use serde_json::json;

/// Fallible integration-test result.
type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

/// How the fake router fails the exchange, the account password and what the line must say.
struct Case {
    /// What goes wrong.
    name: &'static str,
    /// Sets the router's fault.
    fault: fn(&mut Fixture),
    /// Whether the client signs in with a password the router does not know.
    wrong_password: bool,
    /// The request that ended the exchange.
    phase: &'static str,
    /// Its status, when an answer arrived.
    status: &'static str,
    /// The class of the failure.
    kind: &'static str,
}

/// The value of `name` in a log `line`, without quotes.
fn field<'line>(line: &'line str, name: &str) -> Option<&'line str> {
    let (_, rest) = line.split_once(&format!(" {name}="))?;
    rest.split_whitespace()
        .next()
        .map(|value| value.trim_matches('"'))
}

/// Every way the fake router fails the exchange that the journal must tell apart.
fn cases() -> [Case; 10] {
    [
        Case {
            name: "nonce without the client prefix",
            fault: |options| options.tamper_nonce = true,
            wrong_password: false,
            phase: "1",
            status: "401",
            kind: "nonce_unusable",
        },
        Case {
            name: "short salt",
            fault: |options| options.tamper_salt = true,
            wrong_password: false,
            phase: "1",
            status: "401",
            kind: "salt_unusable",
        },
        Case {
            name: "iteration count outside the protocol",
            fault: |options| options.iterations = json!(0_u32),
            wrong_password: false,
            phase: "1",
            status: "401",
            kind: "cost_unusable",
        },
        Case {
            name: "cost above the local ceiling",
            fault: |options| options.iterations = json!(17_u32),
            wrong_password: false,
            phase: "1",
            status: "401",
            kind: "cost_over_ceiling",
        },
        Case {
            name: "router declares an error to the challenge",
            fault: |options| options.short_error = true,
            wrong_password: false,
            phase: "1",
            status: "401",
            kind: "device_error",
        },
        Case {
            name: "router refuses the proof",
            fault: |_options| {},
            wrong_password: true,
            phase: "2",
            status: "401",
            kind: "device_error",
        },
        Case {
            name: "router signs with another key",
            fault: |options| options.tamper_signature = true,
            wrong_password: false,
            phase: "2",
            status: "401",
            kind: "signature_mismatch",
        },
        Case {
            name: "router refuses the confirmation",
            fault: |options| options.ndw4_finish = Ndw4Finish::RefuseConfirmation,
            wrong_password: false,
            phase: "3",
            status: "401",
            kind: "status_not_ok",
        },
        Case {
            name: "router sends unreadable data with the final 200",
            fault: |options| options.ndw4_finish = Ndw4Finish::UnreadableConfirmation,
            wrong_password: false,
            phase: "3",
            status: "200",
            kind: "not_base64",
        },
        Case {
            name: "router does not recognise the session afterwards",
            fault: |options| options.ndw4_finish = Ndw4Finish::RefuseSessionCheck,
            wrong_password: false,
            phase: "check",
            status: "401",
            kind: "status_not_ok",
        },
    ]
}

/// Each way the real 5.2.2 shape can fail names its request, status and class, and no value.
// NOT cancel-safe: owns a local router per case.
#[tokio::test]
async fn every_failed_phase_is_named_without_a_value() -> TestResult {
    let password_marker = format!("password-{}", 7_u8);
    for case in cases() {
        let (logs, _guard) = log_capture::start();
        let mut fixture = Fixture::default();
        fixture.ndw4_header = Ndw4Header::Keenetic52;
        (case.fault)(&mut fixture);
        let (address, handle, _counts) = auth_fixture::spawn(fixture).await?;
        let password = if case.wrong_password {
            password_marker.clone()
        } else {
            "admin".to_owned()
        };
        let mut options = Options::default();
        options.mode = Mode::Ndw4;
        let manager = connect_manager_with_options(
            (
                format!("http://{address}").parse()?,
                &OutboundPolicy::default().with_loopback(true),
            ),
            Some(Credentials::new(
                "admin".to_owned(),
                SecretString::from(password),
            )),
            options,
        )
        .await?
        .with_log_id("router-52".to_owned());

        let result = manager.ensure_session().await;

        assert!(
            matches!(result, Err(RciError::Auth(_))),
            "{}: {result:?}",
            case.name
        );
        let lines: Vec<String> = logs
            .lines_at("WARN")
            .into_iter()
            .filter(|line| line.contains("ndw4 exchange failed"))
            .collect();
        assert_eq!(lines.len(), 1, "{}: {lines:?}", case.name);
        let line = lines.first().map_or_default(String::as_str);
        assert_eq!(
            field(line, "phase"),
            Some(case.phase),
            "{}: {line}",
            case.name
        );
        assert_eq!(
            field(line, "status"),
            Some(case.status),
            "{}: {line}",
            case.name
        );
        assert_eq!(
            field(line, "kind"),
            Some(case.kind),
            "{}: {line}",
            case.name
        );
        assert_eq!(
            field(line, "challenge_cookies"),
            Some("1"),
            "{}: {line}",
            case.name
        );
        let fields = line
            .split_once("ndw4 exchange failed")
            .map_or(line, |(_target, fields)| fields);
        for planted in [
            password_marker.as_str(),
            "AUTHFIXTURE",
            "session",
            "server-nonce",
            "BwcH",
            "e30",
            "fixture",
            "admin",
        ] {
            assert!(
                !fields.contains(planted),
                "{}: {planted} leaked: {line}",
                case.name
            );
        }
        handle.shutdown().await?;
    }
    Ok(())
}
