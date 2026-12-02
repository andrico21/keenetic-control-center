//! What a failed write never puts in a log: no word of the router's message and no value of
//! a raw line.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand, WorkflowError},
};
use kcc_catalog::RawAuthorization;
use kcc_testkit::FaultInjection;

use crate::{
    harness::{NEW, TARGET, failed_add, seeded, warnings},
    support::{PROFILES, TestResult, TraceCapture},
};

/// The longest a failed-write warning may be, however long the router's message is.
const WARNING_BOUND: usize = 400;

/// Todo 32: a refused user line logs nothing the router said.
///
/// The router's message holds a hash of each kind, a key-like token, an IPv6 address with a
/// zone, a URL with a query, the account name inside a token and in capitals, and a tail of
/// 5000 characters. No log line of any target at TRACE holds any of them, and the warning
/// stays short: the message is not part of it.
#[tokio::test]
async fn a_refused_user_line_logs_no_word_of_the_routers_message() -> TestResult {
    let tail = "tail".repeat(1250);
    let planted = [
        "a1".repeat(16),
        "B7".repeat(16),
        format!("{}_{}", "kcc_live", "x9".repeat(10)),
        format!("{}::7%br0", "2001:db8"),
        format!("https://example.test/p?token={}&u=1", "tok-9"),
        format!("user={NEW}"),
        format!("{NEW}'s"),
        NEW.to_uppercase(),
        tail.clone(),
    ];
    let message = format!("refused {} end {tail}", planted.join(" "));
    for firmware in PROFILES {
        let faults = FaultInjection::default()
            .fail_parse_matching(format!("user {NEW} tag http"), 1)
            .parse_failure_message(message.clone());

        let (_failure, warning, log) = failed_add(firmware, faults).await?;

        assert!(
            warning.len() < WARNING_BOUND,
            "{firmware}: {} characters",
            warning.len()
        );
        for value in &planted {
            let probe = value.chars().take(200).collect::<String>();
            for line in log.lines() {
                assert!(
                    !line.contains(&probe),
                    "{firmware}: a planted value in {line}"
                );
            }
        }
    }
    Ok(())
}

/// Todo 32: a raw line the router refuses is never logged, and its family is `raw`.
///
/// A raw escape line (outside the catalog) carries a name, a MAC address, an address and a
/// password-looking word, and the router's refusal echoes the word. The warning names the
/// family `raw`, and no log line of any target holds any of the four.
#[tokio::test]
async fn a_refused_raw_line_is_logged_as_raw_and_never_by_its_words() -> TestResult {
    let word = format!("{}-{}", "dummy", 9_u8);
    let values = [
        "host-77".to_owned(),
        "02:00:00:00:10:99".to_owned(),
        "192.0.2.45".to_owned(),
        word.clone(),
    ];
    let line = format!("vendor-experimental {} password {word}", values.join(" "));
    for firmware in PROFILES {
        let capture = TraceCapture::install();
        let faults = FaultInjection::default()
            .fail_parse_matching("vendor-experimental", 1)
            .parse_failure_message(format!("refused {word}"));
        let fixture = seeded(firmware, faults).await?;
        let mut authorization = RawAuthorization::default();
        authorization.raw_rci = true;
        authorization.admin_manage_routers = true;
        let validated = fixture
            .context()
            .catalog
            .validate_cli(&line, authorization)
            .map_err(|issues| format!("{issues:?}"))?;
        let request = CliChangeRequest::new(
            vec![CliCommand::new(line.clone(), validated)?],
            Vec::new(),
            Permission::RawRci,
            serde_json::json!({"operation": "raw"}),
        );

        let mut changes = fixture.changes().await?;
        let answers = changes.apply_cli(request).await;
        drop(changes);

        assert!(
            matches!(answers, Err(WorkflowError::Rci(_))),
            "{firmware}: the router's refusal"
        );
        let warned = warnings(&capture)?;
        assert_eq!(warned.len(), 1, "{firmware}: {warned:?}");
        assert!(
            warned
                .iter()
                .all(|logged| logged.contains("family=\"raw\"")),
            "{firmware}: {warned:?}"
        );
        for logged in capture.text()?.lines() {
            for value in &values {
                assert!(
                    !logged.contains(value),
                    "{firmware}: {value} in a {TARGET} neighbour: {logged}"
                );
            }
        }
        fixture.shutdown().await?;
    }
    Ok(())
}
