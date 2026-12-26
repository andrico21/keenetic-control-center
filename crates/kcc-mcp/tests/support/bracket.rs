//! Who may make a management change over MCP, behind the server switch, and that no such
//! change arms a recovery timer.
#![expect(
    clippy::missing_errors_doc,
    reason = "test fixtures return the boxed error of the step that failed"
)]

#[path = "bracket_dead_audit.rs"]
mod dead_audit;

use kcc_testkit::{FakeRouter, FaultInjection, migration, model::Profile};

use crate::lab::{Lab, TestResult};

/// A fake router reporting `mode` with `faults`.
pub(crate) fn router(mode: &str, faults: FaultInjection) -> TestResult<FakeRouter> {
    let mut scenario = migration::Fixture::default();
    scenario.mode = Some(mode.to_owned());
    Ok(FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?
        .with_migration(scenario))
}

/// The parser lines `lab-1` received.
pub(crate) fn commands(lab: &Lab) -> TestResult<Vec<String>> {
    Ok(lab
        .router("lab-1")?
        .request_log()
        .iter()
        .filter_map(|record| record.command().map(str::to_owned))
        .collect())
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance tests assert wire and request-log contracts"
)]
mod tests {
    use kcc_app::permissions::{Permission, Role};
    use kcc_i18n::{bundle::tr, keys, locale::Locale};
    use kcc_testkit::{FaultInjection, bracket::Recovery};
    use serde_json::json;

    use super::{commands, router};
    use crate::lab::{Lab, TestResult, admin};

    /// A raw management line: it moves the router's own web port.
    const LINE: &str = "ip http port 8082";

    /// A management change sends no timer line, and `fail_safe` is no argument any more: a
    /// client that asks for a timer is told so and nothing is sent.
    // NOT cancel-safe: the fixture owns router and MCP tasks.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn no_timer_is_armed_even_when_asked_for() -> TestResult {
        let fake = router("router", FaultInjection::default())?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let asked = json!({"host":"lab-1","line":LINE,"confirm":true,"fail_safe":true});
        assert!(
            lab.call("kcc_cli_parse", asked, false).await.is_err(),
            "the argument is refused"
        );
        assert_eq!(commands(&lab)?, Vec::<String>::new());
        let unconfirmed = json!({"host":"lab-1","line":LINE});
        let asked_first = lab.call("kcc_cli_parse", unconfirmed, false).await?;
        assert_eq!(
            asked_first
                .failure()
                .and_then(|failure| failure.get("message")),
            Some(&json!(tr(Locale::En, keys::MCP_NO_ROLLBACK_TIMER, None))),
            "{asked_first:?}"
        );
        let change = json!({"host":"lab-1","line":LINE,"confirm":true});
        let reply = lab.call("kcc_cli_parse", change, false).await?;
        assert_eq!(reply.error(), None, "{reply:?}");
        assert_eq!(commands(&lab)?, [LINE]);
        lab.stop().await
    }

    /// A role without `Destructive` makes a raw management change once the
    /// server switch and the confirmation allow it.
    // NOT cancel-safe: the fixture owns router and MCP tasks.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn change_permission_authorizes_the_change() -> TestResult {
        let role = Role::new(
            "raw-writer".to_owned(),
            [Permission::Read, Permission::Write, Permission::RawRci],
            vec!["*".to_owned()],
        );
        let parse = json!({"host":"lab-1","line":LINE,"confirm":true});
        let switched_off = router("router", FaultInjection::default())?;
        let off =
            Lab::start_with_destructive(vec![("lab-1", switched_off)], role.clone(), false).await?;
        let disabled = off.call("kcc_cli_parse", parse.clone(), false).await?;
        assert_eq!(disabled.error(), Some("destructive_disabled"));
        assert_eq!(commands(&off)?, Vec::<String>::new());
        off.stop().await?;

        let fake = router("router", FaultInjection::default())?;
        let lab = Lab::start(vec![("lab-1", fake)], role).await?;
        let unconfirmed = lab
            .call("kcc_cli_parse", json!({"host":"lab-1","line":LINE}), false)
            .await?;
        assert_eq!(unconfirmed.error(), Some("confirm_required"));
        assert_eq!(commands(&lab)?, Vec::<String>::new());
        let reply = lab.call("kcc_cli_parse", parse, false).await?;
        assert_eq!(reply.error(), None, "{reply:?}");
        assert_eq!(commands(&lab)?, [LINE]);
        lab.stop().await
    }

    /// A raw management batch needs `RawRci`, not `Write`.
    // NOT cancel-safe: the fixture owns router and MCP tasks.
    #[tokio::test]
    async fn management_batch_without_write_permission() -> TestResult {
        let role = Role::new(
            "rawdes".to_owned(),
            [
                Permission::Read,
                Permission::RawRci,
                Permission::Destructive,
            ],
            vec!["*".to_owned()],
        );
        let fake = router("router", FaultInjection::default())?;
        let lab = Lab::start(vec![("lab-1", fake)], role).await?;
        let items = json!([{"ip":{"http":{"port":{"port":8082_u16}}}}]);
        let reply = lab
            .call(
                "kcc_rci_batch",
                json!({"host":"lab-1","items":items,"confirm":true}),
                false,
            )
            .await?;
        assert_eq!(reply.error(), None, "{reply:?}");
        assert!(
            !commands(&lab)?
                .iter()
                .any(|line| Recovery::is_timer_line(line))
        );
        lab.stop().await
    }

    /// A viewer is refused before kcc sends anything to the router.
    // NOT cancel-safe: the fixture owns router and MCP tasks.
    #[tokio::test]
    async fn viewer_is_refused_before_any_router_request() -> TestResult {
        let viewer = Role::new(
            "viewer".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let fake = router("router", FaultInjection::default())?;
        let lab = Lab::start(vec![("lab-1", fake)], viewer).await?;
        let before = lab.requests("lab-1")?;
        let parse = json!({"host":"lab-1","line":LINE,"confirm":true});
        let reply = lab.call("kcc_cli_parse", parse, false).await?;
        assert_eq!(reply.error(), Some("forbidden"), "{reply:?}");
        assert_eq!(lab.requests("lab-1")?, before, "no router request");
        lab.stop().await
    }
}
