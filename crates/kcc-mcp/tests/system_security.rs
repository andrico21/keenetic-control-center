//! `kcc_system_write` and `kcc_system_read` for the lockout policies and the configuration
//! backup: a management change that needs its confirmation, a secret that no result holds, the
//! image's file and the destructive commit, and the refusals before anything is sent.
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_app::permissions::built_in_roles;
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, Reply, TestResult, admin};

    /// The parser lines `lab-1` received.
    fn commands(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .filter_map(|record| record.command().map(str::to_owned))
            .collect())
    }

    /// A KN-1811 reporting KeeneticOS 5.2.2.
    fn fake() -> TestResult<FakeRouter> {
        Ok(FakeRouter::builder(Profile::default())
            .firmware("5.2.2", "5.02.C.2.0-0")
            .build()?)
    }

    /// One `kcc_system_write` of `arguments` on `lab-1`.
    async fn write(lab: &Lab, arguments: Value) -> TestResult<Reply> {
        let mut call = arguments;
        if let Some(members) = call.as_object_mut() {
            drop(members.insert("host".to_owned(), json!("lab-1")));
        }
        lab.call("kcc_system_write", call, false).await
    }

    /// One `kcc_system_read` of `op` on `lab-1`.
    async fn read(lab: &Lab, op: &str) -> TestResult<Reply> {
        lab.call("kcc_system_read", json!({"host": "lab-1", "op": op}), false)
            .await
    }

    #[tokio::test]
    async fn a_lockout_policy_needs_its_confirmation_and_is_read_back_and_removed() -> TestResult {
        let lab = Lab::start(vec![("lab-1", fake()?)], admin()).await?;
        let policy = json!({
            "op": "lockout", "name": "HTTP",
            "threshold": 5_u32, "duration": 30_u32, "observation_window": 2_u32
        });
        let before = commands(&lab)?;
        let unconfirmed = write(&lab, policy.clone()).await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert_eq!(
            commands(&lab)?,
            before,
            "nothing sent without the confirmation"
        );

        let mut confirmed = policy;
        if let Some(members) = confirmed.as_object_mut() {
            drop(members.insert("confirm".to_owned(), json!(true)));
        }
        let set = write(&lab, confirmed).await?;
        assert_eq!(set.error(), None, "{set:?}");
        let shown = read(&lab, "lockout").await?;
        let http = shown
            .value()?
            .pointer("/value")
            .and_then(Value::as_array)
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row.get("service") == Some(&json!("http")))
                    .cloned()
            })
            .ok_or("the Http policy is not listed")?;
        assert_eq!(http.pointer("/configured/threshold"), Some(&json!(5_u32)));
        assert_eq!(
            http.pointer("/configured/observation_window"),
            Some(&json!(2_u32))
        );

        let removed = write(
            &lab,
            json!({"op": "lockout", "name": "http", "reset": true, "confirm": true}),
        )
        .await?;
        assert_eq!(removed.error(), None, "{removed:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("lockout-policy"),
            "the only policy is gone"
        );
        let again = write(
            &lab,
            json!({"op": "lockout", "name": "http", "reset": true, "confirm": true}),
        )
        .await?;
        assert_eq!(
            again.error(),
            Some("validation_failed"),
            "nothing left to remove"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn a_refused_lockout_call_sends_nothing() -> TestResult {
        let lab = Lab::start(vec![("lab-1", fake()?)], admin()).await?;
        let before = commands(&lab)?;
        for (arguments, error) in [
            (
                json!({"op": "lockout", "name": "gopher", "threshold": 5_u32, "duration": 30_u32,
                       "observation_window": 2_u32, "confirm": true}),
                "invalid_arguments",
            ),
            (
                json!({"op": "lockout", "name": "ssh", "threshold": 5_u32, "confirm": true}),
                "invalid_arguments",
            ),
            (
                json!({"op": "lockout", "name": "ssh", "threshold": 0_u32, "duration": 30_u32,
                       "observation_window": 2_u32, "confirm": true}),
                "validation_failed",
            ),
            (
                json!({"op": "lockout", "name": "ssh", "threshold": 5_u32, "duration": 999_999_999_u32,
                       "observation_window": 2_u32, "confirm": true}),
                "validation_failed",
            ),
            (
                json!({"op": "caption", "name": "ssh", "reset": true, "confirm": true}),
                "validation_failed",
            ),
        ] {
            let reply = write(&lab, arguments.clone()).await?;
            assert_eq!(reply.error(), Some(error), "{arguments}: {reply:?}");
        }
        assert_eq!(commands(&lab)?, before, "nothing reached the router");
        lab.stop().await
    }

    #[tokio::test]
    async fn the_backup_password_is_a_secret_that_no_result_holds() -> TestResult {
        let lab = Lab::start(vec![("lab-1", fake()?)], admin()).await?;
        let secret = format!("bk{}z{}", 7_u16.pow(3), 11_u16.pow(2));
        let set = write(&lab, json!({"op": "backup_password", "secret": secret})).await?;
        assert_eq!(set.error(), None, "{set:?}");
        assert!(
            !format!("{set:?}").contains(&secret),
            "the result holds the password"
        );
        let status = read(&lab, "backup").await?;
        assert_eq!(
            status.value()?.pointer("/value/protected"),
            Some(&json!(true))
        );
        assert!(!format!("{status:?}").contains(&secret));

        let stored = lab.router("lab-1")?.running_config_text();
        let other = format!("{secret}x");
        let second = write(&lab, json!({"op": "backup_password", "secret": other})).await?;
        assert_eq!(second.error(), Some("validation_failed"), "{second:?}");
        assert_eq!(
            lab.router("lab-1")?.running_config_text(),
            stored,
            "a second password is refused unsent"
        );
        let missing = write(&lab, json!({"op": "backup_password"})).await?;
        assert_eq!(missing.error(), Some("invalid_arguments"));

        let cleared = write(&lab, json!({"op": "backup_password", "reset": true})).await?;
        assert_eq!(cleared.error(), None, "{cleared:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("system backup password"),
            "the password is cleared"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn the_image_needs_the_password_and_the_commit_the_typed_name() -> TestResult {
        let lab = Lab::start(vec![("lab-1", fake()?)], admin()).await?;
        let before = commands(&lab)?;
        let none = write(
            &lab,
            json!({"op": "backup_image", "name": "Media0:/backup.bin"}),
        )
        .await?;
        assert_eq!(none.error(), Some("validation_failed"), "{none:?}");
        assert_eq!(commands(&lab)?, before, "no password, no copy");

        assert!(
            lab.router("lab-1")?
                .configure("system backup password set abc")
        );
        let made = write(
            &lab,
            json!({"op": "backup_image", "name": "Media0:/backup.bin"}),
        )
        .await?;
        assert_eq!(made.error(), None, "{made:?}");
        assert!(lab.router("lab-1")?.file_listed("Media0:/backup.bin"));
        let twice = write(
            &lab,
            json!({"op": "backup_image", "name": "Media0:/backup.bin"}),
        )
        .await?;
        assert_eq!(twice.error(), Some("validation_failed"), "{twice:?}");

        lab.router("lab-1")?.restore_backup("RESTORED");
        let wrong = write(
            &lab,
            json!({"op": "backup_commit", "confirm": true, "confirm_name": "other"}),
        )
        .await?;
        assert_eq!(wrong.error(), Some("invalid_arguments"), "{wrong:?}");
        assert!(
            !commands(&lab)?
                .iter()
                .any(|line| line == "system backup commit")
        );
        let done = write(
            &lab,
            json!({"op": "backup_commit", "confirm": true, "confirm_name": "lab-1"}),
        )
        .await?;
        assert_eq!(done.error(), None, "{done:?}");
        assert!(
            commands(&lab)?
                .iter()
                .any(|line| line == "system backup commit")
        );
        lab.stop().await
    }

    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_destructive_backup_operations_need_the_permission_and_the_switch() -> TestResult {
        let operator = built_in_roles()
            .into_iter()
            .find(|role| role.name == "operator")
            .ok_or("no built-in operator role")?;
        let as_operator = Lab::start(vec![("lab-1", fake()?)], operator).await?;
        let switch_off =
            Lab::start_with_destructive(vec![("lab-1", fake()?)], admin(), false).await?;
        for lab in [&as_operator, &switch_off] {
            lab.router("lab-1")?.restore_backup("RESTORED");
        }
        for op in ["backup_reset", "backup_commit"] {
            let arguments = json!({"op": op, "confirm": true, "confirm_name": "lab-1"});
            let forbidden = write(&as_operator, arguments.clone()).await?;
            assert_eq!(forbidden.error(), Some("forbidden"), "{op}: {forbidden:?}");
            let disabled = write(&switch_off, arguments).await?;
            assert_eq!(
                disabled.error(),
                Some("destructive_disabled"),
                "{op}: {disabled:?}"
            );
        }
        assert!(
            !commands(&as_operator)?
                .iter()
                .any(|line| line.contains("backup"))
        );
        assert!(
            !commands(&switch_off)?
                .iter()
                .any(|line| line.contains("backup"))
        );
        as_operator.stop().await?;
        switch_off.stop().await
    }
}
