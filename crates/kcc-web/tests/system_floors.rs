//! System option pages where a lost safe default or a missed gate would hurt.
//!
//! A port link change on a router whose bridge lists only VLANs, a button handler that
//! restarts the router in any letter case, a name in another letter case than the router
//! lists, and a connection table too small to work.

#[expect(
    dead_code,
    reason = "the shared Web UI test support; this suite needs part of it"
)]
#[path = "support/mod.rs"]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions deliberately panic and are not rendered API documentation"
)]
mod tests {
    use axum::http::StatusCode;
    use kcc_testkit::{FakeRouter, model::Profile, vlan_ports};
    use serde_json::json;

    use crate::support::{
        asked::{asks_first, commands_since, runs_in_timer},
        outcome::TestResult,
        page::form,
        web::Fixture,
    };

    /// The commands the router was sent since `before` that name `word`.
    fn sent(fixture: &Fixture, before: usize, word: &str) -> Vec<String> {
        commands_since(fixture, before)
            .into_iter()
            .filter(|command| command.contains(word))
            .collect()
    }

    /// A router that lists the destructive handlers in lower and upper case.
    fn lists_handlers_in_other_cases() -> TestResult<FakeRouter> {
        let handler =
            json!({"protected": true, "short_description": "Synthetic.", "switch_related": false});
        Ok(FakeRouter::builder(Profile::default())
            .show_fixture(
                "button/handlers",
                json!({"handler": {"reboot": handler, "FACTORYRESET": handler}}),
            )
            .reached_directly()
            .build()?)
    }

    /// A link change of a port that sits behind a VLAN asks first and runs in the recovery
    /// timer, whichever spelling names the port: the table hands the drawer the row's key.
    #[tokio::test]
    async fn a_link_change_asks_first_and_runs_in_the_timer_under_either_spelling_of_the_port()
    -> TestResult {
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("interface", vlan_ports::listing())
            .faults(vlan_ports::faults())
            .reached_directly()
            .build()?;
        let fixture = Fixture::with_router(fake).await?;
        let admin = fixture.login("admin").await?;

        for name in ["2", "GigabitEthernet0%2F2"] {
            let path = format!("/ui/r/home/network/link/speed?name={name}");
            let pairs = [("value", "100")];
            drop(asks_first(&fixture, &admin, (&path, &pairs)).await?);

            let before = fixture.handle().request_log().len();
            runs_in_timer(&fixture, &admin, (&path, &pairs), "router").await?;
            assert_eq!(
                sent(&fixture, before, "speed"),
                ["interface GigabitEthernet0/2 speed 100"],
                "{name}"
            );
        }
        Ok(())
    }

    /// A destructive handler needs the destructive permission in every letter case, and an
    /// administrator is asked before it is bound: the handler never goes out as a plain write.
    #[tokio::test]
    async fn a_handler_that_restarts_the_router_is_destructive_in_any_letter_case() -> TestResult {
        let fixture = Fixture::with_router(lists_handlers_in_other_cases()?).await?;
        let operator = fixture.login("operator").await?;
        let writer = fixture.login("writer").await?;
        let admin = fixture.login("admin").await?;
        let button = "/ui/r/home/system/device/button";

        for handler in ["reboot", "FACTORYRESET"] {
            let pairs = [("name", "FN1"), ("action", "hold"), ("value", handler)];
            for (who, browser) in [("operator", &operator), ("writer", &writer)] {
                let before = fixture.handle().request_log().len();
                let refused = fixture.post(button, browser, &form(&pairs)).await?;
                assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{who} {handler}");
                assert_eq!(
                    sent(&fixture, before, "system button"),
                    Vec::<String>::new(),
                    "{who} {handler}"
                );
            }
            let before = fixture.handle().request_log().len();
            drop(fixture.post(button, &admin, &form(&pairs)).await?);
            assert_eq!(
                sent(&fixture, before, "system button"),
                Vec::<String>::new(),
                "admin {handler}: asked before anything is sent"
            );
        }
        Ok(())
    }

    /// A name that the router lists in another letter case than typed is refused before
    /// anything is sent, and so is a connection table below the floor.
    #[tokio::test]
    async fn a_name_in_another_letter_case_and_a_tiny_table_are_refused_unsent() -> TestResult {
        let fixture = Fixture::new().await?;
        let operator = fixture.login("operator").await?;
        let before = fixture.handle().request_log().len();

        let led = fixture
            .post(
                "/ui/r/home/system/device/led",
                &operator,
                &form(&[("name", "fn_1"), ("value", "BackupWan")]),
            )
            .await?;
        let table = fixture
            .post(
                "/ui/r/home/system/general/option/max-entries",
                &operator,
                &form(&[("value", "100")]),
            )
            .await?;

        assert_eq!(led.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(table.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(sent(&fixture, before, "system led"), Vec::<String>::new());
        assert_eq!(sent(&fixture, before, "conntrack"), Vec::<String>::new());
        Ok(())
    }
}
