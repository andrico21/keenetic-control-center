//! Account passwords on a router that reports none of them (KeeneticOS 5.2.2).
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
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// Both password tools succeed and say the password was not read back.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_password_the_router_does_not_report_is_accepted_and_said_to_be_unread() -> TestResult
    {
        let fake = FakeRouter::builder(Profile::default())
            .hides_user_passwords()
            .reached_directly()
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let secret = ["account", "fixture", "credential"].join("-");
        let created = lab
            .call(
                "kcc_router_users_write",
                json!({"host":"lab-1","op":"create","name":"operator-9","confirm":true}),
                false,
            )
            .await?;
        let _created = created.value()?;

        for (tool, op) in [
            ("kcc_router_users_write", "set_password"),
            ("kcc_vpn_servers_write", "password"),
        ] {
            let reply = lab
                .call(
                    tool,
                    json!({"host":"lab-1","op":op,"name":"operator-9","secret":secret,"confirm":true}),
                    false,
                )
                .await?;

            let answer = reply.value()?;
            assert!(
                !answer.to_string().contains(&secret),
                "{tool}: the password"
            );
            assert_eq!(answer.get("applied"), Some(&Value::Bool(true)), "{answer}");
            assert_eq!(
                answer.get("read_back_unreported"),
                Some(&Value::Bool(true)),
                "{answer}"
            );
        }
        Ok(())
    }
}
