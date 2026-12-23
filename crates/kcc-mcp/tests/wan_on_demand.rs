//! `kcc_wan_write` `on_demand` and `on_demand_timeout` and `kcc_wan_read` `on_demand`: the
//! connection type is switched, read and the connect time set and reset, and a change that may
//! cut kcc off needs the confirmation.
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
    use std::process;

    use kcc_testkit::{FakeRouter, Handle, RequestRecord, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The parser lines the router received.
    fn lines_sent(router: &Handle) -> usize {
        router
            .request_log()
            .iter()
            .flat_map(RequestRecord::commands)
            .count()
    }

    /// A lab whose router lists the connection `PPPoE0` with a priority; kcc reaches it through
    /// another interface when `reached`, and through none it can name otherwise.
    async fn lab(reached: bool) -> TestResult<Lab> {
        let builder = FakeRouter::builder(Profile::default());
        let router = if reached {
            builder.reached_directly().build()?
        } else {
            builder.build()?
        };
        let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
        let password = format!("planted-password-{}", process::id());
        assert!(lab.router("lab-1")?.configure(&format!(
            "interface PPPoE0 authentication password {password}"
        )));
        assert!(
            lab.router("lab-1")?
                .configure("interface PPPoE0 ip global 700")
        );
        Ok(lab)
    }

    /// The row of `PPPoE0` the router lists.
    async fn row(lab: &Lab) -> TestResult<Value> {
        let read = lab
            .call(
                "kcc_wan_read",
                json!({"host": "lab-1", "op": "on_demand"}),
                false,
            )
            .await?;
        assert_eq!(read.error(), None, "{read:?}");
        let rows = read.value()?.get("value").cloned().unwrap_or_default();
        Ok(rows
            .as_array()
            .and_then(|all| {
                all.iter()
                    .find(|row| row.get("id") == Some(&json!("PPPoE0")))
            })
            .cloned()
            .unwrap_or_default())
    }

    /// The connection is made on demand with its connect time, read, and both are undone.
    #[tokio::test]
    async fn the_connection_type_and_time_are_set_read_and_undone() -> TestResult {
        let lab = lab(true).await?;
        for arguments in [
            json!({"host": "lab-1", "op": "on_demand", "name": "PPPoE0", "enabled": true}),
            json!({"host": "lab-1", "op": "on_demand_timeout", "name": "PPPoE0", "number": 30_i64}),
        ] {
            let done = lab.call("kcc_wan_write", arguments, false).await?;
            assert_eq!(done.error(), None, "{done:?}");
        }
        assert_eq!(
            row(&lab).await?,
            json!({"id": "PPPoE0", "on_demand": true, "timeout": 30_i64})
        );

        for arguments in [
            json!({"host": "lab-1", "op": "on_demand", "name": "PPPoE0", "enabled": false}),
            json!({"host": "lab-1", "op": "on_demand_timeout", "name": "PPPoE0", "remove": true}),
        ] {
            let done = lab.call("kcc_wan_write", arguments, false).await?;
            assert_eq!(done.error(), None, "{done:?}");
        }
        assert_eq!(
            row(&lab).await?,
            json!({"id": "PPPoE0", "on_demand": false, "timeout": null})
        );
        lab.stop().await
    }

    /// A time out of range, a name the router does not list, a missing value and `remove` on the
    /// type are refused with no line sent.
    #[tokio::test]
    async fn what_is_refused_is_refused_before_any_line_is_sent() -> TestResult {
        let lab = lab(true).await?;
        let before = lines_sent(lab.router("lab-1")?);
        for (arguments, code) in [
            (
                json!({"host": "lab-1", "op": "on_demand_timeout", "name": "PPPoE0", "number": 9_i64}),
                "validation_failed",
            ),
            (
                json!({"host": "lab-1", "op": "on_demand", "name": "pppoe0", "enabled": true}),
                "validation_failed",
            ),
            (
                json!({"host": "lab-1", "op": "on_demand", "name": "PPPoE0"}),
                "invalid_arguments",
            ),
            (
                json!({"host": "lab-1", "op": "on_demand_timeout", "name": "PPPoE0"}),
                "invalid_arguments",
            ),
            (
                json!({"host": "lab-1", "op": "on_demand", "name": "PPPoE0", "enabled": true, "remove": true}),
                "invalid_arguments",
            ),
        ] {
            let reply = lab.call("kcc_wan_write", arguments.clone(), false).await?;
            assert_eq!(reply.error(), Some(code), "{arguments}: {reply:?}");
        }
        assert_eq!(lines_sent(lab.router("lab-1")?), before);
        lab.stop().await
    }

    /// Where the connection may carry kcc, both changes are refused without `confirm`.
    #[tokio::test]
    async fn a_connection_kcc_may_be_reached_through_needs_the_confirmation() -> TestResult {
        let lab = lab(false).await?;
        let before = lines_sent(lab.router("lab-1")?);
        for arguments in [
            json!({"host": "lab-1", "op": "on_demand", "name": "PPPoE0", "enabled": true}),
            json!({"host": "lab-1", "op": "on_demand_timeout", "name": "PPPoE0", "number": 30_i64}),
        ] {
            let asked = lab.call("kcc_wan_write", arguments.clone(), false).await?;
            assert_eq!(asked.error(), Some("confirm_required"), "{asked:?}");
        }
        assert_eq!(lines_sent(lab.router("lab-1")?), before);

        let done = lab
            .call(
                "kcc_wan_write",
                json!({"host": "lab-1", "op": "on_demand", "name": "PPPoE0", "enabled": true, "confirm": true}),
                false,
            )
            .await?;
        assert_eq!(done.error(), None, "{done:?}");
        lab.stop().await
    }
}
