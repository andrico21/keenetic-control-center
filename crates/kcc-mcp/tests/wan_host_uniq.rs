//! `kcc_wan_write` and `kcc_wan_read` `host_uniq` on a router that reports KeeneticOS 5.2: the
//! tag of a PPPoE connection is set, read and cleared, and a tag that breaks the rule is refused
//! before any line is sent.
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

    /// A lab whose router reports 5.2.2 and lists the PPPoE connection `PPPoE0`; kcc reaches it
    /// through another interface when `reached`, and through none it can name otherwise.
    async fn lab(reached: bool) -> TestResult<Lab> {
        let builder = FakeRouter::builder(Profile::default()).firmware("5.2.2", "5.02.C.2.0-1");
        let router = if reached {
            builder.reached_directly().build()?
        } else {
            builder.build()?
        };
        let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
        let password = format!("planted-password-{}", process::id());
        for arguments in [
            json!({"host": "lab-1", "op": "create", "name": "PPPoE0", "confirm": true}),
            json!({"host": "lab-1", "op": "password", "name": "PPPoE0", "secret": password, "confirm": true}),
        ] {
            let done = lab.call("kcc_wan_write", arguments, false).await?;
            assert_eq!(done.error(), None, "{done:?}");
        }
        Ok(lab)
    }

    /// The tags the router lists.
    async fn tags(lab: &Lab) -> TestResult<Value> {
        let read = lab
            .call(
                "kcc_wan_read",
                json!({"host": "lab-1", "op": "host_uniq"}),
                false,
            )
            .await?;
        assert_eq!(read.error(), None, "{read:?}");
        Ok(read.value()?.get("value").cloned().unwrap_or_default())
    }

    /// The tag is set, read and cleared, and clearing is the `remove` flag.
    #[tokio::test]
    async fn a_tag_is_set_read_and_cleared() -> TestResult {
        let lab = lab(true).await?;
        let set = lab
            .call(
                "kcc_wan_write",
                json!({"host": "lab-1", "op": "host_uniq", "name": "PPPoE0", "value": "0A1B"}),
                false,
            )
            .await?;
        assert_eq!(set.error(), None, "{set:?}");
        assert_eq!(
            tags(&lab).await?,
            json!([{"id": "PPPoE0", "host_uniq": "0a1b"}])
        );

        let cleared = lab
            .call(
                "kcc_wan_write",
                json!({"host": "lab-1", "op": "host_uniq", "name": "PPPoE0", "remove": true}),
                false,
            )
            .await?;
        assert_eq!(cleared.error(), None, "{cleared:?}");
        assert_eq!(
            tags(&lab).await?,
            json!([{"id": "PPPoE0", "host_uniq": null}])
        );
        lab.stop().await
    }

    /// A tag that breaks the rule, a name the router does not list, a clear of a tag that is not
    /// set and `remove` on another operation are refused with no line sent.
    #[tokio::test]
    async fn what_the_planner_refuses_is_refused_before_any_line_is_sent() -> TestResult {
        let lab = lab(true).await?;
        let before = lines_sent(lab.router("lab-1")?);
        for (arguments, code) in [
            (
                json!({"host": "lab-1", "op": "host_uniq", "name": "PPPoE0", "value": "0a1"}),
                "validation_failed",
            ),
            (
                json!({"host": "lab-1", "op": "host_uniq", "name": "PPPoE0", "value": "zz"}),
                "validation_failed",
            ),
            (
                json!({"host": "lab-1", "op": "host_uniq", "name": "pppoe0", "value": "0a1b"}),
                "validation_failed",
            ),
            (
                json!({"host": "lab-1", "op": "host_uniq", "name": "PPPoE0", "remove": true}),
                "validation_failed",
            ),
            (
                json!({"host": "lab-1", "op": "mtu", "name": "PPPoE0", "number": 1_400_i64, "remove": true}),
                "invalid_arguments",
            ),
        ] {
            let reply = lab.call("kcc_wan_write", arguments.clone(), false).await?;
            assert_eq!(reply.error(), Some(code), "{arguments}: {reply:?}");
        }
        assert_eq!(lines_sent(lab.router("lab-1")?), before);
        lab.stop().await
    }

    /// Where kcc cannot tell that the connection is not the one it reaches the router through, the
    /// change is a management change: it is refused without `confirm`, and sent with it.
    #[tokio::test]
    async fn a_tag_on_a_connection_kcc_may_be_reached_through_needs_the_confirmation() -> TestResult
    {
        let lab = lab(false).await?;
        let before = lines_sent(lab.router("lab-1")?);
        let arguments =
            json!({"host": "lab-1", "op": "host_uniq", "name": "PPPoE0", "value": "0a1b"});

        let asked = lab.call("kcc_wan_write", arguments.clone(), false).await?;
        assert_eq!(asked.error(), Some("confirm_required"), "{asked:?}");
        assert_eq!(lines_sent(lab.router("lab-1")?), before);

        let mut confirmed = arguments;
        if let Some(object) = confirmed.as_object_mut() {
            drop(object.insert("confirm".to_owned(), json!(true)));
        }
        let done = lab.call("kcc_wan_write", confirmed, false).await?;
        assert_eq!(done.error(), None, "{done:?}");
        lab.stop().await
    }
}
