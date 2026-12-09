//! `IntelliQoS`, the traffic monitor and the application filter over MCP: `kcc_ntce_read` pages
//! the tables, `kcc_ntce_write` changes what it names and reads it back, a removal names the
//! row the router lists, an upstream limit and a segment assignment need `confirm`, a role
//! without `Write` is `forbidden`, and a hostile word is refused before anything is sent.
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
#[path = "ntce_tools/assigned.rs"]
mod assigned;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "ntce_tools/writes.rs"]
mod writes;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_app::permissions::{Permission, Role};
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// A lab of one fake `lab-1` that lists the applications `app-1` to `app-3` and the groups
    /// `group-1`, with `lines` configured, driven by `role`.
    pub(crate) async fn lab(role: Role, lines: &[&str]) -> TestResult<Lab> {
        faulted(role, lines, FaultInjection::default()).await
    }

    /// As [`lab`], over a router carrying `faults`.
    pub(crate) async fn faulted(
        role: Role,
        lines: &[&str],
        faults: FaultInjection,
    ) -> TestResult<Lab> {
        let row = |id: u32, short: String| json!({"id-num": id, "short": short, "long": "long"});
        let fake = FakeRouter::builder(Profile::default())
            .faults(faults)
            .show_fixture(
                "ntce/applications",
                json!({"application": (1..=250).map(|id| row(id, format!("app-{id}"))).collect::<Vec<_>>()}),
            )
            .show_fixture("ntce/groups", json!({"group": [row(1, "group-1".to_owned())]}))
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], role).await?;
        for line in lines {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The parser lines the router was sent, reads and the recovery timer's apart.
    pub(crate) fn written(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .commands()
                    .flatten()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|line| !line.starts_with("show ") && !line.contains("fail-safe"))
            .collect())
    }

    /// The running-configuration lines that begin with `prefix`, trimmed.
    pub(crate) fn running(lab: &Lab, prefix: &str) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .running_config_text()
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(prefix))
            .map(str::to_owned)
            .collect())
    }

    /// The call of `op` with `arguments` on `lab-1`, confirmed unless `confirm` is false.
    pub(crate) fn call(op: &str, arguments: Value, confirm: bool) -> Value {
        let mut object = if let Value::Object(found) = arguments {
            found
        } else {
            serde_json::Map::new()
        };
        drop(object.insert("host".to_owned(), json!("lab-1")));
        drop(object.insert("op".to_owned(), json!(op)));
        if confirm {
            drop(object.insert("confirm".to_owned(), json!(true)));
        }
        Value::Object(object)
    }

    /// The reply of `kcc_ntce_write` for `op`.
    pub(crate) async fn write(
        lab: &Lab,
        op: &str,
        arguments: Value,
        confirm: bool,
    ) -> TestResult<super::lab::Reply> {
        lab.call("kcc_ntce_write", call(op, arguments, confirm), false)
            .await
    }

    /// A table is paged by `limit` and `cursor`: a page holds at most what the domain allows,
    /// reports the table's size and names the cursor of the next page.
    #[tokio::test]
    async fn a_table_is_read_one_page_at_a_time() -> TestResult {
        let lab = lab(admin(), &[]).await?;

        let first = lab
            .call(
                "kcc_ntce_read",
                json!({"host": "lab-1", "op": "applications", "limit": 100_u32}),
                false,
            )
            .await?;
        let next = first
            .value()?
            .get("next_cursor")
            .and_then(Value::as_str)
            .ok_or("a next cursor")?
            .to_owned();
        let second = lab
            .call(
                "kcc_ntce_read",
                json!({"host": "lab-1", "op": "applications", "limit": 100_u32, "cursor": next}),
                false,
            )
            .await?;
        let past = lab
            .call(
                "kcc_ntce_read",
                json!({"host": "lab-1", "op": "applications", "limit": 100_u32, "cursor": "240"}),
                false,
            )
            .await?;
        let wrong = lab
            .call(
                "kcc_ntce_read",
                json!({"host": "lab-1", "op": "chart"}),
                false,
            )
            .await?;

        let rows = |reply: &super::lab::Reply| -> TestResult<usize> {
            Ok(reply
                .value()?
                .pointer("/value/rows")
                .and_then(Value::as_array)
                .map_or(0, Vec::len))
        };
        assert_eq!(
            (rows(&first)?, first.value()?.pointer("/value/total")),
            (100_usize, Some(&json!(250_u32))),
            "{first:?}"
        );
        assert_eq!(rows(&second)?, 100, "{second:?}");
        assert_eq!(rows(&past)?, 10);
        assert!(past.value()?.get("next_cursor").is_none());
        assert_eq!(wrong.error(), Some("invalid_arguments"), "{wrong:?}");
        lab.stop().await
    }

    /// A role without `Write` is `forbidden` for every `ntce` write, and nothing reaches the
    /// router.
    #[tokio::test]
    async fn a_reader_cannot_change_anything() -> TestResult {
        let reader = Role::new(
            "reader".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let lab = lab(reader, &[]).await?;
        let before = lab.requests("lab-1")?;

        for (op, arguments) in [
            ("qos", json!({"enabled": true})),
            (
                "qos_priority",
                json!({"category": "surfing", "priority": 2_u32}),
            ),
            ("analyser_flag", json!({"flag": "debug", "enabled": true})),
            (
                "upstream_limit",
                json!({"interface": "ISP", "direction": "input", "auto": true}),
            ),
            ("profile_add", json!({"name": "profile-1", "kind": "deny"})),
            (
                "profile_edit",
                json!({"name": "profile-1", "change": "enable"}),
            ),
            ("profile_remove", json!({"name": "profile-1"})),
            (
                "assign_host",
                json!({"mac": "02:00:00:00:55:01", "profile": "profile-1"}),
            ),
            (
                "assign_interface",
                json!({"interface": "Bridge0", "profile": "profile-1"}),
            ),
        ] {
            let reply = write(&lab, op, arguments, true).await?;
            assert_eq!(reply.error(), Some("forbidden"), "{op}: {reply:?}");
        }
        assert_eq!(lab.requests("lab-1")?, before, "nothing reached the router");
        lab.stop().await
    }
}
