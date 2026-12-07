//! Todo 44: the speed limits and the segment options over MCP: `kcc_clients_write` and
//! `kcc_segments_write` set what they name and read it back, `remove: true` removes the one
//! row the router lists (an unlisted one is `validation_failed`, nothing sent), a role without
//! `Write` is `forbidden`, and a rate out of range is `validation_failed`.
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
#[path = "speed_options/guards.rs"]
mod guards;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "speed_options/permissions.rs"]
mod permissions;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "speed_options/segment_options.rs"]
mod segment_options;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "speed_options/topology.rs"]
mod topology;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_app::permissions::Role;
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// A lab of one fake `lab-1` with the running configuration `lines`, driven by `role`.
    pub(crate) async fn lab(role: Role, lines: &[&str]) -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], role).await?;
        for line in lines {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The parser lines the router was sent, reads excluded, the recovery timer's apart.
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

    /// The lines of the running configuration that mention `word`, trimmed.
    pub(crate) fn running(lab: &Lab, word: &str) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .running_config_text()
            .lines()
            .map(str::trim)
            .filter(|line| line.contains(word))
            .map(str::to_owned)
            .collect())
    }

    /// The call `arguments` of `tool` on `lab-1`, confirmed.
    pub(crate) fn call(op: &str, arguments: Value) -> Value {
        let mut object = if let Value::Object(found) = arguments {
            found
        } else {
            serde_json::Map::new()
        };
        drop(object.insert("host".to_owned(), json!("lab-1")));
        drop(object.insert("op".to_owned(), json!(op)));
        drop(object.insert("confirm".to_owned(), json!(true)));
        Value::Object(object)
    }

    /// Todo 44 (B4): a client's limit is set by its MAC address, listed by `speed_limits`,
    /// and removed by it; the neighbour's limit stays and an unlisted client is
    /// `validation_failed` with nothing sent.
    #[tokio::test]
    async fn a_client_limit_is_set_read_and_removed_by_its_mac() -> TestResult {
        let lab = lab(
            admin(),
            &["ip traffic-shape host 02:00:00:00:44:02 rate 2000"],
        )
        .await?;

        let set = lab
            .call(
                "kcc_clients_write",
                call(
                    "speed_limit",
                    json!({"mac": "02:00:00:00:44:01", "rate": 5000_u32}),
                ),
                false,
            )
            .await?;
        assert_eq!(set.value()?.get("applied"), Some(&json!(true)), "{set:?}");
        let read = lab
            .call(
                "kcc_clients_read",
                json!({"host": "lab-1", "op": "speed_limits"}),
                false,
            )
            .await?;
        let hosts = read
            .value()?
            .pointer("/value/hosts")
            .and_then(Value::as_array)
            .map(Vec::len);
        assert_eq!(hosts, Some(2), "{read:?}");

        let before = written(&lab)?.len();
        let unlisted = lab
            .call(
                "kcc_clients_write",
                call(
                    "speed_limit",
                    json!({"mac": "02:00:00:00:44:09", "remove": true}),
                ),
                false,
            )
            .await?;
        assert_eq!(unlisted.error(), Some("validation_failed"), "{unlisted:?}");
        assert_eq!(written(&lab)?.len(), before, "nothing was sent");

        let removed = lab
            .call(
                "kcc_clients_write",
                call(
                    "speed_limit",
                    json!({"mac": "02:00:00:00:44:01", "remove": true}),
                ),
                false,
            )
            .await?;
        assert_eq!(
            removed.value()?.get("applied"),
            Some(&json!(true)),
            "{removed:?}"
        );
        assert_eq!(
            running(&lab, "traffic-shape")?,
            ["ip traffic-shape host 02:00:00:00:44:02 rate 2000"]
        );
        lab.stop().await
    }

    /// Todo 44 (B4): the limit of every unregistered client and of a segment, and a rate out of
    /// range as `validation_failed` before any line is sent.
    #[tokio::test]
    async fn the_unregistered_and_segment_limits_and_the_rate_range() -> TestResult {
        let lab = lab(admin(), &[]).await?;
        let unregistered = lab
            .call(
                "kcc_clients_write",
                call("unregistered_speed_limit", json!({"rate": 1000_u32})),
                false,
            )
            .await?;
        assert_eq!(
            unregistered.value()?.get("applied"),
            Some(&json!(true)),
            "{unregistered:?}"
        );
        let segment = lab
            .call(
                "kcc_segments_write",
                call(
                    "speed_limit",
                    json!({"interface": "Bridge0", "rate": 4000_u32, "upstream": 500_u32}),
                ),
                false,
            )
            .await?;
        assert_eq!(
            segment.value()?.get("applied"),
            Some(&json!(true)),
            "{segment:?}"
        );
        assert_eq!(
            running(&lab, "traffic-shape")?,
            [
                "traffic-shape rate 4000 asymmetric 500",
                "ip traffic-shape unknown-host rate 1000"
            ]
        );

        let before = written(&lab)?.len();
        for rate in [0_u64, 100_000_001] {
            let refused = lab
                .call(
                    "kcc_clients_write",
                    call("unregistered_speed_limit", json!({"rate": rate})),
                    false,
                )
                .await?;
            assert_eq!(
                refused.error(),
                Some("validation_failed"),
                "{rate}: {refused:?}"
            );
        }
        assert_eq!(written(&lab)?.len(), before);

        for (tool, op, extra) in [
            ("kcc_clients_write", "unregistered_speed_limit", json!({})),
            (
                "kcc_segments_write",
                "speed_limit",
                json!({"interface": "Bridge0"}),
            ),
        ] {
            let mut arguments = extra.as_object().cloned().unwrap_or_default();
            drop(arguments.insert("remove".to_owned(), json!(true)));
            let gone = lab
                .call(tool, call(op, Value::Object(arguments)), false)
                .await?;
            assert_eq!(gone.value()?.get("applied"), Some(&json!(true)), "{gone:?}");
        }
        assert_eq!(running(&lab, "traffic-shape")?, Vec::<String>::new());
        lab.stop().await
    }
}
