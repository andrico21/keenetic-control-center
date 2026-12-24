//! `kcc_rci_help`: the router's own command completion as a read tool (todo 41).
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
    reason = "acceptance assertions establish the tool's contract"
)]
mod tests {
    use kcc_app::permissions::{Permission, Role};
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// One router, `lab-1`, with `faults`, behind a session of `role`.
    async fn start(faults: FaultInjection, role: Role) -> TestResult<Lab> {
        let router = FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?;
        Lab::start(vec![("lab-1", router)], role).await
    }

    /// Every `help` prefix the router saw.
    fn helps(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .help_prefixes()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect())
    }

    /// The tool is a core read tool with the two inputs and no others.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_tool_is_a_read_only_core_tool_with_two_inputs() -> TestResult {
        let lab = start(FaultInjection::default(), admin()).await?;
        let listed = lab.client.list_all_tools().await?;
        let tool = listed
            .into_iter()
            .find(|candidate| candidate.name == "kcc_rci_help")
            .ok_or("kcc_rci_help is not listed")?;
        let schema = Value::Object((*tool.input_schema).clone());
        let mut properties = schema
            .get("properties")
            .and_then(Value::as_object)
            .ok_or("no properties")?
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        properties.sort();
        assert_eq!(properties, ["host", "prefix"], "the two inputs");
        assert_eq!(
            schema.get("additionalProperties"),
            Some(&json!(false)),
            "no other input"
        );
        let hints = tool.annotations.ok_or("no annotations")?;
        assert_eq!(hints.read_only_hint, Some(true), "a read tool");
        assert_eq!(hints.destructive_hint, Some(false), "not destructive");
        Ok(())
    }

    /// A line is completed from the router's keywords; the router saw command words only
    /// and ran nothing.
    #[tokio::test]
    async fn a_line_is_completed_from_the_routers_keywords() -> TestResult {
        let lab = start(FaultInjection::default(), admin()).await?;
        let reply = lab
            .call(
                "kcc_rci_help",
                json!({"host": "lab-1", "prefix": "show vers"}),
                false,
            )
            .await?;
        let found = reply.value()?;
        assert_eq!(found.get("source"), Some(&json!("router")), "{found}");
        assert_eq!(found.get("words"), Some(&json!(["show"])), "{found}");
        assert_eq!(
            found.pointer("/completions/0/keyword"),
            Some(&json!("version")),
            "{found}"
        );
        assert_eq!(
            found.pointer("/completions/0/line"),
            Some(&json!("show version ")),
            "{found}"
        );
        assert_eq!(found.get("tab"), Some(&json!("show version ")), "{found}");
        assert!(
            found
                .pointer("/completions/0/description")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty()),
            "{found}"
        );
        assert_eq!(
            helps(&lab)?,
            ["", "show "],
            "the router saw command words only"
        );
        assert!(
            lab.router("lab-1")?
                .request_log()
                .iter()
                .all(|record| record.commands().next().is_none()),
            "no command ran"
        );
        lab.stop().await
    }

    /// An argument value is never sent; the router's hint of the position comes back.
    #[tokio::test]
    async fn argument_values_are_never_sent() -> TestResult {
        let lab = start(FaultInjection::default(), admin()).await?;
        let reply = lab
            .call(
                "kcc_rci_help",
                json!({"host": "lab-1", "prefix": "user plantedname password plantedsecret "}),
                false,
            )
            .await?;
        let found = reply.value()?;
        assert_eq!(found.get("hint"), Some(&json!("{name}")), "{found}");
        assert_eq!(helps(&lab)?, ["", "user "], "only command words were sent");
        assert!(!found.to_string().contains("planted"), "{found}");
        assert!(
            !format!("{:?}", lab.audit()?).contains("planted"),
            "no typed word reached the audit log"
        );
        lab.stop().await
    }

    /// A router without `help` is answered from the catalog and the result says so.
    #[tokio::test]
    async fn a_router_without_help_is_answered_from_the_catalog() -> TestResult {
        let lab = start(FaultInjection::default().help_unknown(), admin()).await?;
        let reply = lab
            .call(
                "kcc_rci_help",
                json!({"host": "lab-1", "prefix": "show i"}),
                false,
            )
            .await?;
        let found = reply.value()?;
        assert_eq!(found.get("source"), Some(&json!("catalog")), "{found}");
        assert!(
            found
                .get("completions")
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty()
                    && items.iter().all(|item| item
                        .get("description")
                        .and_then(Value::as_str)
                        .is_some_and(|desc| !desc.is_empty()))),
            "{found}"
        );
        lab.stop().await
    }

    /// The Read permission decides before any router request, and a bad prefix is refused
    /// the same way.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn permission_and_arguments_are_checked_before_any_router_request() -> TestResult {
        let blind = Role::new(
            "blind".to_owned(),
            [Permission::Write],
            vec!["*".to_owned()],
        );
        let blind_lab = start(FaultInjection::default(), blind).await?;
        let refused = blind_lab
            .call(
                "kcc_rci_help",
                json!({"host": "lab-1", "prefix": "show "}),
                false,
            )
            .await?;
        assert_eq!(
            refused.error(),
            Some("forbidden"),
            "{:?}",
            refused.failure()
        );
        assert_eq!(
            blind_lab.requests("lab-1")?,
            0,
            "no request reached the router"
        );
        blind_lab.stop().await?;

        let lab = start(FaultInjection::default(), admin()).await?;
        for prefix in ["show\u{7}", &"a".repeat(1025)] {
            let bad = lab
                .call(
                    "kcc_rci_help",
                    json!({"host": "lab-1", "prefix": prefix}),
                    false,
                )
                .await?;
            assert_eq!(
                bad.error(),
                Some("invalid_arguments"),
                "a bad prefix is refused"
            );
        }
        assert_eq!(lab.requests("lab-1")?, 0, "no request reached the router");
        lab.stop().await
    }

    /// A role that may not reveal secrets gets the answer through the normal masking, as
    /// every router answer; one that may reveal them gets it as the router wrote it.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_result_passes_the_normal_masking() -> TestResult {
        let blob = format!("{} {}", "ns3", "A".repeat(24));
        let planted = FaultInjection::default().help_answer(
            "show ",
            json!({"command": {"probe": {"description": blob}}}),
        );
        let viewer = Role::new(
            "viewer".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let viewer_lab = start(planted.clone(), viewer).await?;
        let seen = viewer_lab
            .call(
                "kcc_rci_help",
                json!({"host": "lab-1", "prefix": "show "}),
                false,
            )
            .await?;
        assert!(
            !seen.value()?.to_string().contains(&blob),
            "{}",
            seen.value()?
        );
        viewer_lab.stop().await?;
        let admin_lab = start(planted, admin()).await?;
        let revealed = admin_lab
            .call(
                "kcc_rci_help",
                json!({"host": "lab-1", "prefix": "show "}),
                false,
            )
            .await?;
        assert!(
            revealed.value()?.to_string().contains(&blob),
            "an administrator sees the answer as the router wrote it"
        );
        admin_lab.stop().await
    }
}
