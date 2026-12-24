//! `kcc_migration_plan` `include` and the evidence of each plan item: a hardware-bound line
//! the target did not confirm can be included, and a refused choice sends nothing.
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
    reason = "acceptance assertions establish the migration tool contract"
)]
mod tests {
    use kcc_app::permissions::{Permission, Role};
    use kcc_i18n::{bundle::tr, keys, locale::Locale};
    use kcc_migrate::rules::{Disposition, evidence::Evidence};
    use kcc_testkit::{
        FakeRouter, FaultInjection, log_capture, migration,
        model::Profile,
        saved_config::{self, real_shape},
    };
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin, lab_only};

    /// A copy row (0), a port the target lacks (1), a diagnostic capture (2) and a port the
    /// target has (3).
    const BODY: &str = "interface Bridge11\n description migrated-1\n!\ninterface GigabitEthernet0/9\n description spare-port\n!\nmonitor capture interface Bridge0 enable\ninterface GigabitEthernet0/4\n description uplink\n!\n";

    /// The line numbers of [`BODY`].
    const COPY: u64 = 0;
    /// The port line the target lacks.
    const LACKING: u64 = 1;
    /// The diagnostic capture.
    const CAPTURE: u64 = 2;
    /// The port the target has: copied, with evidence, so not includable.
    const MATCHED: u64 = 3;

    /// A source router whose startup configuration is `body`, and a target in router mode.
    fn routers(body: &str) -> TestResult<Vec<(&'static str, FakeRouter)>> {
        let saved = real_shape(&saved_config::header("Keenetic Giga", "4.3.0"), body);
        let faults = FaultInjection::default().config_answers_text("startup-config.txt", saved);
        let mut scenario = migration::Fixture::default();
        scenario.mode = Some("router".to_owned());
        Ok(vec![
            (
                "lab-src",
                FakeRouter::builder(Profile::default())
                    .faults(faults)
                    .build()?,
            ),
            (
                "lab-1",
                FakeRouter::builder(Profile::default())
                    .build()?
                    .with_migration(scenario),
            ),
        ])
    }

    /// The `kcc_migration_plan` arguments with `choices` merged in.
    fn arguments(choices: Value) -> Value {
        let mut base = json!({"host": "lab-1", "source": "lab-src"});
        if let (Value::Object(fields), Value::Object(more)) = (&mut base, choices) {
            fields.extend(more);
        }
        base
    }

    /// The plan item whose `source_index` is `index`.
    fn item(value: &Value, index: u64) -> Option<&Value> {
        value
            .get("items")?
            .as_array()?
            .iter()
            .find(|entry| entry.get("source_index").and_then(Value::as_u64) == Some(index))
    }

    /// The parser lines every router of `lab` has been sent.
    fn sent(lab: &Lab) -> TestResult<Vec<Option<String>>> {
        let mut lines = Vec::new();
        for id in ["lab-src", "lab-1"] {
            for record in lab.router(id)?.request_log() {
                lines.extend(record.commands().map(|line| line.map(str::to_owned)));
            }
        }
        Ok(lines)
    }

    /// Plans with `choices` and returns the answer.
    async fn planned(lab: &Lab, choices: Value) -> TestResult<Value> {
        let reply = lab
            .call("kcc_migration_plan", arguments(choices), false)
            .await?;
        Ok(reply.value()?.clone())
    }

    /// Todo 47: every item states its evidence, null for a line that is not bound to
    /// hardware, and every member an older caller reads is still there.
    #[tokio::test]
    async fn every_item_states_its_evidence_and_the_old_members_stay() -> TestResult {
        let lab = Lab::start(routers(BODY)?, admin()).await?;
        let plan = planned(&lab, json!({})).await?;
        let lacking = item(&plan, LACKING).ok_or("no item for the port")?;
        assert_eq!(
            lacking.get("evidence"),
            Some(&json!(Evidence::TargetLacks.key())),
            "{plan}"
        );
        assert_eq!(
            lacking.get("disposition"),
            Some(&json!(Disposition::SkipHardware)),
            "{plan}"
        );
        for other in [COPY, CAPTURE] {
            let row = item(&plan, other).ok_or("no item")?;
            assert_eq!(row.get("evidence"), Some(&Value::Null), "{other}: {plan}");
            for key in ["source_index", "disposition", "before", "after", "reason"] {
                assert!(row.get(key).is_some(), "the old key {key} is kept: {plan}");
            }
        }
        for key in [
            "plan_id",
            "source",
            "target",
            "counts",
            "target_not_clean",
            "residual_count",
            "apply",
            "next_cursor",
            "status",
        ] {
            assert!(plan.get(key).is_some(), "the old key {key} is kept: {plan}");
        }
        lab.stop().await
    }

    /// Todo 47: including the port the target lacks plans it as a copy, whatever else is
    /// left out, and an applied plan sends it.
    #[tokio::test]
    async fn include_plans_the_port_the_target_lacks_and_apply_sends_it() -> TestResult {
        let lab = Lab::start(routers(BODY)?, admin()).await?;
        let base = planned(&lab, json!({})).await?;
        let plan = planned(&lab, json!({"include": [LACKING]})).await?;
        let port = item(&plan, LACKING).ok_or("no item for the port")?;
        assert_eq!(
            port.get("disposition"),
            Some(&json!(Disposition::Copy)),
            "{plan}"
        );
        assert_eq!(
            port.get("reason"),
            Some(&json!(tr(Locale::En, keys::MIGRATE_REASON_INCLUDED, None))),
            "{plan}"
        );
        assert_eq!(
            port.get("evidence"),
            Some(&json!(Evidence::TargetLacks.key())),
            "{plan}"
        );
        assert_ne!(plan.get("plan_id"), base.get("plan_id"));

        let left = planned(&lab, json!({"exclude": [COPY], "include": [LACKING]})).await?;
        let row = item(&left, LACKING).ok_or("no item for the port after an exclusion")?;
        assert_eq!(
            row.get("disposition"),
            Some(&json!(Disposition::Copy)),
            "the key comes from the source line, not from a shifted index: {left}"
        );
        assert!(
            item(&left, COPY).is_none(),
            "the copy row is left out: {left}"
        );

        let plan_id = plan
            .get("plan_id")
            .and_then(Value::as_str)
            .ok_or("no plan id")?;
        let before = sent(&lab)?.len();
        let applied = lab
            .call(
                "kcc_migration_apply",
                json!({"host": "lab-1", "plan_id": plan_id, "confirm": true}),
                false,
            )
            .await?;
        assert_eq!(
            applied.value()?.pointer("/apply/verified"),
            Some(&json!(true))
        );
        let lines = sent(&lab)?;
        assert!(
            lines
                .iter()
                .skip(before)
                .flatten()
                .any(|text| text.contains("GigabitEthernet0/9") && text.contains("spare-port")),
            "the included line reached the target: {lines:?}"
        );
        lab.stop().await
    }

    /// An include that names no item, a line that is not includable, an index in both lists
    /// or a list that is too long is refused and nothing is written.
    #[tokio::test]
    async fn a_refused_include_is_an_error_and_writes_nothing() -> TestResult {
        let lab = Lab::start(routers(BODY)?, admin()).await?;
        let too_many = (0..4097_u64).collect::<Vec<_>>();
        for (name, choices, code) in [
            (
                "a copy row",
                json!({"include": [COPY]}),
                "validation_failed",
            ),
            (
                "a copied line that has hardware evidence",
                json!({"include": [MATCHED]}),
                "validation_failed",
            ),
            (
                "the capture",
                json!({"include": [CAPTURE]}),
                "validation_failed",
            ),
            (
                "an unknown index",
                json!({"include": [99_u64]}),
                "validation_failed",
            ),
            (
                "an index in both lists",
                json!({"include": [LACKING], "exclude": [LACKING]}),
                "invalid_arguments",
            ),
            (
                "too many",
                json!({"include": too_many}),
                "invalid_arguments",
            ),
            (
                "not an index",
                json!({"include": ["x"]}),
                "invalid_arguments",
            ),
        ] {
            let reply = lab
                .call("kcc_migration_plan", arguments(choices), false)
                .await?;
            assert_eq!(reply.error(), Some(code), "{name}: {reply:?}");
        }
        assert!(sent(&lab)?.is_empty(), "nothing was written");
        lab.stop().await
    }

    /// A blocked plan names the evidence of each blocked entry, null when the line is not
    /// bound to hardware.
    #[tokio::test]
    async fn a_blocked_entry_carries_the_evidence_key() -> TestResult {
        let conflicting = "interface Bridge0\n description source-office\n!\n";
        let lab = Lab::start(routers(conflicting)?, admin()).await?;
        let reply = lab
            .call("kcc_migration_plan", arguments(json!({})), false)
            .await?;
        let value = reply.value()?;
        assert_eq!(value.get("status"), Some(&json!("blocked")), "{value}");
        let blocked = value
            .get("blocked")
            .and_then(Value::as_array)
            .ok_or("no blocked list")?;
        assert!(!blocked.is_empty(), "{value}");
        for entry in blocked {
            assert_eq!(entry.get("evidence"), Some(&Value::Null), "{value}");
            for key in ["source_index", "disposition", "reason", "needed_input"] {
                assert!(
                    entry.get(key).is_some(),
                    "the old key {key} is kept: {value}"
                );
            }
        }
        lab.stop().await
    }

    /// An included DECT PIN is planned and applied, and no result, log or audit entry shows it.
    #[expect(
        clippy::expect_used,
        clippy::absolute_paths,
        clippy::integer_division_remainder_used,
        reason = "test PIN generation with time nanoseconds"
    )]
    #[tokio::test]
    async fn an_included_dect_pin_is_shown_by_no_result_log_or_audit_entry() -> TestResult {
        let (captured, _guard) = log_capture::start();
        // Use a PIN that starts with 07, so it cannot collide with ephemeral TCP ports (49152+)
        // or typical log timestamps. Generated at runtime to avoid hardcoded constants.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time should work")
            .subsec_nanos();
        let pin = format!("07{:06}", nanos % 1_000_000);
        let lab = Lab::start(routers(&format!("nvox dect base pin {pin}\n"))?, admin()).await?;
        let plan = planned(&lab, json!({"include": [0_u64]})).await?;
        assert_eq!(
            item(&plan, 0).and_then(|row| row.get("evidence")),
            Some(&json!(Evidence::NotAsked.key())),
            "{plan}"
        );
        let plan_id = plan
            .get("plan_id")
            .and_then(Value::as_str)
            .ok_or("no plan id")?;
        let applied = lab
            .call(
                "kcc_migration_apply",
                json!({"host": "lab-1", "plan_id": plan_id, "confirm": true}),
                false,
            )
            .await?;
        let report = lab
            .call(
                "kcc_migration_report",
                json!({"host": "lab-1", "plan_id": plan_id}),
                false,
            )
            .await?;
        let surfaces = [
            plan.to_string(),
            format!("{applied:?}"),
            format!("{report:?}"),
            captured.text(),
            format!("{:?}", lab.audit()?),
        ];
        for (number, surface) in surfaces.iter().enumerate() {
            assert!(!surface.contains(&pin), "surface {number} shows the PIN");
        }
        lab.stop().await
    }

    /// A viewer is refused before any request, with an include or without.
    #[tokio::test]
    async fn a_viewer_is_refused_before_any_request() -> TestResult {
        let viewer = Role::new(
            "viewer".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let lab = Lab::start(routers(BODY)?, viewer).await?;
        let before = (lab.requests("lab-src")?, lab.requests("lab-1")?);
        let reply = lab
            .call(
                "kcc_migration_plan",
                arguments(json!({"include": [LACKING]})),
                false,
            )
            .await?;
        assert_eq!(reply.error(), Some("forbidden"), "{reply:?}");
        assert_eq!((lab.requests("lab-src")?, lab.requests("lab-1")?), before);
        lab.stop().await
    }

    /// A source outside the identity's router scope is refused before any request.
    #[tokio::test]
    async fn a_source_outside_the_scope_is_refused_before_any_request() -> TestResult {
        let outside = vec![
            ("prod-1", FakeRouter::builder(Profile::default()).build()?),
            ("lab-1", FakeRouter::builder(Profile::default()).build()?),
        ];
        let lab = Lab::start(outside, lab_only()).await?;
        let before = (lab.requests("prod-1")?, lab.requests("lab-1")?);
        let reply = lab
            .call(
                "kcc_migration_plan",
                json!({"host": "lab-1", "source": "prod-1", "include": [LACKING]}),
                false,
            )
            .await?;
        assert_eq!(reply.error(), Some("forbidden"), "{reply:?}");
        assert_eq!((lab.requests("prod-1")?, lab.requests("lab-1")?), before);
        lab.stop().await
    }

    /// A list line left out with `exclude` keeps its switches from the target, one number or
    /// several.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn excluding_a_call_filter_list_sends_none_of_its_switches() -> TestResult {
        let number = |index: u32| format!("+{}", 440_000_000_u32.saturating_add(index));
        for list in [number(1), format!("\"{}|{}\"", number(1), number(2))] {
            let body = format!(
                "nvox\n sip line-1\n  login user-1\n  whitelist {list}\n  enable-whitelist\n  \
                 enable-whitelist-phonebook\n!\n"
            );
            let lab = Lab::start(routers(&body)?, admin()).await?;
            let plan = planned(&lab, json!({"exclude": [1_u32]})).await?;
            let plan_id = plan
                .get("plan_id")
                .and_then(Value::as_str)
                .ok_or("no plan id")?;
            let applied = lab
                .call(
                    "kcc_migration_apply",
                    json!({"host": "lab-1", "plan_id": plan_id, "confirm": true}),
                    false,
                )
                .await?;
            assert_eq!(
                applied.value()?.pointer("/apply/verified"),
                Some(&json!(true))
            );
            let lines = sent(&lab)?;
            assert!(
                lines.iter().flatten().any(|text| text.contains("user-1")),
                "the plan was applied: {}",
                lines.len()
            );
            assert!(
                !lines
                    .iter()
                    .flatten()
                    .any(|text| text.contains("enable-whitelist")),
                "a whitelist switch was sent without its numbers"
            );
            lab.stop().await?;
        }
        Ok(())
    }
}
