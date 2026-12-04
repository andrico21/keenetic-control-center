//! `kcc_migration_plan` item numbers: `include` names one line, and every number the plan
//! exposes is the line's number in the whole source, whatever `exclude` leaves out.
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
    use kcc_migrate::rules::Disposition;
    use kcc_testkit::{
        FakeRouter, FaultInjection, migration,
        model::Profile,
        saved_config::{self, real_shape},
    };
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// Two phone ports and a radio with three keyword-only flag lines: lines that differ
    /// only in their last word. The last line is a copy row.
    const SIBLINGS: &str = "nvox fxs port 1\nnvox fxs port 2\ninterface WifiMaster7\n up\n tx-burst\n spatial-reuse\n!\ninterface Bridge11\n description migrated-1\n!\n";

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

    /// The numbers of the items of `plan` whose disposition is `disposition`.
    fn numbers(plan: &Value, disposition: Disposition) -> Vec<u64> {
        plan.get("items")
            .and_then(Value::as_array)
            .map_or_default(|items| {
                items
                    .iter()
                    .filter(|entry| entry.get("disposition") == Some(&json!(disposition)))
                    .filter_map(|entry| entry.get("source_index").and_then(Value::as_u64))
                    .collect()
            })
    }

    /// Plans with `choices` and returns the answer.
    async fn planned(lab: &Lab, choices: Value) -> TestResult<Value> {
        let mut arguments = json!({"host": "lab-1", "source": "lab-src"});
        if let (Value::Object(fields), Value::Object(more)) = (&mut arguments, choices) {
            fields.extend(more);
        }
        let reply = lab.call("kcc_migration_plan", arguments, false).await?;
        Ok(reply.value()?.clone())
    }

    /// Todo 47: including one line includes that line and no other.
    #[tokio::test]
    async fn including_one_line_includes_that_line_only() -> TestResult {
        let lab = Lab::start(routers(SIBLINGS)?, admin()).await?;
        let base = planned(&lab, json!({})).await?;
        assert_eq!(numbers(&base, Disposition::Copy), [5_u64], "{base}");
        for (include, copied) in [
            (json!([0_u32]), vec![0_u64, 5_u64]),
            (json!([1_u32]), vec![1_u64, 5_u64]),
            (json!([2_u32]), vec![2_u64, 5_u64]),
            (json!([3_u32]), vec![3_u64, 5_u64]),
            (json!([4_u32]), vec![4_u64, 5_u64]),
            (json!([1_u32, 3_u32]), vec![1_u64, 3_u64, 5_u64]),
        ] {
            let plan = planned(&lab, json!({"include": include})).await?;
            assert_eq!(
                numbers(&plan, Disposition::Copy),
                copied,
                "{include}: {plan}"
            );
        }
        lab.stop().await
    }

    /// Todo 47: an `exclude` keeps the numbers of the items and of an `include` the numbers
    /// of the whole source.
    #[tokio::test]
    async fn an_exclusion_keeps_the_source_numbers_of_the_items_and_of_an_include() -> TestResult {
        let lab = Lab::start(routers(SIBLINGS)?, admin()).await?;
        let plan = planned(&lab, json!({"exclude": [0_u32], "include": [2_u32]})).await?;
        assert_eq!(numbers(&plan, Disposition::Copy), [2_u64, 5_u64], "{plan}");
        let items = plan
            .get("items")
            .and_then(Value::as_array)
            .map_or_default(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| entry.get("source_index").and_then(Value::as_u64))
                    .collect::<Vec<_>>()
            });
        assert_eq!(items, [1_u64, 2_u64, 3_u64, 4_u64, 5_u64], "{plan}");
        lab.stop().await
    }
}
