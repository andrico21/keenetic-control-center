//! The fake router's default system answers keep the shapes a real router gives.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use kcc_rci::{RciClient, RciPath};
    use kcc_testkit::{
        FaultInjection,
        model::{Model, Profile},
    };
    use serde_json::{Value, json};

    use crate::support::{TestResult, json, spawned};

    /// The configuration lines every profile receives before its `show rc` answers are read.
    const LINES: [&str; 5] = [
        "user operator tag cli",
        "service ssh",
        "schedule night description quiet",
        "schedule night action start 30 7 1,2",
        "schedule night action stop 0 22 1,2",
    ];

    /// The `show rc` subtree at `root` after a request for it.
    async fn configured(client: &RciClient, root: &str) -> TestResult<Value> {
        let tree = client.show_rc(json!({root: {}})).await?;
        tree.configuration_tree()
            .get(root)
            .cloned()
            .ok_or_else(|| format!("show rc has no {root}").into())
    }

    /// Asserts the captured `show schedule` entry `entry`.
    ///
    /// It is an object holding an `action` list of rows with `type`, `time`, `dow` and
    /// `left`, and no `name` or `description` member (todo 23 D23r-3: a 5.1.10 router keeps
    /// the description in its configuration).
    fn assert_runtime_schedule(entry: Option<&Value>, profile: Profile) {
        let actions = entry
            .and_then(|found| found.get("action"))
            .and_then(Value::as_array);
        assert!(
            actions.is_some_and(|rows| !rows.is_empty()),
            "{profile:?}: {entry:?}"
        );
        for row in actions.into_iter().flatten() {
            for (key, kind) in [("type", "s"), ("time", "s"), ("dow", "s"), ("left", "n")] {
                let found = row.get(key);
                let fits = if kind == "s" {
                    found.is_some_and(Value::is_string)
                } else {
                    found.is_some_and(Value::is_u64)
                };
                assert!(fits, "{profile:?}: {key} in {row}");
            }
        }
        assert_eq!(entry.and_then(|found| found.get("name")), None);
        assert_eq!(entry.and_then(|found| found.get("description")), None);
    }

    /// Todo 20: every profile's system answers have the captured shapes.
    ///
    /// On every model and firmware line `show schedule`, `show ndns`, `show rc user` and
    /// `show rc service` have the captured shapes, and `show rc schedule` the one captured in
    /// the router's `GET /rci/` answer. All are objects keyed by name, `booked` is text,
    /// an enabled service is `true`, and action fields are strings.
    #[tokio::test]
    async fn default_system_answers_keep_the_captured_shapes() -> TestResult {
        let schedule = RciPath::from_segments(["show", "schedule"])?;
        let ndns = RciPath::from_segments(["show", "ndns"])?;
        let mut checked = 0_usize;
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let profile = Profile::new(model, *firmware)?;
                let (handle, client) = spawned(profile, FaultInjection::default()).await?;
                let fresh_users = configured(&client, "user").await?;
                let fresh_services = configured(&client, "service").await?;
                for line in LINES {
                    drop(client.parse(line).await?);
                }
                let runtime = json(client.show(&schedule, &()).await?)?;
                let keendns = json(client.show(&ndns, &()).await?)?;
                let users = configured(&client, "user").await?;
                let services = configured(&client, "service").await?;
                let rc_schedules = configured(&client, "schedule").await?;
                handle.shutdown().await?;

                assert!(fresh_users.is_object(), "{profile:?}: {fresh_users}");
                assert!(fresh_services.is_object(), "{profile:?}: {fresh_services}");
                assert_runtime_schedule(runtime.get("Schedule0"), profile);
                assert_runtime_schedule(runtime.get("night"), profile);
                assert!(keendns.get("booked").is_some_and(Value::is_string));
                assert!(keendns.get("domain").is_some_and(Value::is_string));
                assert!(keendns.get("updated").is_some_and(Value::is_boolean));
                assert_eq!(keendns.get("status"), None, "{profile:?}");
                assert_eq!(
                    users.pointer("/operator/tag"),
                    Some(&json!(["cli"])),
                    "{profile:?}: {users}"
                );
                assert_eq!(users.pointer("/operator/name"), None);
                assert_eq!(services, json!({"ssh": true}), "{profile:?}");
                assert_eq!(
                    rc_schedules,
                    json!({"night": {"description": "quiet", "action": [
                        {"action": "start", "min": "30", "hour": "7", "dow": "1,2"},
                        {"action": "stop", "min": "0", "hour": "22", "dow": "1,2"}
                    ]}}),
                    "{profile:?}"
                );
                checked = checked.saturating_add(1);
            }
        }
        assert!(checked >= Model::ALL.len(), "{checked}");
        Ok(())
    }

    /// Todo 20: a password write shows as the captured `password.md5.hash` text and never
    /// as the plain password.
    #[tokio::test]
    async fn a_user_password_shows_as_its_md5_hash_object() -> TestResult {
        let secret = ["planted", "password", "20"].join("-");
        let (handle, client) = spawned(Profile::default(), FaultInjection::default()).await?;
        drop(
            client
                .parse(&format!("user operator password plain {secret}"))
                .await?,
        );
        let users = configured(&client, "user").await?;
        handle.shutdown().await?;

        let hash = users
            .pointer("/operator/password/md5/hash")
            .and_then(Value::as_str)
            .ok_or("an md5 hash")?;
        assert_eq!(hash.len(), 32);
        assert!(!users.to_string().contains(&secret));
        Ok(())
    }
}
