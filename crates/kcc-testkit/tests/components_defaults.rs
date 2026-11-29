//! The simulator's default `components list` and `components preview` answers in the
//! shapes a real router gives, for every model and firmware line.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{net::SocketAddr, str::FromStr as _};

    use kcc_rci::{
        OutboundPolicy, RciClient, RciClientOptions, RciError, RciPath, RouterUrl,
        auth::Credentials,
    };
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FaultInjection,
        model::{Model, Profile},
    };
    use secrecy::SecretString;
    use serde_json::{Value, json};

    use crate::support::{TestResult, json, spawned};

    /// The members of the captured final `components list` answer.
    const LIST_MEMBERS: [&str; 6] = [
        "changelog",
        "component",
        "firmware",
        "group",
        "local",
        "sandbox",
    ];

    /// Asserts the captured shape of one component keyed by name.
    ///
    /// `queued` is a boolean, the available `version` and the `group` are text,
    /// `installed` (the installed version) is text exactly when the component is
    /// installed, and the entry has no `name` member.
    fn assert_component(entry: &Value, installed: bool, label: &str) {
        assert!(
            entry.get("queued").is_some_and(Value::is_boolean),
            "{label}"
        );
        for key in ["version", "group", "size"] {
            assert!(
                entry.get(key).is_some_and(Value::is_string),
                "{label} {key}"
            );
        }
        assert_eq!(
            entry.get("installed").map(Value::is_string),
            installed.then_some(true),
            "{label}"
        );
        assert_eq!(entry.get("name"), None, "{label}");
    }

    /// Todo 19: on every model and line the components reads answer the captured shapes.
    ///
    /// `show components list` and `show components pending` are not found by `GET` and by
    /// `POST`; `components list` answers `{"continued": true}` and then, on the next `GET` in the session, the
    /// list keyed by component name; `components preview` answers only its size while
    /// nothing is staged.
    #[tokio::test]
    async fn components_answer_in_the_captured_shapes() -> TestResult {
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let profile = Profile::new(model, *firmware)?;
                let label = format!("{profile:?}");
                let (handle, client) = spawned(profile, FaultInjection::default()).await?;
                for segments in [
                    ["show", "components", "list"],
                    ["show", "components", "pending"],
                ] {
                    let path = RciPath::from_segments(segments)?;
                    let read = client.get(&path, &()).await;
                    assert!(
                        matches!(read, Err(RciError::NotFound)),
                        "{label} GET {segments:?}"
                    );
                    let posted = client.post(&path, &json!({})).await;
                    assert!(
                        matches!(posted, Err(RciError::NotFound)),
                        "{label} POST {segments:?}"
                    );
                }

                let started = client
                    .start(RciPath::from_segments(["components", "list"])?, &json!({}))
                    .await?;
                let first = json(started.next().await?)?;
                let list = json(started.next().await?)?;
                drop(started.stop().await?);
                let preview = json(
                    client
                        .post(
                            &RciPath::from_segments(["components", "preview"])?,
                            &json!({}),
                        )
                        .await?,
                )?;

                assert_eq!(first, json!({"continued": true}), "{label}");
                let members: Vec<&str> = list
                    .as_object()
                    .map_or_default(|fields| fields.keys().map(String::as_str).collect());
                assert_eq!(members, LIST_MEMBERS, "{label}");
                let listed = list
                    .get("component")
                    .and_then(Value::as_object)
                    .ok_or("components keyed by name")?;
                assert!(!listed.is_empty(), "{label}");
                for (name, entry) in listed {
                    assert_component(entry, name != "opkg" && name != "ext", &label);
                }
                assert!(listed.contains_key("opkg"), "{label}");
                assert_eq!(
                    preview.as_object().map(serde_json::Map::len),
                    Some(1),
                    "{label}"
                );
                let size = preview
                    .pointer("/preview/size")
                    .and_then(Value::as_str)
                    .ok_or("the preview size as text")?;
                assert!(size.parse::<u64>().is_ok(), "{label}");
                handle.shutdown().await?;
            }
        }
        Ok(())
    }

    /// Todo 19: with process ids on every model and line, `components list` answers the
    /// list keyed by component name at once, without a continued answer.
    #[tokio::test]
    async fn with_process_ids_the_list_answers_at_once() -> TestResult {
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let profile = Profile::new(model, *firmware)?;
                let label = format!("{profile:?}");
                let fake = FakeRouter::builder(profile).process_ids(true).build()?;
                let (address, handle) = fake.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
                let client = RciClient::connect_with(
                    RouterUrl::from_str(&format!("http://{address}"))?,
                    Credentials::new(
                        DEFAULT_LOGIN.to_owned(),
                        SecretString::from(DEFAULT_PASSWORD.to_owned()),
                    ),
                    RciClientOptions::default()
                        .with_outbound(OutboundPolicy::default().with_loopback(true)),
                )
                .await?;

                let list = json(
                    client
                        .post(&RciPath::from_segments(["components", "list"])?, &json!({}))
                        .await?,
                )?;

                let members: Vec<&str> = list
                    .as_object()
                    .map_or_default(|fields| fields.keys().map(String::as_str).collect());
                assert_eq!(members, LIST_MEMBERS, "{label}");
                let listed = list
                    .get("component")
                    .and_then(Value::as_object)
                    .ok_or("components keyed by name")?;
                assert!(listed.contains_key("opkg"), "{label}");
                for (name, entry) in listed {
                    assert_component(entry, name != "opkg" && name != "ext", &label);
                }
                handle.shutdown().await?;
            }
        }
        Ok(())
    }

    /// Todo 19: a `components/list` show fixture is what `components list` answers after
    /// its continued answer, and `show components list` stays not found.
    #[tokio::test]
    async fn a_list_fixture_answers_the_command_only() -> TestResult {
        let listed = json!([{"name": "opkg", "installed": true}]);
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("components/list", listed.clone())
            .build()?;
        let (address, handle) = fake.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let client = RciClient::connect_with(
            RouterUrl::from_str(&format!("http://{address}"))?,
            Credentials::new(
                DEFAULT_LOGIN.to_owned(),
                SecretString::from(DEFAULT_PASSWORD.to_owned()),
            ),
            RciClientOptions::default()
                .with_outbound(OutboundPolicy::default().with_loopback(true)),
        )
        .await?;

        let shown = client
            .get(
                &RciPath::from_segments(["show", "components", "list"])?,
                &(),
            )
            .await;
        let started = client
            .start(RciPath::from_segments(["components", "list"])?, &json!({}))
            .await?;
        let first = json(started.next().await?)?;
        let list = json(started.next().await?)?;
        drop(started.stop().await?);

        assert!(matches!(shown, Err(RciError::NotFound)), "{shown:?}");
        assert_eq!(first, json!({"continued": true}));
        assert_eq!(list, listed);
        handle.shutdown().await?;
        Ok(())
    }
}
