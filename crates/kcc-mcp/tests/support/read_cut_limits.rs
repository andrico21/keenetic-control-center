//! The edges of a cut read: over-cap objects and strings, field projection, cursor
//! refusals, and what a cut page may carry.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the paging contract"
)]
mod tests {
    use kcc_app::settings::{McpConfig, PrivacyConfig};
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Map, Value, json};

    use crate::{
        lab::{Lab, TOOLSETS, TestResult, admin},
        read_pages::{clients_router, components_router, walk},
    };

    /// Todo 30: an interfaces list and a system log over the cap keep `op` and say they
    /// were cut and how big the whole answer was.
    #[tokio::test]
    async fn an_oversized_object_or_string_says_so() -> TestResult {
        let mut config = McpConfig::default();
        config.toolsets = TOOLSETS.map(str::to_owned).to_vec();
        config.max_result_bytes = 256;
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start_with_settings(
            vec![("lab-1", fake)],
            admin(),
            (config, PrivacyConfig::default()),
        )
        .await?;
        for (tool, op) in [
            ("kcc_interfaces_read", "list"),
            ("kcc_diagnostics_read", "system_log"),
        ] {
            let reply = lab
                .call(tool, json!({"host":"lab-1","op":op}), false)
                .await?;
            let value = reply.value()?;
            assert_eq!(value.get("op"), Some(&json!(op)), "{value}");
            assert_eq!(value.get("truncated"), Some(&json!(true)), "{value}");
            let bytes = value.get("bytes").and_then(Value::as_u64).ok_or("bytes")?;
            assert!(bytes > 256, "{value}");
        }
        lab.stop().await
    }

    /// Todo 30: a cap smaller than one row leaves no row: the result says `kept: 0`,
    /// `oversized_row`, `truncated` and the whole answer's `bytes`, and offers no next
    /// position, so a walk ends there.
    #[tokio::test]
    async fn a_row_over_the_cap_is_reported_and_ends_the_walk() -> TestResult {
        let mut config = McpConfig::default();
        config.toolsets = TOOLSETS.map(str::to_owned).to_vec();
        config.max_result_bytes = 1024;
        let lab = Lab::start_with_settings(
            vec![("lab-1", components_router(5)?)],
            admin(),
            (config, PrivacyConfig::default()),
        )
        .await?;
        let reply = lab
            .call(
                "kcc_components_read",
                json!({"host":"lab-1","op":"list"}),
                false,
            )
            .await?;
        let value = reply.value()?;
        assert!(value.to_string().len() <= 1024, "{value}");
        assert_eq!(value.get("kept"), Some(&json!(0_u32)), "{value}");
        assert_eq!(value.get("total"), Some(&json!(5_u32)), "{value}");
        assert_eq!(value.get("truncated"), Some(&json!(true)), "{value}");
        assert_eq!(value.get("oversized_row"), Some(&json!(true)), "{value}");
        assert_eq!(value.get("value"), Some(&json!([])), "{value}");
        assert_eq!(value.get("next_cursor"), None, "{value}");
        let bytes = value.get("bytes").and_then(Value::as_u64).ok_or("bytes")?;
        assert!(bytes > 1024, "{value}");
        lab.stop().await
    }

    /// Todo 30: more than 64 `fields`, or an empty field name, is refused; 64 are accepted.
    #[tokio::test]
    async fn too_many_or_empty_fields_are_refused() -> TestResult {
        let lab = Lab::start(vec![("lab-1", clients_router(3, &Map::new())?)], admin()).await?;
        let named = |count: usize| {
            (0..count)
                .map(|index| format!("field-{index}"))
                .collect::<Vec<_>>()
        };
        for fields in [json!(named(65)), json!([""])] {
            let reply = lab
                .call(
                    "kcc_clients_read",
                    json!({"host":"lab-1","op":"list","fields":fields.clone()}),
                    false,
                )
                .await?;
            assert_eq!(reply.error(), Some("invalid_arguments"), "{fields}");
        }
        let accepted = lab
            .call(
                "kcc_clients_read",
                json!({"host":"lab-1","op":"list","fields":named(64)}),
                false,
            )
            .await?;
        assert_eq!(accepted.error(), None, "64 fields");
        lab.stop().await
    }

    /// Todo 30: `fields` projects the items of a read's `value`.
    #[tokio::test]
    async fn fields_project_the_items_of_value() -> TestResult {
        let lab = Lab::start(vec![("lab-1", clients_router(3, &Map::new())?)], admin()).await?;
        let reply = lab
            .call(
                "kcc_clients_read",
                json!({"host":"lab-1","op":"list","fields":["mac"]}),
                false,
            )
            .await?;
        let items = reply
            .value()?
            .get("value")
            .and_then(Value::as_array)
            .ok_or("items")?;
        assert_eq!(items.len(), 3);
        for item in items {
            let keys: Vec<_> = item.as_object().ok_or("object")?.keys().collect();
            assert_eq!(keys, ["mac"]);
        }
        lab.stop().await
    }

    /// Todo 30: a cursor that is not a decimal offset is refused without echoing it, and so
    /// is a call that names both `cursor` and `offset`.
    #[tokio::test]
    async fn an_invalid_cursor_is_refused() -> TestResult {
        let lab = Lab::start(vec![("lab-1", clients_router(3, &Map::new())?)], admin()).await?;
        let calls = ["planted-cursor", "-1", "1e3", ""]
            .into_iter()
            .flat_map(|cursor| {
                [
                    (
                        "kcc_clients_read",
                        json!({"host":"lab-1","op":"list","cursor":cursor}),
                    ),
                    (
                        "kcc_nat_read",
                        json!({"host":"lab-1","op":"sessions","cursor":cursor}),
                    ),
                ]
            });
        for (tool, arguments) in calls {
            let reply = lab.call(tool, arguments, false).await?;
            assert_eq!(reply.error(), Some("invalid_arguments"), "{tool}");
            let text = reply.failure().ok_or("failure")?.to_string();
            assert!(!text.contains("planted"), "{text}");
        }
        let both = lab
            .call(
                "kcc_nat_read",
                json!({"host":"lab-1","op":"sessions","cursor":"0","offset":0_u32}),
                false,
            )
            .await?;
        assert_eq!(both.error(), Some("invalid_arguments"), "cursor and offset");
        lab.stop().await
    }

    /// Todo 30: paging 246 clients with a planted secret never shows the secret, and with
    /// client pseudonyms on never shows a raw MAC.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn cut_pages_carry_no_secret_and_no_raw_mac() -> TestResult {
        let mut extra = Map::new();
        drop(extra.insert("password".to_owned(), json!("planted-secret-30")));
        drop(extra.insert("psk".to_owned(), json!("planted-psk-30")));
        for redact in [false, true] {
            let mut privacy = PrivacyConfig::default();
            privacy.redact_clients_in_mcp = redact;
            let lab = Lab::start_with_privacy(
                vec![("lab-1", clients_router(246, &extra)?)],
                admin(),
                true,
                privacy,
            )
            .await?;
            let arguments = json!({"host":"lab-1","op":"list"});
            let pages = walk(&lab, "kcc_clients_read", &arguments, "cursor").await?;
            assert!(pages.len() > 1, "{} pages", pages.len());
            for page in &pages {
                let text = page.to_string();
                assert!(!text.contains("planted-"), "a secret leaked");
                assert_eq!(text.contains("02:00:00:00:"), !redact, "raw MAC");
            }
            lab.stop().await?;
        }
        Ok(())
    }
}
