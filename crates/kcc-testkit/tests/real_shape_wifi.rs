//! The fake router's radios keep their country code where a 5.1.10 router does: in
//! `show rc interface` as `country-code.code`, never in `show interface`.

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
    use serde_json::{Map, Value, json};

    use crate::support::{TestResult, json, spawned};

    /// The radios of every profile.
    const RADIOS: [&str; 2] = ["WifiMaster0", "WifiMaster1"];

    /// The raw `show rc interface` node and the raw `show interface` answer.
    async fn answers(client: &RciClient) -> TestResult<(Value, Value)> {
        let configured = client
            .show_rc(json!({"interface": {}}))
            .await?
            .configuration_tree()
            .get("interface")
            .cloned()
            .ok_or("show rc has no interface")?;
        let path = RciPath::from_segments(["show", "interface"])?;
        Ok((configured, json(client.show(&path, &()).await?)?))
    }

    /// Todo 23 D23r-2: every profile keeps a radio's country code in the configuration only.
    ///
    /// On every model and firmware line each radio's `show rc interface` entry holds
    /// `country-code` as `{"code": <text>}` and its `show interface` entry has no
    /// `country-code`, also after a `country-code` line is configured.
    #[tokio::test]
    async fn radios_keep_the_country_code_in_the_configuration_only() -> TestResult {
        let mut checked = 0_usize;
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let profile = Profile::new(model, *firmware)?;
                let (handle, client) = spawned(profile, FaultInjection::default()).await?;
                let (fresh, fresh_shown) = answers(&client).await?;
                for radio in RADIOS {
                    let code = fresh.pointer(&format!("/{radio}/country-code"));
                    assert_eq!(
                        code.and_then(Value::as_object).map(Map::len),
                        Some(1),
                        "{profile:?} {radio}: {code:?}"
                    );
                    assert!(
                        code.and_then(|found| found.get("code"))
                            .is_some_and(Value::is_string),
                        "{profile:?} {radio}: {code:?}"
                    );
                }
                drop(
                    client
                        .parse("interface WifiMaster1 country-code XX")
                        .await?,
                );
                let (changed, changed_shown) = answers(&client).await?;
                handle.shutdown().await?;

                assert_eq!(
                    changed.pointer("/WifiMaster1/country-code"),
                    Some(&json!({"code": "XX"})),
                    "{profile:?}"
                );
                for (radio, shown) in RADIOS
                    .iter()
                    .flat_map(|radio| [(radio, &fresh_shown), (radio, &changed_shown)])
                {
                    assert!(
                        shown.pointer(&format!("/{radio}/type")).is_some(),
                        "{profile:?} {radio} is shown"
                    );
                    assert_eq!(
                        shown.pointer(&format!("/{radio}/country-code")),
                        None,
                        "{profile:?} {radio}"
                    );
                }
                checked = checked.saturating_add(1);
            }
        }
        assert!(checked >= Model::ALL.len(), "{checked}");
        Ok(())
    }
}
