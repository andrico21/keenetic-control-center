//! The fake router's `show log`: the one-shot answer (`once: true`) and the stream.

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
        OutboundPolicy, RciClient, RciClientOptions, RciPath, RouterUrl, auth::Credentials,
    };
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FaultInjection,
        model::{Model, Profile},
    };
    use secrecy::SecretString;
    use serde_json::{Value, json};

    use crate::support::{TestResult, json, spawned};

    /// The committed real-shape fixture of the captured one-shot log answer.
    const REAL_LOG: &str = include_str!("../fixtures/KN-1811/real-5.1.10/show-log.json");

    /// The `show log` resource.
    fn log_path() -> TestResult<RciPath> {
        Ok(RciPath::from_segments(["show", "log"])?)
    }

    /// Todo 21: the default `show log` answers of every profile, pinned raw.
    ///
    /// With `once: true` the captured record shape of the real-shape fixture; without
    /// `once` (the router's default is `false`) the continued stream's first chunk.
    #[tokio::test]
    async fn default_show_log_answers_are_the_captured_shapes_on_every_profile() -> TestResult {
        let fixture: Value = serde_json::from_str(REAL_LOG)?;
        let path = log_path()?;
        let mut checked = 0_usize;
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let profile = Profile::new(model, *firmware)?;
                let (handle, client) = spawned(profile, FaultInjection::default()).await?;
                let once = json(
                    client
                        .post(&path, &json!({"once": true, "max-lines": 200_u32}))
                        .await?,
                )?;
                let stream = json(client.post(&path, &json!({"max-lines": 200_u32})).await?)?;
                handle.shutdown().await?;

                assert_eq!(once, fixture, "{profile:?} once");
                assert_eq!(
                    stream,
                    json!({"continued": true, "log": {}}),
                    "{profile:?} without once"
                );
                checked = checked.saturating_add(1);
            }
        }
        assert_eq!(checked, 7, "every simulator profile");
        Ok(())
    }

    /// Todo 21: in replay mode a `once: true` read answers the verbatim `log` fixture.
    ///
    /// That is the captured `show-log` item, even when `show/log` also replays a continued
    /// stream, which still answers a read without `once`.
    #[tokio::test]
    async fn a_replayed_once_read_answers_the_log_fixture_not_the_stream() -> TestResult {
        let fixture: Value = serde_json::from_str(REAL_LOG)?;
        let chunk = json!({"continued": true, "log": {}});
        let router = FakeRouter::builder(Profile::default())
            .replayed()
            .show_fixture("log", fixture.clone())
            .continued_fixture("show/log", vec![chunk.clone()])
            .build()?;
        let (address, handle) = router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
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
        let path = log_path()?;
        let once = json(
            client
                .post(&path, &json!({"once": true, "max-lines": 50_u32}))
                .await?,
        )?;
        let stream = json(client.post(&path, &json!({"max-lines": 20_u32})).await?)?;
        handle.shutdown().await?;

        assert_eq!(once, fixture, "the one-shot item");
        assert_eq!(stream, chunk, "the stream item");
        Ok(())
    }
}
