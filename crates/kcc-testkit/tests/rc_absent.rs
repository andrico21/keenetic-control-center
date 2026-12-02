//! `show rc` requests for top-level nodes the running configuration lacks, as KN-1811
//! 5.1.10 answers them: two or more sub-keys under such a node fail the whole request with
//! HTTP 500 and an empty body, and the whole node (or one path below it) answers the node
//! with the router's "not found" status.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter,
        model::{Model, Profile},
        ndw2,
    };
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    /// The real-shape answers of the VPN server nodes the captured router lacks.
    const REFUSED: [(&str, &str); 4] = [
        (
            "vpn-server",
            include_str!("../fixtures/KN-1811/real-5.1.10/show-rc-vpn-server.json"),
        ),
        (
            "oc-server",
            include_str!("../fixtures/KN-1811/real-5.1.10/show-rc-oc-server.json"),
        ),
        (
            "wireguard-server",
            include_str!("../fixtures/KN-1811/real-5.1.10/show-rc-wireguard-server.json"),
        ),
        (
            "crypto",
            include_str!("../fixtures/KN-1811/real-5.1.10/show-rc-crypto.json"),
        ),
    ];

    /// The real-shape SSTP server node.
    const SSTP: &str = include_str!("../fixtures/KN-1811/real-5.1.10/show-rc-sstp-server.json");

    /// Sends `body` to `uri` with `cookie`; the status and the raw body text.
    async fn request(
        app: &Router,
        (method, uri): (Method, &str),
        cookie: Option<&str>,
        body: Body,
    ) -> TestResult<(StatusCode, String)> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(value) = cookie {
            builder = builder.header(header::COOKIE, value);
        }
        let response = app.clone().oneshot(builder.body(body)?).await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await?;
        Ok((status, String::from_utf8(bytes.to_vec())?))
    }

    /// Signs in to `fake` and returns its app and session cookie.
    async fn signed_in(fake: &FakeRouter) -> TestResult<(Router, String)> {
        let app = fake.router();
        let (cookie, challenge) = {
            let response = app
                .clone()
                .oneshot(Request::get("/auth").body(Body::empty())?)
                .await?;
            let header_text = |name: &str| {
                response
                    .headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            };
            let cookie = header_text("set-cookie")
                .split(';')
                .next()
                .unwrap_or_default()
                .to_owned();
            (cookie, header_text("x-ndm-challenge"))
        };
        let password = ndw2::response(DEFAULT_LOGIN, fake.realm(), DEFAULT_PASSWORD, &challenge);
        let body = json!({"login": DEFAULT_LOGIN, "password": password}).to_string();
        let (status, _) = request(
            &app,
            (Method::POST, "/auth"),
            Some(&cookie),
            Body::from(body),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        Ok((app, cookie))
    }

    /// Posts `body` to `/rci/`: the status and the raw answer text.
    async fn root(app: &Router, cookie: &str, body: &Value) -> TestResult<(StatusCode, String)> {
        request(
            app,
            (Method::POST, "/rci/"),
            Some(cookie),
            Body::from(body.to_string()),
        )
        .await
    }

    /// The JSON answer to a root POST that must succeed.
    async fn answer(app: &Router, cookie: &str, body: &Value) -> TestResult<Value> {
        let (status, text) = root(app, cookie, body).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        Ok(serde_json::from_str(&text)?)
    }

    /// The `show rc` request of one top-level `node` with `below` under it.
    fn shown(node: &str, below: &Value) -> Value {
        json!({"show": {"rc": {node: below}}})
    }

    /// Todo 22: two or more sub-keys under an absent node fail the request with HTTP 500.
    ///
    /// The body is empty, alone or as an item of a batch; the same request under a present
    /// node is answered.
    #[tokio::test]
    async fn two_sub_keys_under_an_absent_node_answer_http_500_with_an_empty_body() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let (app, cookie) = signed_in(&fake).await?;
        let split = shown("vpn-server", &json!({"interface": {}, "pool-range": {}}));

        let alone = root(&app, &cookie, &split).await?;
        let batched = root(&app, &cookie, &json!([shown("service", &json!({})), split])).await?;
        let present = answer(
            &app,
            &cookie,
            &shown("ip", &json!({"host": {}, "name-server": {}})),
        )
        .await?;

        assert_eq!(alone, (StatusCode::INTERNAL_SERVER_ERROR, String::new()));
        assert_eq!(batched, (StatusCode::INTERNAL_SERVER_ERROR, String::new()));
        assert!(
            present.pointer("/show/rc/ip").is_some_and(Value::is_object),
            "{present}"
        );
        Ok(())
    }

    /// Todo 22: an absent node asked whole, or along one path, answers "not found".
    ///
    /// The answer is the router's status exactly as the real-shape fixtures hold it.
    #[tokio::test]
    async fn an_absent_node_asked_whole_or_along_one_path_answers_not_found() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let (app, cookie) = signed_in(&fake).await?;
        for (node, fixture) in REFUSED {
            let expected: Value = serde_json::from_str(fixture)?;
            let whole = answer(&app, &cookie, &shown(node, &json!({}))).await?;
            let path = answer(&app, &cookie, &shown(node, &json!({"map": {}}))).await?;

            assert_eq!(whole, json!({"show": {"rc": expected}}), "{node}");
            assert_eq!(path, json!({"show": {"rc": expected}}), "{node} path");
        }
        Ok(())
    }

    /// Todo 22: the raw default VPN server answers of every model and firmware line.
    ///
    /// Each VPN server node is absent (the not-found status), while `service` is answered;
    /// once the SSTP server is configured its node carries the captured members.
    #[tokio::test]
    async fn every_profile_answers_the_vpn_server_nodes_in_the_captured_shape() -> TestResult {
        let sstp: Value = serde_json::from_str(SSTP)?;
        let captured_config: Vec<&String> = sstp
            .pointer("/sstp-server/config")
            .and_then(Value::as_object)
            .ok_or("captured config")?
            .keys()
            .collect();
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let fake = FakeRouter::builder(Profile::new(model, *firmware)?).build()?;
                let (app, cookie) = signed_in(&fake).await?;
                let label = format!("{model:?} {firmware:?}");
                let mut nodes: Vec<(&str, Value)> = REFUSED
                    .iter()
                    .map(|(node, fixture)| Ok((*node, serde_json::from_str(fixture)?)))
                    .collect::<Result<_, serde_json::Error>>()?;
                nodes.push((
                    "sstp-server",
                    json!({"sstp-server": {"status": [{"status": "error", "code": "1179781",
                        "ident": "Core::Configurator", "message": "not found: sstp-server"}]}}),
                ));
                for (node, expected) in nodes {
                    let whole = answer(&app, &cookie, &shown(node, &json!({}))).await?;
                    assert_eq!(whole, json!({"show": {"rc": expected}}), "{label} {node}");
                }
                let services = answer(&app, &cookie, &shown("service", &json!({}))).await?;
                assert!(
                    services.pointer("/show/rc/service").is_some(),
                    "{label} {services}"
                );

                for line in [
                    "sstp-server interface Bridge0",
                    "sstp-server pool-range 192.0.2.100 10",
                ] {
                    drop(answer(&app, &cookie, &json!({"parse": line})).await?);
                }
                let configured = answer(&app, &cookie, &shown("sstp-server", &json!({}))).await?;
                let node = configured
                    .pointer("/show/rc/sstp-server")
                    .and_then(Value::as_object)
                    .ok_or_else(|| format!("{label}: {configured}"))?;
                let mut members: Vec<&String> = node.keys().collect();
                members.sort_unstable();
                assert_eq!(
                    members,
                    ["config", "interface", "lcp", "pool-range"],
                    "{label}"
                );
                let config: Vec<&String> = node
                    .get("config")
                    .and_then(Value::as_object)
                    .ok_or("config object")?
                    .keys()
                    .collect();
                assert_eq!(config, captured_config, "{label}");
                assert_eq!(
                    node.get("config")
                        .and_then(|settings| settings.get("pool-size")),
                    Some(&json!("10")),
                    "{label}"
                );
                assert_eq!(
                    node.get("config")
                        .and_then(|settings| settings.get("users")),
                    Some(&json!({})),
                    "{label}"
                );
                assert_eq!(
                    node.get("lcp"),
                    Some(&json!({"echo": {"count": 3_u8, "interval": 30_u8}})),
                    "{label}"
                );
            }
        }
        Ok(())
    }

    /// Todo 22: a replayed root captured as the router's error status answers that status.
    ///
    /// Whole or along one path it answers the status, two sub-keys under it fail with HTTP
    /// 500, and a root the replay has no answer for stays absent.
    #[tokio::test]
    async fn a_replayed_refused_root_answers_its_status() -> TestResult {
        let (_, fixture) = REFUSED.first().ok_or("a refused fixture")?;
        let expected: Value = serde_json::from_str(fixture)?;
        let status = expected.get("vpn-server").cloned().ok_or("status")?;
        let fake = FakeRouter::builder(Profile::default())
            .rc_fixture("/vpn-server", status)
            .rc_fixture("/service", json!({"sstp-server": true}))
            .replayed()
            .build()?;
        let (app, cookie) = signed_in(&fake).await?;

        let whole = answer(&app, &cookie, &shown("vpn-server", &json!({}))).await?;
        let path = answer(
            &app,
            &cookie,
            &shown("vpn-server", &json!({"interface": {}})),
        )
        .await?;
        let split = root(
            &app,
            &cookie,
            &shown("vpn-server", &json!({"interface": {}, "mtu": {}})),
        )
        .await?;
        let uncaptured = answer(&app, &cookie, &shown("oc-server", &json!({}))).await?;
        let service = answer(&app, &cookie, &shown("service", &json!({}))).await?;

        assert_eq!(whole, json!({"show": {"rc": expected}}));
        assert_eq!(path, json!({"show": {"rc": expected}}));
        assert_eq!(split, (StatusCode::INTERNAL_SERVER_ERROR, String::new()));
        assert_eq!(uncaptured, json!({"show": {"rc": {}}}));
        assert_eq!(
            service,
            json!({"show": {"rc": {"service": {"sstp-server": true}}}})
        );
        Ok(())
    }

    /// Todo 31: a whole-tree `show rc` of a replayed router carries no node the router refuses.
    ///
    /// The router answers the "not found" status to a request that names the missing root;
    /// a request for the whole tree lists the nodes the configuration has and omits the others,
    /// so a read-back of one setting (a whole-tree read) is not failed by a node nobody asked for.
    #[tokio::test]
    async fn a_whole_tree_read_of_a_replay_omits_the_refused_roots() -> TestResult {
        let (_, fixture) = REFUSED.first().ok_or("a refused fixture")?;
        let expected: Value = serde_json::from_str(fixture)?;
        let status = expected.get("vpn-server").cloned().ok_or("status")?;
        let fake = FakeRouter::builder(Profile::default())
            .rc_fixture("/vpn-server", status)
            .rc_fixture("/service", json!({"sstp-server": true}))
            .replayed()
            .build()?;
        let (app, cookie) = signed_in(&fake).await?;

        let tree = answer(&app, &cookie, &json!({"show": {"rc": {}}})).await?;
        let named = answer(&app, &cookie, &shown("vpn-server", &json!({}))).await?;

        assert_eq!(
            tree,
            json!({"show": {"rc": {"service": {"sstp-server": true}}}})
        );
        assert_eq!(named, json!({"show": {"rc": expected}}));
        Ok(())
    }
}
