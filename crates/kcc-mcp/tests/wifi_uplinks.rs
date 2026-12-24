//! `kcc_wifi_read` `uplinks` and `uplink_wps` and `kcc_wifi_write` `uplink_connect`,
//! `uplink_forget` and `uplink_wps`: the values the planner refuses are refused before anything
//! is sent, a refused line leaves no half-made station and the reply says what the router holds,
//! a forget takes only a station the router lists under exactly that name, no reply holds the
//! password, and a reader reaches the router with none of the writes.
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
mod tests {
    use std::process;

    use kcc_app::permissions::{Permission, Role};
    use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
    use kcc_testkit::{FakeRouter, FaultInjection, Handle, RequestRecord, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The station every test connects.
    const STATION: &str = "WifiMaster0/WifiStation0";

    /// A password no reply carries unless it leaked.
    fn password() -> String {
        format!("planted-password-{}", process::id())
    }

    /// The parser lines the router received.
    fn lines_sent(router: &Handle) -> usize {
        router
            .request_log()
            .iter()
            .flat_map(RequestRecord::commands)
            .count()
    }

    /// The arguments of the connection of `STATION` to `ssid-5`.
    fn connect(secret: &str) -> Value {
        json!({
            "host": "lab-1", "op": "uplink_connect", "name": STATION, "value": "ssid-5",
            "secret": secret, "provider": "provider-5", "confirm": true
        })
    }

    /// The stations the router lists, as the read answers them.
    async fn listed(lab: &Lab) -> TestResult<Vec<Value>> {
        let read = lab
            .call(
                "kcc_wifi_read",
                json!({"host": "lab-1", "op": "uplinks"}),
                false,
            )
            .await?;
        Ok(read
            .value()?
            .get("value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    /// Whether the listed station is configured.
    fn configured(rows: &[Value]) -> bool {
        rows.iter().any(|row| {
            row.get("id").and_then(Value::as_str) == Some(STATION)
                && row.get("ssid").and_then(Value::as_str).is_some()
        })
    }

    /// A station is connected, listed, started on WPS and forgotten; the password is in no reply.
    #[tokio::test]
    async fn a_station_is_connected_listed_and_forgotten_without_its_password() -> TestResult {
        let secret = password();
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
        )
        .await?;

        let added = lab.call("kcc_wifi_write", connect(&secret), false).await?;
        assert_eq!(added.error(), None, "{added:?}");
        let rows = listed(&lab).await?;
        let status = lab
            .call(
                "kcc_wifi_read",
                json!({"host": "lab-1", "op": "uplink_wps", "name": STATION}),
                false,
            )
            .await?;
        let wps = lab
            .call(
                "kcc_wifi_write",
                json!({"host": "lab-1", "op": "uplink_wps", "name": STATION, "confirm": true}),
                false,
            )
            .await?;
        let forgotten = lab
            .call(
                "kcc_wifi_write",
                json!({"host": "lab-1", "op": "uplink_forget", "name": STATION, "confirm": true}),
                false,
            )
            .await?;
        let left = listed(&lab).await?;
        for text in [
            format!("{added:?}"),
            format!("{rows:?}"),
            format!("{status:?}"),
            format!("{wps:?}"),
            format!("{forgotten:?}"),
        ] {
            assert!(!text.contains(&secret), "{text}");
        }
        assert!(configured(&rows), "{rows:?}");
        assert_eq!(
            (status.error(), wps.error(), forgotten.error()),
            (None, None, None)
        );
        assert!(!configured(&left), "{left:?}");
        lab.stop().await
    }

    /// Each way a connection can fail has its message in the reply.
    ///
    /// The reply keeps an error code, and a router that could be read holds no connection except
    /// where the message says it stays.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn every_outcome_of_a_failed_connection_is_in_the_reply() -> TestResult {
        let refuse = |lines: &[&str]| {
            lines
                .iter()
                .fold(FaultInjection::default(), |faults, line| {
                    faults.fail_parse_matching(*line, 1)
                })
        };
        for (faults, key, left) in [
            (
                refuse(&[" authentication wpa-psk"]),
                keys::DOMAINS_UPLINK_REMOVED,
                false,
            ),
            (
                refuse(&[
                    " ssid",
                    " encryption wpa2",
                    " authentication wpa-psk",
                    " description",
                ]),
                keys::DOMAINS_UPLINK_NOT_MADE,
                false,
            ),
            (
                refuse(&[" authentication wpa-psk", "no interface"]),
                keys::DOMAINS_UPLINK_NOT_REMOVED,
                true,
            ),
            (
                refuse(&["WifiStation0 up", "no interface"]),
                keys::DOMAINS_UPLINK_NOT_REMOVED_UP,
                true,
            ),
        ] {
            let said = tr_named(Locale::En, key, STATION);
            let router = FakeRouter::builder(Profile::default())
                .faults(faults)
                .build()?;
            let lab = Lab::start(vec![("lab-1", router)], admin()).await?;

            let reply = lab
                .call("kcc_wifi_write", connect(&password()), false)
                .await?;

            assert!(reply.error().is_some(), "{said}: {reply:?}");
            let failure = reply.failure().ok_or("a failure")?;
            assert_eq!(
                failure.get("message").and_then(Value::as_str),
                Some(said.as_str()),
                "{failure}"
            );
            assert_eq!(configured(&listed(&lab).await?), left, "{said}");
            lab.stop().await?;
        }
        Ok(())
    }

    /// Each line of a connection is refused in turn: the reply keeps the code of the refusal,
    /// says the connection was made and cleared again, and the station holds none.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_refused_line_of_a_connection_leaves_none_and_the_reply_says_so() -> TestResult {
        let said = tr_named(Locale::En, keys::DOMAINS_UPLINK_REMOVED, STATION);
        for refused in [
            " ssid",
            " encryption wpa2",
            " authentication wpa-psk",
            "WifiStation0 up",
        ] {
            let router = FakeRouter::builder(Profile::default())
                .faults(FaultInjection::default().fail_parse_matching(refused, 1))
                .build()?;
            let lab = Lab::start(vec![("lab-1", router)], admin()).await?;

            let reply = lab
                .call("kcc_wifi_write", connect(&password()), false)
                .await?;

            assert_eq!(
                reply.error(),
                Some("router_rejected"),
                "{refused}: {reply:?}"
            );
            let failure = reply.failure().ok_or("a failure")?;
            assert_eq!(
                failure.get("message").and_then(Value::as_str),
                Some(said.as_str()),
                "{refused}: {failure}"
            );
            assert!(!configured(&listed(&lab).await?), "{refused}");
            lab.stop().await?;
        }
        Ok(())
    }

    /// A security, a name, a password or a station the planner refuses is refused with no line
    /// sent.
    #[tokio::test]
    async fn values_the_planner_refuses_are_refused_before_any_line_is_sent() -> TestResult {
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
        )
        .await?;
        let good = password();
        for arguments in [
            json!({"host": "lab-1", "op": "uplink_connect", "name": STATION, "value": "ssid-5", "secret": "short", "confirm": true}),
            json!({"host": "lab-1", "op": "uplink_connect", "name": STATION, "value": "ssid-5", "confirm": true}),
            json!({"host": "lab-1", "op": "uplink_connect", "name": STATION, "value": "ssid-5", "mode": "open", "secret": good, "confirm": true}),
            json!({"host": "lab-1", "op": "uplink_connect", "name": STATION, "value": "ssid-5", "mode": "wep", "secret": good, "confirm": true}),
            json!({"host": "lab-1", "op": "uplink_connect", "name": "wifimaster0/wifistation0", "value": "ssid-5", "secret": good, "confirm": true}),
            json!({"host": "lab-1", "op": "uplink_connect", "name": STATION, "value": "", "secret": good, "confirm": true}),
        ] {
            let reply = lab.call("kcc_wifi_write", arguments.clone(), false).await?;
            assert!(reply.error().is_some(), "{arguments}: {reply:?}");
        }
        assert_eq!(lines_sent(lab.router("lab-1")?), 0);
        lab.stop().await
    }

    /// A forget and a WPS exchange name a station exactly as the router lists it: another
    /// spelling is refused and sends nothing.
    #[tokio::test]
    async fn a_forget_names_the_station_exactly_as_the_router_lists_it() -> TestResult {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
        assert!(
            lab.router("lab-1")?
                .configure(&format!("interface {STATION} ssid ssid-5"))
        );
        let before = lines_sent(lab.router("lab-1")?);
        for name in [
            "wifimaster0/wifistation0",
            "WifiMaster0/WifiStation9",
            "WifiStation0",
        ] {
            for op in ["uplink_forget", "uplink_wps"] {
                let reply = lab
                    .call(
                        "kcc_wifi_write",
                        json!({"host": "lab-1", "op": op, "name": name, "confirm": true}),
                        false,
                    )
                    .await?;
                assert!(reply.error().is_some(), "{name} {op}: {reply:?}");
            }
        }
        assert_eq!(lines_sent(lab.router("lab-1")?), before);
        assert!(configured(&listed(&lab).await?));
        lab.stop().await
    }

    /// A reader sends none of the uplink writes.
    #[tokio::test]
    async fn a_reader_reaches_the_router_with_none_of_the_uplink_writes() -> TestResult {
        let reader = Role::new(
            "reader".to_owned(),
            vec![Permission::Read],
            vec!["*".to_owned()],
        );
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            reader,
        )
        .await?;
        let before = lab.router("lab-1")?.request_count();
        for op in ["uplink_connect", "uplink_forget", "uplink_wps"] {
            let arguments = json!({
                "host": "lab-1", "op": op, "name": STATION, "value": "ssid-5",
                "secret": password(), "confirm": true
            });
            let reply = lab.call("kcc_wifi_write", arguments, false).await?;
            assert_eq!(reply.error(), Some("forbidden"), "{op}: {reply:?}");
        }
        assert_eq!(lab.router("lab-1")?.request_count(), before, "no request");
        lab.stop().await
    }
}
