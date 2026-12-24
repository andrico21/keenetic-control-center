//! `kcc_wifi_write` `network_add`: the values the router would refuse are refused before
//! anything is sent, a refused line leaves no network and the reply says what the router
//! holds, and a role without `Write` reaches the router with none of the new operations.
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
    use kcc_domain::wifi::{NetworkSwitch, RadioSwitch};
    use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
    use kcc_testkit::{FakeRouter, FaultInjection, Handle, RequestRecord, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// A marker that no reply or audit entry carries unless it was planted.
    fn marker(kind: &str) -> String {
        format!("planted-{kind}-{}", process::id())
    }

    /// The parser lines the router received.
    fn lines_sent(router: &Handle) -> usize {
        router
            .request_log()
            .iter()
            .flat_map(RequestRecord::commands)
            .count()
    }

    /// The arguments of an addition of `network-5` with `value` as its name and `secret`.
    fn add(value: &str, secret: &str) -> Value {
        json!({
            "host": "lab-1", "op": "network_add", "name": "network-5",
            "value": value, "secret": secret, "segment": "Bridge0", "mode": "wpa3"
        })
    }

    /// Each of the seven lines of an addition is refused in turn: the reply keeps the code of
    /// the refusal, says the network was created and removed again, and the router lists none.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_refused_line_of_an_added_network_leaves_none_and_the_reply_says_so() -> TestResult {
        let said = tr_named(Locale::En, keys::DOMAINS_WIFI_NETWORK_REMOVED, "network-5");
        for refused in [
            "mws wlan network-5",
            " ssid name",
            "wpa psk",
            " encryption wpa3",
            " bind Bridge0",
            " band all",
            "network-5 enable",
        ] {
            let router = FakeRouter::builder(Profile::default())
                .faults(FaultInjection::default().fail_parse_matching(refused, 1))
                .build()?;
            let lab = Lab::start(vec![("lab-1", router)], admin()).await?;

            let reply = lab
                .call("kcc_wifi_write", add("ssid-5", &marker("password")), false)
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
            let read = lab
                .call(
                    "kcc_wifi_read",
                    json!({"host":"lab-1","op":"networks"}),
                    false,
                )
                .await?;
            let listed = read.value()?.get("value").and_then(Value::as_array);
            assert_eq!(listed.map(Vec::len), Some(0), "{refused}: {read:?}");
            lab.stop().await?;
        }
        Ok(())
    }

    /// A password, a name or an id the router would refuse is refused as invalid with no line
    /// sent: 64 characters that are not hexadecimal, 40 two-byte characters, a 33-byte name.
    #[tokio::test]
    async fn values_the_router_would_refuse_are_refused_before_any_line_is_sent() -> TestResult {
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
        )
        .await?;
        let good = marker("password");
        for (name, secret) in [
            ("ssid-5".to_owned(), "g".repeat(64)),
            ("ssid-5".to_owned(), "\u{e9}".repeat(40)),
            ("s".repeat(33), good.clone()),
        ] {
            let reply = lab
                .call("kcc_wifi_write", add(&name, &secret), false)
                .await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{name}: {reply:?}"
            );
        }
        let slash = json!({
            "host": "lab-1", "op": "network_add", "name": "net.5",
            "value": "ssid-5", "secret": good, "segment": "Bridge0"
        });
        let reply = lab.call("kcc_wifi_write", slash, false).await?;
        assert_eq!(reply.error(), Some("validation_failed"), "{reply:?}");
        assert_eq!(lines_sent(lab.router("lab-1")?), 0);
        lab.stop().await
    }

    /// A reader sends none of the new operations.
    ///
    /// Each is `forbidden` before the router is asked anything, whatever its kind: the radio
    /// options, the standard, and every network operation including the addition and the
    /// removal.
    #[tokio::test]
    async fn a_reader_reaches_the_router_with_none_of_the_new_operations() -> TestResult {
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
        let radio = RadioSwitch::ALL.map(|switch| (switch.operation(), "WifiMaster1"));
        let network = NetworkSwitch::ALL.map(|switch| (switch.operation(), "network-1"));
        let others = [
            ("standard", "WifiMaster1"),
            ("network_ft_mdid", "network-1"),
            ("network_ft_key", "network-1"),
            ("network_add", "network-5"),
            ("network_remove", "network-1"),
        ];
        for (op, name) in radio.into_iter().chain(network).chain(others) {
            let arguments = json!({
                "host": "lab-1", "op": op, "name": name, "enabled": true, "value": "1a2b",
                "secret": marker("password"), "segment": "Bridge0", "confirm": true
            });
            let reply = lab.call("kcc_wifi_write", arguments, false).await?;
            assert_eq!(reply.error(), Some("forbidden"), "{op}: {reply:?}");
        }
        assert_eq!(lab.router("lab-1")?.request_count(), before, "no request");
        lab.stop().await
    }
}
