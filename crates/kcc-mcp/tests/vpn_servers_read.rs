//! The VPN servers read tool over a real session on the answers a real router gives.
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
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The real-shape `show rc sstp-server` fixture.
    const SSTP: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-sstp-server.json");

    /// Todo 22: `kcc_vpn_servers_read` keeps every previous key and gains the new ones.
    ///
    /// New: `configured`, `lcp` and `config` per server, `wireguard_configured` and
    /// `ipsec_configured`; a secret planted in the SSTP node reaches no part of the reply.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_read_keeps_its_keys_gains_the_new_ones_and_returns_no_planted_secret() -> TestResult
    {
        let secret = ["PLANTED", "PW"].join("-");
        let mut node = serde_json::from_str::<Value>(SSTP)?
            .get("sstp-server")
            .cloned()
            .ok_or("sstp node")?;
        if let Some(range) = node
            .pointer_mut("/pool-range")
            .and_then(Value::as_object_mut)
        {
            drop(range.insert("password".to_owned(), json!(secret)));
        }
        let fake = FakeRouter::builder(Profile::default())
            .rc_fixture("/sstp-server", node)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;

        let reply = lab
            .call(
                "kcc_vpn_servers_read",
                json!({"host": "lab-1", "op": "configuration"}),
                false,
            )
            .await?;
        let value = reply.value()?.get("value").cloned().ok_or("a value")?;
        lab.stop().await?;

        for key in [
            "/vpn",
            "/sstp",
            "/openconnect",
            "/wireguard_interfaces",
            "/ipsec_virtual_ip",
            "/services",
            "/sstp/interface",
            "/sstp/pool-range",
            "/sstp/dns-servers",
            "/sstp/mtu",
            "/sstp/mru",
            "/sstp/multi-login",
        ] {
            assert!(value.pointer(key).is_some(), "{key} kept: {value}");
        }
        assert_eq!(value.pointer("/sstp/configured"), Some(&json!(true)));
        assert_eq!(
            value.pointer("/openconnect/configured"),
            Some(&json!(false))
        );
        assert_eq!(
            value.pointer("/sstp/lcp/echo/interval"),
            Some(&json!(30_u8))
        );
        assert_eq!(
            value.pointer("/sstp/config/camouflage"),
            Some(&json!(false))
        );
        assert_eq!(
            value.pointer("/sstp/config/users/4/address"),
            Some(&json!("192.0.2.105"))
        );
        assert_eq!(value.pointer("/wireguard_configured"), Some(&json!(false)));
        assert_eq!(value.pointer("/ipsec_configured"), Some(&json!(false)));
        assert!(!value.to_string().contains(&secret), "{value}");
        assert!(
            !format!("{reply:?}").contains(&secret),
            "the reply carries the secret"
        );
        Ok(())
    }
    /// Todo 22: the read lists users whose names look like secret names.
    ///
    /// Their plain members are listed and no `password` member of an entry is returned.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn users_with_secret_looking_names_are_listed() -> TestResult {
        let secret = ["PLANTED", "MEMBER"].join("-");
        let names = [
            "secretary",
            "bob-key",
            "upskill",
            "pin",
            "token",
            "key",
            "community",
        ];
        let mut node = serde_json::from_str::<Value>(SSTP)?
            .get("sstp-server")
            .cloned()
            .ok_or("sstp node")?;
        if let Some(users) = node
            .pointer_mut("/config/users")
            .and_then(Value::as_object_mut)
        {
            for name in names {
                drop(users.insert(
                    name.to_owned(),
                    json!({"access": true, "address": "198.51.100.20", "password": secret}),
                ));
            }
        }
        let fake = FakeRouter::builder(Profile::default())
            .rc_fixture("/sstp-server", node)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;

        let reply = lab
            .call(
                "kcc_vpn_servers_read",
                json!({"host": "lab-1", "op": "configuration"}),
                false,
            )
            .await?;
        let value = reply.value()?.get("value").cloned().ok_or("a value")?;
        lab.stop().await?;

        let rows = value
            .pointer("/sstp/config/users")
            .and_then(Value::as_array)
            .ok_or("users")?;
        for name in names {
            assert!(
                rows.contains(&json!({"name": name, "access": true, "address": "198.51.100.20"})),
                "{name} listed: {rows:?}"
            );
        }
        assert!(
            !format!("{reply:?}").contains(&secret),
            "the reply carries the secret"
        );
        Ok(())
    }
}
