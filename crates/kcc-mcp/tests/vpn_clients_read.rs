//! The VPN clients read tool over a real session on the answers a real router gives.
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
    use kcc_app::{
        permissions::{Permission, Role},
        settings::PrivacyConfig,
    };
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult};

    /// The real-shape `show interface` fixture.
    const INTERFACES: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

    /// The real-shape `show rc interface` fixture.
    const RC_INTERFACES: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

    /// A key-like value built at run time from `seed`: Base64 characters, a `+` and a `/`
    /// that a URL would carry percent-encoded, and the `=` padding.
    fn keylike(seed: &str) -> String {
        format!("{}=", seed.repeat(10))
    }

    /// The `peers` of the connection `id` in the reply of `kcc_vpn_clients_read`, keyed by
    /// their whole public keys.
    fn peers<'reply>(
        value: &'reply Value,
        id: &str,
    ) -> TestResult<&'reply serde_json::Map<String, Value>> {
        value
            .as_array()
            .into_iter()
            .flatten()
            .find(|client| client.get("id") == Some(&json!(id)))
            .and_then(|client| client.pointer("/wireguard/peers"))
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{id} lists its peers keyed by their keys: {value}").into())
    }

    /// Todo 32 and todo 37: `kcc_vpn_clients_read` lists the WireGuard peers of the real
    /// answers.
    ///
    /// Each peer is keyed by its whole public key and has its comment, state, endpoint,
    /// allowed addresses and counters, and a private or preshared key value planted in both
    /// answers reaches no part of the reply of a role without `RevealSecrets` (the role that
    /// holds it gets the keys, see `vpn_reveal`).
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_read_lists_the_real_peers_and_returns_no_planted_key() -> TestResult {
        let secret = ["PLANTED", "WG", "MCP"].join("-");
        let mut shown: Value = serde_json::from_str(INTERFACES)?;
        let whole: Value = serde_json::from_str(RC_INTERFACES)?;
        let mut configured = whole.get("interface").cloned().ok_or("no interface node")?;
        for answer in [&mut shown, &mut configured] {
            if let Some(members) = answer
                .pointer_mut("/Wireguard0/wireguard")
                .and_then(Value::as_object_mut)
            {
                drop(members.insert("private-key".to_owned(), json!(secret)));
            }
        }
        if let Some(peer) = configured
            .pointer_mut("/Wireguard0/wireguard/peer/0")
            .and_then(Value::as_object_mut)
        {
            drop(peer.insert("preshared-key".to_owned(), json!(secret)));
        }
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("interface", shown)
            .rc_fixture("/interface", configured)
            .build()?;
        let reader = Role::new(
            "reader".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let lab = Lab::start(vec![("lab-1", fake)], reader).await?;

        let reply = lab
            .call(
                "kcc_vpn_clients_read",
                json!({"host": "lab-1", "op": "interfaces"}),
                false,
            )
            .await?;
        let value = reply.value()?.get("value").cloned().ok_or("a value")?;
        lab.stop().await?;

        let listed = peers(&value, "Wireguard0")?;
        assert_eq!(listed.keys().collect::<Vec<_>>(), ["peer-key-1"]);
        let peer = listed.values().next().ok_or("its peer listed")?;
        for (pointer, expected) in [
            ("/public-key", json!("peer-key-1")),
            ("/comment", json!("peer-1")),
            ("/enabled", json!(true)),
            ("/endpoint", json!(["198.51.100.11:51820"])),
            ("/allow-ips/0", json!("192.0.2.0")),
            ("/keepalive-interval", json!(["25"])),
            ("/last-handshake", json!(42_u8)),
            ("/rxbytes", json!(2048_u16)),
        ] {
            assert_eq!(peer.pointer(pointer), Some(&expected), "{pointer}: {peer}");
        }
        assert!(
            !format!("{reply:?}").contains(&secret),
            "the reply carries the secret"
        );
        Ok(())
    }

    /// Todo 32 and todo 37: a role without `RevealSecrets` is returned the WireGuard public
    /// keys whole.
    ///
    /// Key-like values planted as the public key of a peer (`public-key` in the status,
    /// `key` in the configuration) and of the router in both answers are in the reply, as
    /// the `public-key` members and as the name of the peer, with `redact_clients_in_mcp` on
    /// and off; they are not fingerprints.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn public_keys_are_returned_whole_to_a_role_without_reveal_secrets() -> TestResult {
        let (peer_key, router_key) = (keylike("+/v7"), keylike("+vr6"));
        for redact in [false, true] {
            let mut shown: Value = serde_json::from_str(INTERFACES)?;
            let whole: Value = serde_json::from_str(RC_INTERFACES)?;
            let mut configured = whole.get("interface").cloned().ok_or("no interface node")?;
            for answer in [&mut shown, &mut configured] {
                if let Some(members) = answer
                    .pointer_mut("/Wireguard0/wireguard")
                    .and_then(Value::as_object_mut)
                {
                    drop(members.insert("public-key".to_owned(), json!(router_key)));
                }
            }
            for (answer, member) in [(&mut shown, "public-key"), (&mut configured, "key")] {
                if let Some(peer) = answer
                    .pointer_mut("/Wireguard0/wireguard/peer/0")
                    .and_then(Value::as_object_mut)
                {
                    drop(peer.insert(member.to_owned(), json!(peer_key)));
                }
            }
            let fake = FakeRouter::builder(Profile::default())
                .show_fixture("interface", shown)
                .rc_fixture("/interface", configured)
                .build()?;
            let role = Role::new(
                "reader".to_owned(),
                [Permission::Read],
                vec!["*".to_owned()],
            );
            let mut privacy = PrivacyConfig::default();
            privacy.redact_clients_in_mcp = redact;
            let lab = Lab::start_with_privacy(vec![("lab-1", fake)], role, true, privacy).await?;

            let reply = lab
                .call(
                    "kcc_vpn_clients_read",
                    json!({"host": "lab-1", "op": "interfaces"}),
                    false,
                )
                .await?;
            let value = reply.value()?.get("value").cloned().ok_or("a value")?;
            lab.stop().await?;

            let peer = peers(&value, "Wireguard0")?
                .get(&peer_key)
                .ok_or("its peer, keyed by its whole key")?;
            assert_eq!(peer.get("public-key"), Some(&json!(peer_key)), "{peer}");
            let tunnel = value
                .as_array()
                .into_iter()
                .flatten()
                .find(|client| client.get("id") == Some(&json!("Wireguard0")))
                .and_then(|client| client.pointer("/wireguard/public-key"));
            assert_eq!(tunnel, Some(&json!(router_key)), "redact {redact}: {value}");
        }
        Ok(())
    }

    /// Stack review S1 and todo 37: `kcc_interfaces_read` returns the WireGuard public keys
    /// whole and no secret-named member.
    ///
    /// Key-like values planted as the public key of the router's own `wireguard` member and
    /// of its peer are in the reply of `list` and `get`, and secret values under
    /// `private-key`, `preshared-key`, `psk`, `secret`, `token` and `obfs-key` of both
    /// appear nowhere in it, with `redact_clients_in_mcp` on and off.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_interfaces_read_returns_the_public_keys_and_no_secret_named_member() -> TestResult
    {
        let (peer_key, router_key) = (keylike("+/v7"), keylike("+vr6"));
        let names = [
            "private-key",
            "preshared-key",
            "psk",
            "secret",
            "token",
            "obfs-key",
        ];
        let secrets: Vec<String> = names
            .iter()
            .map(|name| format!("PLANTED-{name}-VALUE"))
            .collect();
        for redact in [false, true] {
            let mut shown: Value = serde_json::from_str(INTERFACES)?;
            for (pointer, key) in [
                ("/Wireguard0/wireguard", &router_key),
                ("/Wireguard0/wireguard/peer/0", &peer_key),
            ] {
                let members = shown
                    .pointer_mut(pointer)
                    .and_then(Value::as_object_mut)
                    .ok_or("a holder of keys")?;
                drop(members.insert("public-key".to_owned(), json!(key)));
                for (name, secret) in names.iter().zip(&secrets) {
                    drop(members.insert((*name).to_owned(), json!(secret)));
                }
            }
            let fake = FakeRouter::builder(Profile::default())
                .show_fixture("interface", shown)
                .build()?;
            let role = Role::new(
                "reader".to_owned(),
                [Permission::Read],
                vec!["*".to_owned()],
            );
            let mut privacy = PrivacyConfig::default();
            privacy.redact_clients_in_mcp = redact;
            let lab = Lab::start_with_privacy(vec![("lab-1", fake)], role, true, privacy).await?;

            for call in [
                json!({"host": "lab-1", "op": "list"}),
                json!({"host": "lab-1", "op": "get", "name": "Wireguard0"}),
            ] {
                let reply = lab.call("kcc_interfaces_read", call.clone(), false).await?;
                let printed = format!("{reply:?}{}", reply.value()?);
                assert!(printed.contains("Wireguard0"), "{call}: {printed}");
                for value in &secrets {
                    assert!(
                        !printed.contains(value.as_str()),
                        "redact {redact}, {call}: {printed}"
                    );
                }
                for key in [&peer_key, &router_key] {
                    assert!(
                        printed.contains(key.as_str()),
                        "redact {redact}, {call}: {printed}"
                    );
                }
            }
            lab.stop().await?;
        }
        Ok(())
    }
}
