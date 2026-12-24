//! WireGuard private and preshared keys through the MCP read tools (todo 40): returned to a
//! principal holding `RevealSecrets` on the router by `kcc_vpn_clients_read` and
//! `kcc_interfaces_read`, redacted for any other, and by no other tool.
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
    use core::hash::{BuildHasher as _, Hasher as _};
    use std::hash::RandomState;

    use kcc_app::{
        permissions::{Permission, Role},
        settings::PrivacyConfig,
    };
    use kcc_testkit::{FakeRouter, log_capture, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// The real-shape `show interface` fixture.
    const INTERFACES: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

    /// The real-shape `show rc interface` fixture.
    const RC_INTERFACES: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

    /// A WireGuard-shaped key: 43 random Base64 characters and the padding.
    fn random_key() -> String {
        const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut key: String = (0_u8..43)
            .filter_map(|round| {
                let mut hasher = RandomState::new().build_hasher();
                hasher.write_u8(round);
                let [byte, ..] = hasher.finish().to_le_bytes();
                ALPHABET.chars().nth(usize::from(byte & 0x3f))
            })
            .collect();
        key.push('=');
        key
    }

    /// The keys planted in `Wireguard0` and the one planted in `Wireguard1`.
    struct Planted {
        /// The private key of `Wireguard0`.
        private: String,
        /// The preshared key of its peer.
        preshared: String,
        /// The public key of its peer.
        peer: String,
        /// The private key of `Wireguard1`.
        elsewhere: String,
    }

    impl Planted {
        /// Fresh random keys.
        fn new() -> Self {
            Self {
                private: random_key(),
                preshared: random_key(),
                peer: random_key(),
                elsewhere: random_key(),
            }
        }

        /// The private and preshared keys.
        fn secrets(&self) -> [&str; 3] {
            [&self.private, &self.preshared, &self.elsewhere]
        }

        /// A fake router answering the real shapes with the keys planted; `twice` lists the
        /// peer of `Wireguard0` a second time with that preshared key.
        fn router(&self, twice: Option<&str>) -> TestResult<FakeRouter> {
            let mut shown: Value = serde_json::from_str(INTERFACES)?;
            let whole: Value = serde_json::from_str(RC_INTERFACES)?;
            let mut configured = whole.get("interface").cloned().ok_or("interface node")?;
            for (answer, member) in [(&mut shown, "public-key"), (&mut configured, "key")] {
                let peer = answer
                    .pointer_mut("/Wireguard0/wireguard/peer/0")
                    .and_then(Value::as_object_mut)
                    .ok_or("a peer")?;
                drop(peer.insert(member.to_owned(), json!(self.peer)));
            }
            for (pointer, key) in [
                ("/Wireguard0/wireguard", &self.private),
                ("/Wireguard1/wireguard", &self.elsewhere),
            ] {
                for answer in [&mut shown, &mut configured] {
                    let members = answer
                        .pointer_mut(pointer)
                        .and_then(Value::as_object_mut)
                        .ok_or("a tunnel")?;
                    drop(members.insert("private-key".to_owned(), json!(key)));
                    drop(members.insert("psk".to_owned(), json!(key)));
                }
            }
            let peer = configured
                .pointer_mut("/Wireguard0/wireguard/peer/0")
                .and_then(Value::as_object_mut)
                .ok_or("a configured peer")?;
            drop(peer.insert("preshared-key".to_owned(), json!(self.preshared)));
            if let Some(again) = twice {
                let rows = configured
                    .pointer_mut("/Wireguard0/wireguard/peer")
                    .and_then(Value::as_array_mut)
                    .ok_or("the peer rows")?;
                let mut second = rows.first().cloned().ok_or("a first row")?;
                if let Some(row) = second.as_object_mut() {
                    drop(row.insert("preshared-key".to_owned(), json!(again)));
                }
                rows.push(second);
            }
            Ok(FakeRouter::builder(Profile::default())
                .show_fixture("interface", shown)
                .rc_fixture("/interface", configured)
                .build()?)
        }
    }

    /// `key` as one segment of a JSON pointer.
    fn segment(key: &str) -> String {
        key.replace('~', "~0").replace('/', "~1")
    }

    /// The connection `id` in the reply of `kcc_vpn_clients_read`.
    fn tunnel<'reply>(reply: &'reply Value, id: &str) -> TestResult<&'reply Value> {
        reply
            .pointer("/value")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|client| client.get("id") == Some(&json!(id)))
            .ok_or_else(|| format!("no {id}: {reply}").into())
    }

    /// The replies of the three reads that carry WireGuard keys.
    async fn replies(lab: &Lab) -> TestResult<[Value; 3]> {
        let mut found = Vec::new();
        for (tool, call) in [
            (
                "kcc_vpn_clients_read",
                json!({"host": "lab-1", "op": "interfaces"}),
            ),
            (
                "kcc_interfaces_read",
                json!({"host": "lab-1", "op": "list"}),
            ),
            (
                "kcc_interfaces_read",
                json!({"host": "lab-1", "op": "get", "name": "Wireguard0"}),
            ),
        ] {
            found.push(lab.call(tool, call, false).await?.value()?.clone());
        }
        let [vpn, list, one] =
            <[Value; 3]>::try_from(found).map_err(|_unreturned| "three replies")?;
        Ok([vpn, list, one])
    }

    /// Todo 40: a role without `RevealSecrets` gets no private or preshared key.
    ///
    /// A reader and a role that may also write and save call the VPN and interface reads: no
    /// result, failure text, log line at TRACE or audit entry holds a planted key, and the
    /// keyed members read `<redacted>` as they always did.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn roles_without_reveal_secrets_get_no_key() -> TestResult {
        for (name, permissions) in [
            ("reader", vec![Permission::Read]),
            (
                "changer",
                vec![Permission::Read, Permission::Write, Permission::Save],
            ),
        ] {
            let planted = Planted::new();
            let (captured, _guard) = log_capture::start();
            let role = Role::new(name.to_owned(), permissions, vec!["*".to_owned()]);
            let lab = Lab::start(vec![("lab-1", planted.router(None)?)], role).await?;
            let [vpn, list, one] = replies(&lab).await?;
            let failure = lab
                .call(
                    "kcc_interfaces_read",
                    json!({"host": "lab-1", "op": "get", "name": "Wireguard9"}),
                    false,
                )
                .await?;
            let audit = format!("{:?}", lab.audit()?);
            lab.stop().await?;

            assert_eq!(
                tunnel(&vpn, "Wireguard0")?.pointer("/wireguard/private-key"),
                Some(&json!("<redacted>")),
                "{name}: {vpn}"
            );
            assert_eq!(
                list.pointer("/value/Wireguard0/wireguard/private-key"),
                Some(&json!("<redacted>")),
                "{name}: {list}"
            );
            let printed = format!("{vpn}{list}{one}{failure:?}{audit}{}", captured.text());
            for secret in planted.secrets() {
                assert!(!printed.contains(secret), "{name}: a key reached a sink");
            }
        }
        Ok(())
    }

    /// Todo 40: a role holding `RevealSecrets` gets the keys exactly where designed.
    ///
    /// `kcc_vpn_clients_read` returns the private key and the peer's preshared key in place of
    /// their markers, and `kcc_interfaces_read` (`list` and `get`) in the connection's
    /// `wireguard` member, with `redact_clients_in_mcp` on and off; another secret-named
    /// member stays `<redacted>`, the raw read of `show interface` returns no key, and no log
    /// line through the masking writer or audit entry holds one.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn an_administrator_gets_the_keys_where_designed() -> TestResult {
        for redact in [false, true] {
            let planted = Planted::new();
            let (captured, _guard) = log_capture::start_masked(false);
            let mut privacy = PrivacyConfig::default();
            privacy.redact_clients_in_mcp = redact;
            let lab = Lab::start_with_privacy(
                vec![("lab-1", planted.router(None)?)],
                admin(),
                true,
                privacy,
            )
            .await?;
            let [vpn, list, one] = replies(&lab).await?;
            let raw = lab
                .call(
                    "kcc_rci_read",
                    json!({"host": "lab-1", "catalog_path": "show interface",
                        "path": ["show", "interface"]}),
                    false,
                )
                .await?
                .value()?
                .clone();
            let audit = format!("{:?}", lab.audit()?);
            lab.stop().await?;

            let wireguard = tunnel(&vpn, "Wireguard0")?;
            assert_eq!(
                wireguard.pointer("/wireguard/private-key"),
                Some(&json!(planted.private)),
                "redact {redact}: {vpn}"
            );
            assert_eq!(
                wireguard.pointer(&format!(
                    "/wireguard/peers/{}/preshared-key",
                    segment(&planted.peer)
                )),
                Some(&json!(planted.preshared)),
                "redact {redact}: {vpn}"
            );
            for (what, holder) in [
                ("list", list.pointer("/value/Wireguard0")),
                ("get", one.pointer("/value")),
            ] {
                let connection = holder.ok_or("the connection")?;
                for (pointer, expected) in [
                    ("/wireguard/private-key", json!(planted.private)),
                    ("/wireguard/peer/0/preshared-key", json!(planted.preshared)),
                    ("/wireguard/psk", json!("<redacted>")),
                ] {
                    assert_eq!(
                        connection.pointer(pointer),
                        Some(&expected),
                        "redact {redact} {what} {pointer}: {connection}"
                    );
                }
            }
            assert!(
                !one.to_string().contains(&planted.elsewhere),
                "redact {redact}: the key of another connection"
            );
            for outside in [raw.to_string(), audit, captured.text()] {
                for secret in planted.secrets() {
                    assert!(!outside.contains(secret), "redact {redact}: a key outside");
                }
            }
        }
        Ok(())
    }

    /// Todo 40: a peer the router lists twice gets no preshared value, even for an
    /// administrator.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_peer_listed_twice_returns_no_preshared_key() -> TestResult {
        let planted = Planted::new();
        let again = random_key();
        let lab = Lab::start(vec![("lab-1", planted.router(Some(&again))?)], admin()).await?;
        let [vpn, list, one] = replies(&lab).await?;
        lab.stop().await?;

        for key in [&planted.preshared, &again] {
            assert!(
                ![&vpn, &list, &one]
                    .iter()
                    .any(|reply| reply.to_string().contains(key.as_str())),
                "a listed-twice peer shows a key"
            );
        }
        assert_eq!(
            tunnel(&vpn, "Wireguard0")?.pointer("/wireguard/private-key"),
            Some(&json!(planted.private)),
            "{vpn}"
        );
        Ok(())
    }
}
