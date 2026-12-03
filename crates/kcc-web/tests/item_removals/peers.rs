//! Todo 36 on todo 37's addressing: removing a WireGuard peer on the Web.
//!
//! The confirmation is a plain one showing the peer's whole public key. The write is a plain
//! `Write` change like a route or a port forward, it re-reads the peers and acts on the peer of
//! that exact key only, and a key the router does not list is a 404 that sends nothing.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::http::StatusCode;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use kcc_i18n::keys;
    use kcc_testkit::FaultInjection;
    use serde_json::json;

    use crate::{
        kinds::sent,
        support::{
            outcome::TestResult,
            page::{en, en_with, form, html, text},
            web::Fixture,
        },
    };

    /// A WireGuard key made at run time from `byte`; `0xFB` gives `+` and `/` characters, which a
    /// URL carries percent-encoded.
    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    /// The address of the removal of the peer `peer` of `tunnel`.
    fn address(tunnel: &str, peer: &str) -> String {
        format!(
            "/ui/r/home/vpn/peer/remove?{}",
            form(&[("tunnel", tunnel), ("peer", peer)])
        )
    }

    /// A router holding `Wireguard7` with two peers and `Wireguard8` with one, and the three
    /// keys.
    async fn holding(faults: FaultInjection) -> TestResult<(Fixture, [String; 3])> {
        let held = [key(0xFB), key(0xFA), key(0xF9)];
        let [first, second, third] = &held;
        let fixture = Fixture::with_faults(faults).await?;
        for line in [
            "interface Wireguard7".to_owned(),
            format!("interface Wireguard7 wireguard peer {first}"),
            format!("interface Wireguard7 wireguard peer {second}"),
            "interface Wireguard8".to_owned(),
            format!("interface Wireguard8 wireguard peer {third}"),
        ] {
            assert!(fixture.handle().configure(&line), "{line}");
        }
        Ok((fixture, held))
    }

    /// Todo 36: the table's Remove carries the connection and the peer's whole key, and the
    /// plain confirmation shows that key.
    ///
    /// The viewer is offered neither; the operator reads the key whole in the title of the
    /// dialog, which posts to the same address.
    #[tokio::test]
    async fn the_remove_link_and_the_confirmation_carry_the_whole_key() -> TestResult {
        let (fixture, [first, second, _third]) = holding(FaultInjection::default()).await?;
        let operator = fixture.login("operator").await?;
        let viewer = fixture.login("viewer").await?;

        let table = text(
            fixture
                .get("/ui/r/home/vpn/peers/Wireguard7", &operator)
                .await?,
        )
        .await?;
        let seen = text(
            fixture
                .get("/ui/r/home/vpn/peers/Wireguard7", &viewer)
                .await?,
        )
        .await?;
        let dialog = fixture
            .get(&address("Wireguard7", &first), &operator)
            .await?;
        let refused = fixture.get(&address("Wireguard7", &first), &viewer).await?;

        for key in [&first, &second] {
            let link = html(&address("Wireguard7", key));
            assert!(table.contains(&link), "{link}: {table}");
            assert!(!seen.contains(&link), "a viewer is offered no removal");
        }
        assert_eq!(dialog.status(), StatusCode::OK);
        let body = text(dialog).await?;
        let title = en_with(keys::WEB_VPN_PEER_REMOVE_TITLE, &[("key", &first)]);
        assert!(body.contains(&title), "the whole key is shown: {body}");
        assert!(
            body.contains(&html(&address("Wireguard7", &first))),
            "the confirmation posts to the peer's own address: {body}"
        );
        assert!(
            !body.contains("confirm_name"),
            "a plain confirmation asks for no typed name: {body}"
        );
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        Ok(())
    }

    /// Todo 36: the removal is a `Write` change with the role's permission, the CSRF token and
    /// no router ID, and it removes the peer of that exact key alone.
    ///
    /// A viewer and a post without the token are refused and nothing is sent; an operator
    /// removes the peer with one request, whatever the body names, the line sent is the one
    /// of the key in the address, and the other peers stay.
    #[tokio::test]
    async fn a_peer_is_removed_by_its_exact_key_under_the_write_permission() -> TestResult {
        let (fixture, [first, second, third]) = holding(FaultInjection::default()).await?;
        let operator = fixture.login("operator").await?;
        let viewer = fixture.login("viewer").await?;
        let at = address("Wireguard7", &first);
        let unsent = sent(fixture.handle());

        let forbidden = fixture.post(&at, &viewer, "").await?;
        let forged = fixture.post_without_token(&at, &operator, "").await?;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert_eq!(forged.status(), StatusCode::FORBIDDEN);
        assert_eq!(sent(fixture.handle()), unsent, "nothing sent");

        let named = form(&[
            ("peer", &second),
            ("key", &second),
            ("tunnel", "Wireguard8"),
        ]);
        let removed = text(fixture.post(&at, &operator, &named).await?).await?;

        assert!(
            removed.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
            "{removed}"
        );
        assert_eq!(
            sent(fixture.handle()).split_off(unsent.len()),
            [format!("no interface Wireguard7 wireguard peer {first}")],
            "one line, for the key of the address"
        );
        let config = fixture.handle().running_config_text();
        assert!(!config.contains(&first), "the peer is gone");
        assert!(config.contains(&second), "the other peer stays");
        assert!(config.contains(&third), "another connection's peer stays");
        assert_eq!(
            fixture.outcomes("web.vpn_peer_remove")?,
            ["forbidden", "success"]
        );
        Ok(())
    }

    /// Todo 36: a key the router does not list for the connection is a 404 and nothing is sent.
    ///
    /// A stale or forged key: one no connection lists, the listed key in another case or with a
    /// space around it, the key of another connection, an unknown connection, no key and no
    /// connection. No removal is sent and no listed peer is touched.
    #[tokio::test]
    async fn a_key_the_router_does_not_list_is_refused_and_nothing_is_sent() -> TestResult {
        let (fixture, [first, _second, third]) = holding(FaultInjection::default()).await?;
        let operator = fixture.login("operator").await?;
        let before = sent(fixture.handle());
        let config = fixture.handle().running_config_text();

        for (tunnel, peer) in [
            ("Wireguard7", key(0x01)),
            ("Wireguard7", first.to_ascii_uppercase()),
            ("Wireguard7", format!(" {first}")),
            ("Wireguard7", format!("{first} ")),
            ("Wireguard7", third.clone()),
            ("Wireguard9", first.clone()),
            ("Wireguard7", String::new()),
            ("", first.clone()),
        ] {
            let answer = fixture
                .post(&address(tunnel, &peer), &operator, "")
                .await?
                .status();
            assert_eq!(answer, StatusCode::NOT_FOUND, "{tunnel:?} {peer:?}");
        }

        assert_eq!(sent(fixture.handle()), before, "nothing sent");
        assert_eq!(fixture.handle().running_config_text(), config);
        Ok(())
    }

    /// Todo 36: a router that ignores the removal is reported not applied, never done.
    #[tokio::test]
    async fn an_ignored_removal_is_not_reported_done() -> TestResult {
        let (fixture, [first, ..]) =
            holding(FaultInjection::default().silent_noop_path("parse")).await?;
        let operator = fixture.login("operator").await?;

        let body = text(
            fixture
                .post(&address("Wireguard7", &first), &operator, "")
                .await?,
        )
        .await?;

        let failed = en_with(
            keys::WEB_KIT_VERIFICATION_FAILED,
            &[("field", "interface wireguard peer")],
        );
        assert!(body.contains(&failed), "{body}");
        assert!(
            !body.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
            "not reported applied: {body}"
        );
        Ok(())
    }

    /// Todo 36: a key the router lists twice is refused as ambiguous and nothing is sent.
    ///
    /// The page reports a failed change, never done, and no removal line reaches the router.
    #[tokio::test]
    async fn a_key_the_router_lists_twice_is_not_removed() -> TestResult {
        let listed = key(0xFB);
        let rows = json!([{"key": listed}, {"key": listed}]);
        let faults =
            FaultInjection::default().rc_override("/interface/Wireguard7/wireguard/peer", rows);
        let (fixture, [first, ..]) = holding(faults).await?;
        let operator = fixture.login("operator").await?;
        let before = sent(fixture.handle());

        let body = text(
            fixture
                .post(&address("Wireguard7", &first), &operator, "")
                .await?,
        )
        .await?;

        assert!(
            !body.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
            "not reported applied: {body}"
        );
        assert_eq!(sent(fixture.handle()), before, "nothing sent");
        assert_eq!(fixture.outcomes("web.vpn_peer_remove")?, ["failed"]);
        Ok(())
    }
}
