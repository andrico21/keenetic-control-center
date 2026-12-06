//! The link settings of an Ethernet port on its interface drawer against the fake router:
//! what the drawer offers a port and a bridge, a change that names one port, a value the
//! dialog does not offer refused before anything is sent, and the permission of the role.

#[expect(
    dead_code,
    reason = "the shared Web UI test support; this suite needs part of it"
)]
#[path = "support/mod.rs"]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions deliberately panic and are not rendered API documentation"
)]
mod tests {
    use axum::http::StatusCode;
    use kcc_i18n::keys;

    use crate::support::{
        asked::commands_since,
        outcome::TestResult,
        page::{en, form, text},
        web::Fixture,
    };

    /// The speed dialog of the port `GigabitEthernet0/1`.
    const SPEED: &str = "/ui/r/home/network/link/speed?name=GigabitEthernet0%2F1";

    /// The drawer of `name`.
    fn drawer(name: &str) -> String {
        format!("/ui/r/home/network/detail?name={name}")
    }

    #[tokio::test]
    async fn a_port_drawer_offers_its_link_settings_and_a_bridge_does_not() -> TestResult {
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;
        let port = text(fixture.get(&drawer("GigabitEthernet0%2F1"), &admin).await?).await?;
        for shown in [
            en(keys::WEB_NETWORK_LINK_SPEED),
            en(keys::WEB_NETWORK_LINK_DUPLEX),
            en(keys::WEB_NETWORK_LINK_FLOWCONTROL),
            en(keys::WEB_NETWORK_LINK_GROUP),
            "hx-get=\"/ui/r/home/network/link/speed?name=GigabitEthernet0%2F1\"".to_owned(),
        ] {
            assert!(
                port.contains(&shown),
                "the port drawer misses {shown}: {port}"
            );
        }
        let bridge = text(fixture.get(&drawer("Bridge0"), &admin).await?).await?;
        assert!(
            !bridge.contains("/network/link/"),
            "a bridge has no link settings: {bridge}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_speed_change_names_only_its_port() -> TestResult {
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;
        let before = fixture.handle().request_log().len();

        let response = fixture
            .post(
                SPEED,
                &admin,
                &form(&[("value", "100"), ("confirm", "yes")]),
            )
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        let speed: Vec<String> = commands_since(&fixture, before)
            .into_iter()
            .filter(|line| line.contains("speed"))
            .collect();
        assert_eq!(speed, ["interface GigabitEthernet0/1 speed 100"]);
        let text = fixture.handle().running_config_text();
        assert!(text.contains("speed 100"), "{text}");
        assert!(!text.contains("GigabitEthernet0/0\n speed"), "{text}");
        assert!(
            fixture.audited("web.interface_speed", "success")?,
            "audited"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_value_the_dialog_does_not_offer_is_refused_before_anything_is_sent() -> TestResult {
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;
        let before = fixture.handle().request_log().len();

        let response = fixture
            .post(
                SPEED,
                &admin,
                &form(&[("value", "9000"), ("confirm", "yes")]),
            )
            .await?;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            text(response)
                .await?
                .contains(&en(keys::WEB_NETWORK_LINK_ERROR))
        );
        assert_eq!(
            commands_since(&fixture, before)
                .into_iter()
                .filter(|line| line.contains("speed"))
                .count(),
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_viewer_may_not_change_a_link_setting() -> TestResult {
        let fixture = Fixture::new().await?;
        let viewer = fixture.login("viewer").await?;

        let dialog = fixture.get(SPEED, &viewer).await?;
        let change = fixture
            .post(SPEED, &viewer, &form(&[("value", "10")]))
            .await?;

        assert_eq!(dialog.status(), StatusCode::FORBIDDEN);
        assert_eq!(change.status(), StatusCode::FORBIDDEN);
        Ok(())
    }
}
