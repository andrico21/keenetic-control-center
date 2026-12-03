//! `kcc_rci_read` reaches the router only for a command whose class is a read.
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
    reason = "acceptance assertions establish the raw read boundary"
)]
mod tests {
    use kcc_app::permissions::{Permission, Role};
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult};

    /// One 5.1 router behind a session that may only read.
    async fn read_only() -> TestResult<Lab> {
        let viewer = Role::new(
            "viewer".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        Lab::start_with_destructive(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            viewer,
            false,
        )
        .await
    }

    /// A read-only role is refused, and the router never sees a request for the command
    /// (the first call of a session reads the router's capabilities, nothing else).
    async fn assert_refused(lab: &Lab, catalog_path: &str, value: Value) -> TestResult {
        let path = catalog_path.split(' ').collect::<Vec<_>>();
        let reply = lab
            .call(
                "kcc_rci_read",
                json!({"host": "lab-1", "catalog_path": catalog_path, "path": path, "value": value}),
                false,
            )
            .await?;
        assert_eq!(reply.error(), Some("validation_failed"), "{catalog_path}");
        let endpoint = format!("/rci/{}", path.join("/"));
        assert!(
            !lab.router("lab-1")?
                .request_log()
                .iter()
                .any(|request| request.path() == endpoint),
            "{catalog_path}: the command reached the router"
        );
        Ok(())
    }

    /// The two router-only shows that dial a handset are not reachable by a plain read.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn a_read_only_role_cannot_reach_a_show_that_dials() -> TestResult {
        let lab = read_only().await?;
        for catalog_path in ["show nvox try-dial", "show nvox try-dial-ext"] {
            assert_refused(
                &lab,
                catalog_path,
                json!({"ipui": "handset-1", "number": "100"}),
            )
            .await?;
        }
        lab.stop().await
    }

    /// A command whose class is above a read is refused whatever its method rules allow:
    /// a background action admits a GET, and a plain read must still not send it.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn a_read_never_sends_a_command_classed_above_read() -> TestResult {
        let lab = read_only().await?;
        assert_refused(&lab, "tools ping", json!({"host": "192.0.2.1"})).await?;
        lab.stop().await
    }

    /// The classification does not take the reads away: a show and a setting still read.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn shows_and_settings_still_read() -> TestResult {
        let lab = read_only().await?;
        let show = lab
            .call(
                "kcc_rci_read",
                json!({"host": "lab-1", "catalog_path": "show version", "path": ["show", "version"]}),
                false,
            )
            .await?;
        assert_eq!(show.error(), None, "{show:?}");
        let setting = lab
            .call(
                "kcc_rci_read",
                json!({"host": "lab-1", "catalog_path": "system country", "path": ["system", "country"]}),
                false,
            )
            .await?;
        assert_ne!(
            setting.error(),
            Some("validation_failed"),
            "a setting GET is a read: {setting:?}"
        );
        lab.stop().await
    }
}
