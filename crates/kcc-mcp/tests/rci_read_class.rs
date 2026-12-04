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
    use kcc_catalog::{Catalog, HttpMethod, Risk};
    use kcc_rci::version::{FirmwareVersion, Stage};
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

    /// The command catalog the lab router's model sees.
    fn catalog() -> TestResult<Catalog> {
        Ok(Catalog::for_firmware_and_model(
            FirmwareVersion::new(5, 1, Stage::Release, 0, 0),
            Some("KN-1811"),
        )?)
    }

    /// The class a GET of `path` with `value` validates to, if it validates at all.
    fn class_of(catalog: &Catalog, path: &str, value: &Value) -> Option<Risk> {
        catalog
            .validate(path, HttpMethod::Get, value)
            .ok()
            .map(|request| request.risk)
    }

    /// The classification does not take the reads away: a show still reads.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn a_show_still_reads() -> TestResult {
        let lab = read_only().await?;
        let show = lab
            .call(
                "kcc_rci_read",
                json!({"host": "lab-1", "catalog_path": "show version", "path": ["show", "version"]}),
                false,
            )
            .await?;
        assert_eq!(show.error(), None, "{show:?}");
        lab.stop().await
    }

    /// A command classed above a read is refused whatever its kind, and the router never sees it.
    ///
    /// A setting is classed by what changing it does, and a GET of it may run the command; the
    /// refusal does not depend on what the validated body is.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn a_read_only_role_cannot_read_a_setting_classed_above_read() -> TestResult {
        let catalog = catalog()?;
        let lab = read_only().await?;
        for (catalog_path, value) in [
            ("opkg disk", json!({"disk": "x"})),
            ("user password plain", json!({})),
            ("erase", json!({})),
            ("system configuration factory-reset", json!({})),
            ("components commit", json!({})),
            ("ip http port", json!({})),
            ("interface", json!({"power-cycle": {}})),
        ] {
            let class = class_of(&catalog, catalog_path, &value);
            assert!(
                class.is_some_and(|risk| risk > Risk::Read),
                "{catalog_path}: a GET validates above a read, so only the guard can refuse it"
            );
            assert_refused(&lab, catalog_path, value).await?;
        }
        lab.stop().await
    }

    /// Every command of the catalog whose GET validates above a read is refused and never
    /// reaches the router.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn a_read_only_role_is_refused_every_command_classed_above_read() -> TestResult {
        let catalog = catalog()?;
        let lab = read_only().await?;
        let mut refused = 0_usize;
        let mut leaked = Vec::new();
        let mut endpoints = Vec::new();
        for command in catalog.commands() {
            if class_of(&catalog, &command.path, &json!({})).is_none_or(|risk| risk == Risk::Read) {
                continue;
            }
            let words = command.path.split(' ').collect::<Vec<_>>();
            let reply = lab
                .call(
                    "kcc_rci_read",
                    json!({"host": "lab-1", "catalog_path": command.path, "path": words}),
                    false,
                )
                .await?;
            if reply.error() == Some("validation_failed") {
                refused += 1;
            } else {
                leaked.push(command.path.clone());
            }
            endpoints.push(format!("/rci/{}", words.join("/")));
        }
        assert!(refused > 0, "the sweep refused nothing");
        assert!(
            leaked.is_empty(),
            "{} of {} commands above a read were not refused: {:?}",
            leaked.len(),
            leaked.len() + refused,
            leaked.iter().take(5).collect::<Vec<_>>()
        );
        let sent = lab.router("lab-1")?.request_log();
        let reached = sent
            .iter()
            .filter(|request| endpoints.iter().any(|path| path == request.path()))
            .count();
        assert_eq!(
            reached, 0,
            "{reached} of {refused} refused commands were sent"
        );
        lab.stop().await
    }

    /// The guard takes nothing a class below it allows: every command whose GET validates as a
    /// read is still sent to the router.
    // NOT cancel-safe: the fixture owns router and MCP tasks until explicit shutdown.
    #[tokio::test]
    async fn every_command_classed_as_a_read_is_still_sent() -> TestResult {
        let catalog = catalog()?;
        let lab = read_only().await?;
        let mut sent = 0_usize;
        let mut refused = Vec::new();
        for command in catalog.commands() {
            if class_of(&catalog, &command.path, &json!({})) != Some(Risk::Read) {
                continue;
            }
            let words = command.path.split(' ').collect::<Vec<_>>();
            let reply = lab
                .call(
                    "kcc_rci_read",
                    json!({"host": "lab-1", "catalog_path": command.path, "path": words}),
                    false,
                )
                .await?;
            if reply.error() == Some("validation_failed") {
                refused.push(command.path.clone());
            } else {
                sent += 1;
            }
        }
        assert!(sent > 0, "the sweep read nothing");
        assert!(refused.is_empty(), "reads refused: {refused:?}");
        lab.stop().await
    }
}
