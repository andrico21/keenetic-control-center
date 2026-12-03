//! Todo 43: the `kcc-capture --complete` binary runs only under the live contract: it
//! refuses a router that is not a marked test device or whose serial is not allowed before it
//! sends a single `help` query.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{error::Error, net::SocketAddr};
    use std::{
        fs,
        path::Path,
        process::{Command, Output},
    };

    use axum::http::Method;
    use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle, model::Profile};
    use tempfile::TempDir;
    use tokio::task::spawn_blocking;

    /// Test result.
    type TestResult = Result<(), Box<dyn Error>>;

    /// Serial of the fake router.
    const SERIAL: &str = "S0000000000001";

    /// Serves the fake router, completing from the synthetic tree, on loopback.
    async fn serve() -> Result<(SocketAddr, Handle), Box<dyn Error>> {
        Ok(FakeRouter::builder(Profile::default())
            .faults(FaultInjection::default().help_from_tree())
            .build()?
            .serve(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await?)
    }

    /// Runs `kcc-capture --complete` with the live variables set from `variables`, the others
    /// removed, writing below `scratch`.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test runs the kcc-capture binary itself: its exit status is the contract"
    )]
    async fn run(
        scratch: &Path,
        variables: &[(&str, String)],
        extra: &[&str],
    ) -> Result<Output, Box<dyn Error>> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kcc-capture"));
        for name in [
            "KCC_LIVE_URL",
            "KCC_LIVE_LOGIN",
            "KCC_LIVE_PASSWORD_FILE",
            "KCC_LIVE_TARGET_CONFIG",
            "KCC_LIVE_ALLOW_SERIAL",
        ] {
            let _: &mut Command = command.env_remove(name);
        }
        let _: &mut Command = command
            .arg("--complete")
            .arg("--allow-loopback")
            .arg("--checkpoint")
            .arg(scratch.join("checkpoint.json"))
            .arg("--tree-out")
            .arg(scratch.join("tree.json"))
            .args(extra)
            .envs(variables.iter().map(|(name, value)| (*name, value)));
        Ok(spawn_blocking(move || command.output()).await??)
    }

    /// The variables of a satisfied contract for the fake at `address`; `marked` writes
    /// `test_device = true` into the configuration, `serial` is the allowed serial.
    fn contract(
        scratch: &Path,
        address: SocketAddr,
        marked: bool,
        serial: &str,
    ) -> Result<Vec<(&'static str, String)>, Box<dyn Error>> {
        let password = scratch.join("password");
        fs::write(&password, format!("{DEFAULT_PASSWORD}\n"))?;
        let config = scratch.join("kcc.toml");
        let flag = if marked { "true" } else { "false" };
        fs::write(
            &config,
            format!(
                "[[routers]]\nname = \"lab\"\nurl = \"http://{address}\"\ntest_device = {flag}\n"
            ),
        )?;
        Ok(vec![
            ("KCC_LIVE_URL", format!("http://{address}")),
            (
                "KCC_LIVE_PASSWORD_FILE",
                password.to_string_lossy().into_owned(),
            ),
            (
                "KCC_LIVE_TARGET_CONFIG",
                config.to_string_lossy().into_owned(),
            ),
            ("KCC_LIVE_ALLOW_SERIAL", serial.to_owned()),
        ])
    }

    /// Todo 43: without the live contract nothing is contacted and the missing variable is named.
    #[tokio::test]
    async fn without_the_live_contract_nothing_is_contacted() -> TestResult {
        let scratch = TempDir::new()?;
        let (address, handle) = serve().await?;
        let mut variables = contract(scratch.path(), address, true, SERIAL)?;
        variables.retain(|(name, _value)| *name != "KCC_LIVE_TARGET_CONFIG");
        let output = run(scratch.path(), &variables, &[]).await?;
        assert!(!output.status.success(), "the crawl must refuse");
        assert!(String::from_utf8_lossy(&output.stderr).contains("KCC_LIVE_TARGET_CONFIG"));
        assert!(handle.request_log().is_empty(), "the router was contacted");
        handle.shutdown().await?;
        Ok(())
    }

    /// Todo 43: a profile that is not a test device is refused before the router is contacted.
    #[tokio::test]
    async fn a_router_that_is_not_a_test_device_is_refused_unseen() -> TestResult {
        let scratch = TempDir::new()?;
        let (address, handle) = serve().await?;
        let variables = contract(scratch.path(), address, false, SERIAL)?;
        let output = run(scratch.path(), &variables, &[]).await?;
        assert!(!output.status.success(), "the crawl must refuse");
        assert!(handle.request_log().is_empty(), "the router was contacted");
        assert!(!scratch.path().join("tree.json").exists());
        handle.shutdown().await?;
        Ok(())
    }

    /// Todo 43: a serial outside the allow-list stops the crawl before any `help` query.
    #[tokio::test]
    async fn a_serial_outside_the_allow_list_stops_before_any_help_query() -> TestResult {
        let scratch = TempDir::new()?;
        let (address, handle) = serve().await?;
        let variables = contract(scratch.path(), address, true, "S9999999999999")?;
        let output = run(scratch.path(), &variables, &[]).await?;
        assert!(!output.status.success(), "the crawl must refuse");
        assert!(
            handle
                .request_log()
                .iter()
                .all(|record| *record.method() != Method::POST || record.path() == "/auth"),
            "a root POST reached the router"
        );
        assert!(!scratch.path().join("tree.json").exists());
        handle.shutdown().await?;
        Ok(())
    }

    /// Todo 43: under the live contract the binary crawls, writes the tree and exits 0; a
    /// node cap keeps it short.
    #[tokio::test]
    async fn under_the_live_contract_the_binary_writes_the_tree() -> TestResult {
        let scratch = TempDir::new()?;
        let (address, handle) = serve().await?;
        let variables = contract(scratch.path(), address, true, SERIAL)?;
        let output = run(scratch.path(), &variables, &["--max-nodes", "3"]).await?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let tree = fs::read_to_string(scratch.path().join("tree.json"))?;
        assert!(tree.contains("\"nodes\""), "the tree was written");
        handle.shutdown().await?;
        Ok(())
    }
}
