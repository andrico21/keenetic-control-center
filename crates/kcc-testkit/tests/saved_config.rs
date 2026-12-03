//! The fake router sends its configuration files the way a real KN-1811 on 5.1.10 does.
//!
//! CRLF endings, six header lines in the router's order, and an `Md5 checksum` over the
//! exact bytes after them.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{error::Error, fmt::Write as _, net::SocketAddr, str::FromStr as _};

    use kcc_rci::{
        ConfigKind, OutboundPolicy, RciClient, RciClientOptions, RouterUrl, auth::Credentials,
    };
    use kcc_testkit::{DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile};
    use md5::{Digest as _, Md5};
    use secrecy::{ExposeSecret as _, SecretString};

    /// The result of a test or of a helper of one.
    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    /// The header fields of a real file, in its order.
    const ORDER: [&str; 6] = [
        "Agent",
        "Last change",
        "Md5 checksum",
        "Model",
        "Username",
        "Version",
    ];

    /// A spawned default router and an authenticated client.
    async fn spawned() -> TestResult<(kcc_testkit::Handle, RciClient)> {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let (address, handle) = fake.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let router = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let options = RciClientOptions::default()
            .with_outbound(OutboundPolicy::default().with_loopback(true));
        let client = RciClient::connect_with(router, credentials, options).await?;
        Ok((handle, client))
    }

    /// Checks `bytes` against the rule of a real router's file and returns its digest.
    fn checked(bytes: &[u8], what: &str) -> TestResult<String> {
        let mut header = Vec::new();
        let mut body_start = 0_usize;
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            let Some(field) = line.strip_prefix(b"! $$$ ") else {
                break;
            };
            assert!(
                line.ends_with(b"\r\n"),
                "{what}: a header line ends with CRLF"
            );
            header.push(String::from_utf8(field.to_vec())?);
            body_start = body_start.saturating_add(line.len());
        }
        let names: Vec<&str> = header
            .iter()
            .filter_map(|field| field.split_once(": ").map(|(name, _)| name))
            .collect();
        assert_eq!(
            names, ORDER,
            "{what}: the six header lines in the router's order"
        );
        let body = bytes.get(body_start..).ok_or("no body")?;
        assert!(
            body.ends_with(b"\r\n"),
            "{what}: the body keeps its final CRLF"
        );
        let line_feeds = body.split(|byte| *byte == b'\n').count().saturating_sub(1);
        let crlfs = body.windows(2).filter(|pair| *pair == b"\r\n").count();
        assert_eq!(line_feeds, crlfs, "{what}: no bare LF");
        let mut digest = String::new();
        for byte in Md5::digest(body) {
            write!(digest, "{byte:02x}")?;
        }
        let stated = header
            .iter()
            .find_map(|field| field.strip_prefix("Md5 checksum: "))
            .ok_or("no checksum")?;
        assert_eq!(
            stated.trim_end(),
            digest,
            "{what}: the digest covers the raw body"
        );
        Ok(digest)
    }

    /// Todo 42: both files are served in the real shape (captured: KN-1811 5.1.10).
    #[tokio::test]
    async fn the_saved_and_running_files_are_served_in_the_real_shape() -> TestResult {
        let (handle, client) = spawned().await?;
        for (kind, what) in [
            (ConfigKind::Startup, "startup-config"),
            (ConfigKind::Running, "running-config"),
        ] {
            let bytes = client.download_config(kind).await?;
            let _digest = checked(bytes.expose_secret(), what)?;
        }
        handle.shutdown().await?;
        Ok(())
    }

    /// Todo 42: the digest is recomputed after every simulated change, and the saved file
    /// follows the running one only when it is saved.
    #[tokio::test]
    async fn the_digest_follows_every_simulated_change() -> TestResult {
        let (handle, client) = spawned().await?;
        let before = client.download_config(ConfigKind::Running).await?;
        let first = checked(before.expose_secret(), "before")?;
        drop(
            client
                .parse("interface Bridge0 description changed-1")
                .await?,
        );
        let after = client.download_config(ConfigKind::Running).await?;
        let second = checked(after.expose_secret(), "after a change")?;
        assert_ne!(first, second, "the change moved the digest");
        let unsaved = client.download_config(ConfigKind::Startup).await?;
        assert_eq!(
            checked(unsaved.expose_secret(), "startup before the save")?,
            first,
            "the saved file did not move"
        );
        drop(client.parse("system configuration save").await?);
        let saved = client.download_config(ConfigKind::Startup).await?;
        assert_eq!(
            checked(saved.expose_secret(), "startup after the save")?,
            second,
            "the saved file follows the save"
        );
        handle.shutdown().await?;
        Ok(())
    }
}
