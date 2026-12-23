//! Todo 43: `kcc-capture --complete` against the fake router's `help` completion: the crawl
//! returns the synthetic command tree, writes only value-free files, resumes from its
//! checkpoint and stops at the first non-200.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{error::Error, net::SocketAddr};
    use std::{fs, path::Path};

    use kcc_rci::RouterUrl;
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FaultInjection,
        capture::{
            complete::{CompleteError, Options, Summary, crawl, pace::Pace},
            connect,
        },
        help,
        model::Profile,
    };
    use secrecy::SecretString;
    use serde_json::Value;
    use tempfile::TempDir;

    /// Test result.
    type TestResult = Result<(), Box<dyn Error>>;

    /// A fake router with `faults` that completes from the synthetic tree, served on loopback.
    async fn serve(
        faults: FaultInjection,
    ) -> Result<(SocketAddr, kcc_testkit::Handle), Box<dyn Error>> {
        Ok(FakeRouter::builder(Profile::default())
            .faults(faults.help_from_tree())
            .build()?
            .serve(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await?)
    }

    /// Crawls the fake at `address` with the loopback pace.
    async fn crawl_with(
        address: SocketAddr,
        scratch: &Path,
        max_nodes: usize,
    ) -> Result<Summary, Box<dyn Error>> {
        let router = format!("http://{address}").parse::<RouterUrl>()?;
        let connection = connect(
            router,
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
            true,
        )
        .await?;
        let checkpoint = scratch.join("checkpoint.json");
        let tree = scratch.join("tree.json");
        let mut options = Options::new(&checkpoint, &tree, "KN-1811", "5.1.10");
        options.max_nodes = max_nodes;
        options.pace = Pace::Loopback;
        Ok(crawl(&connection.client, &options).await?)
    }

    /// One node of a tree file: key, hint, executable flag and sorted children.
    type Row = (String, String, bool, Vec<String>);

    /// The tree file's nodes, sorted by key.
    fn nodes(document: &Value) -> Result<Vec<Row>, Box<dyn Error>> {
        let mut found = document
            .get("nodes")
            .and_then(Value::as_object)
            .ok_or("tree has nodes")?
            .iter()
            .map(|(key, node)| -> Result<Row, Box<dyn Error>> {
                let text = |name: &str| node.get(name).and_then(Value::as_str).map(str::to_owned);
                let mut children: Vec<String> = node
                    .get("children")
                    .and_then(Value::as_object)
                    .map(|map| map.keys().cloned().collect())
                    .or_else(|| {
                        node.get("children").and_then(Value::as_array).map(|items| {
                            items
                                .iter()
                                .filter_map(|item| item.as_str().map(str::to_owned))
                                .collect()
                        })
                    })
                    .ok_or("children")?;
                children.sort();
                Ok((
                    key.clone(),
                    text("hint").ok_or("hint")?,
                    node.get("cr").and_then(Value::as_bool).ok_or("cr")?,
                    children,
                ))
            })
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        found.sort();
        Ok(found)
    }

    /// Todo 43: crawling the fake gives back the synthetic tree it completes from, keyword
    /// by keyword with each keyword's description, and the files hold no argument value.
    #[tokio::test]
    async fn the_crawl_returns_the_tree_the_fake_completes_from() -> TestResult {
        let scratch = TempDir::new()?;
        let (address, handle) = serve(FaultInjection::default()).await?;
        let summary = crawl_with(address, scratch.path(), 6000).await?;
        assert!(summary.complete, "{summary:?}");
        let written = fs::read_to_string(scratch.path().join("tree.json"))?;
        let crawled = nodes(&serde_json::from_str(&written)?)?;
        let fixture = nodes(&serde_json::from_str(help::TREE)?)?;
        assert_eq!(crawled, fixture, "the crawl and the fixture disagree");
        assert_eq!(summary.nodes, fixture.len());
        assert_eq!(summary.requests, fixture.len(), "one request per node");
        let document = serde_json::from_str::<Value>(&written)?;
        assert_eq!(
            document.pointer("/nodes//children/show"),
            Some(&Value::from(help::DESCRIPTION)),
            "a child keyword keeps the router's description"
        );
        for forbidden in [
            "Bridge0",
            "GigabitEthernet0",
            "WifiMaster0",
            "02:00:00:00:00:01",
            "192.0.2.1",
        ] {
            assert!(!written.contains(forbidden), "the tree holds `{forbidden}`");
        }
        assert_eq!(
            document.pointer("/meta/model"),
            Some(&Value::from("KN-1811"))
        );
        handle.shutdown().await?;
        Ok(())
    }

    /// Todo 43: every request of the crawl is a root POST (after sign-in): no other method
    /// reaches the router, and no parser line runs.
    #[tokio::test]
    async fn the_crawl_sends_nothing_but_root_posts() -> TestResult {
        let scratch = TempDir::new()?;
        let (address, handle) = serve(FaultInjection::default()).await?;
        let _summary = crawl_with(address, scratch.path(), 6000).await?;
        let log = handle.request_log();
        assert!(!log.is_empty(), "the fake saw requests");
        for record in &log {
            assert!(
                matches!(record.path(), "/auth" | "/rci/"),
                "unexpected request {} {}",
                record.method(),
                record.path()
            );
            assert!(record.commands().next().is_none(), "a parser line ran");
        }
        handle.shutdown().await?;
        Ok(())
    }

    /// Todo 43: a run capped by `max_nodes` keeps a checkpoint, and the next run resumes it
    /// to the same tree without asking an answered line again.
    #[tokio::test]
    async fn a_capped_crawl_resumes_to_the_same_tree() -> TestResult {
        let scratch = TempDir::new()?;
        let (address, handle) = serve(FaultInjection::default()).await?;
        let first = crawl_with(address, scratch.path(), 7).await?;
        assert!(!first.complete && first.nodes == 7, "{first:?}");
        let checkpoint = fs::read_to_string(scratch.path().join("checkpoint.json"))?;
        assert!(
            checkpoint.contains("queue"),
            "the checkpoint keeps the queue"
        );
        let resumed = crawl_with(address, scratch.path(), 6000).await?;
        assert!(resumed.complete, "{resumed:?}");
        assert_eq!(
            resumed.requests, resumed.nodes,
            "no answered line was asked again"
        );
        let fixture = nodes(&serde_json::from_str(help::TREE)?)?;
        let written = serde_json::from_str(&fs::read_to_string(scratch.path().join("tree.json"))?)?;
        assert_eq!(nodes(&written)?, fixture);
        handle.shutdown().await?;
        Ok(())
    }

    /// Todo 43: the first non-200 stops the crawl with a typed error, and the checkpoint
    /// resumes against a healthy router to the same tree.
    #[tokio::test]
    async fn a_non_200_stops_the_crawl_and_the_checkpoint_resumes_it() -> TestResult {
        let scratch = TempDir::new()?;
        let (broken, broken_handle) =
            serve(FaultInjection::default().fail_after_requests(12)).await?;
        let error = crawl_with(broken, scratch.path(), 6000)
            .await
            .err()
            .ok_or("the crawl must stop")?;
        assert!(
            matches!(
                error.downcast_ref::<CompleteError>(),
                Some(CompleteError::Rci(_))
            ),
            "{error}"
        );
        assert!(
            !scratch.path().join("tree.json").exists(),
            "no tree from a stopped crawl"
        );
        assert!(
            scratch.path().join("checkpoint.json").exists(),
            "the progress is kept"
        );
        broken_handle.shutdown().await?;
        let (healthy, handle) = serve(FaultInjection::default()).await?;
        let resumed = crawl_with(healthy, scratch.path(), 6000).await?;
        assert!(
            resumed.complete && resumed.requests == resumed.nodes,
            "{resumed:?}"
        );
        handle.shutdown().await?;
        Ok(())
    }

    /// Todo 43: the checkpoint and the tree are owner-only files.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_files_are_owner_only() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = TempDir::new()?;
        let (address, handle) = serve(FaultInjection::default()).await?;
        let _summary = crawl_with(address, scratch.path(), 6000).await?;
        for name in ["checkpoint.json", "tree.json"] {
            let mode = fs::metadata(scratch.path().join(name))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
        handle.shutdown().await?;
        Ok(())
    }
}
