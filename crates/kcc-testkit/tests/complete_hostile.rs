//! `kcc-capture --complete` against routers that answer wrongly or hostilely: a success
//! status other than 200, answers far larger than a real router's, files planted next to
//! the checkpoint, a tampered checkpoint and a tree that never ends.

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

    use axum::http::StatusCode;
    use kcc_rci::{RciError, RouterUrl};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle,
        capture::{
            complete::{CompleteError, Options, Summary, crawl, pace::Pace},
            connect,
        },
        model::Profile,
    };
    use secrecy::SecretString;
    use serde_json::{Value, json};
    use tempfile::TempDir;

    /// Test result.
    type TestResult = Result<(), Box<dyn Error>>;

    /// Serves a fake router with `faults` on loopback.
    async fn serve(faults: FaultInjection) -> Result<(SocketAddr, Handle), Box<dyn Error>> {
        Ok(FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?
            .serve(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await?)
    }

    /// Crawls the fake at `address` below `scratch` at the loopback pace, after `tune`
    /// changed the options.
    async fn crawl_tuned(
        address: SocketAddr,
        scratch: &Path,
        tune: impl FnOnce(&mut Options<'_>),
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
        options.pace = Pace::Loopback;
        tune(&mut options);
        Ok(crawl(&connection.client, &options).await?)
    }

    /// Every `help` line the fake saw, in order.
    fn help_lines(handle: &Handle) -> Vec<String> {
        handle
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .help_prefixes()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The members of an answer that lists `names` as child keywords.
    fn listing(names: impl Iterator<Item = String>) -> Value {
        let command = names
            .map(|name| (name, json!({"description": "d"})))
            .collect::<serde_json::Map<_, _>>();
        json!({"completion": "", "hint": "", "command": command})
    }

    /// The crawl error of a result that must be one.
    fn stopped(result: Result<Summary, Box<dyn Error>>) -> Result<CompleteError, Box<dyn Error>> {
        let error = result.err().ok_or("the crawl must stop")?;
        error
            .downcast::<CompleteError>()
            .map(|typed| *typed)
            .map_err(|other| other.to_string().into())
    }

    /// A router that signals success with 201, 202 or 206 is not answering as one: the
    /// crawl stops after the first request with the status as its error.
    #[tokio::test]
    async fn a_2xx_other_than_200_stops_the_crawl_after_one_request() -> TestResult {
        for code in [201_u16, 202, 206] {
            let scratch = TempDir::new()?;
            let status = StatusCode::from_u16(code)?;
            let (address, handle) = serve(
                FaultInjection::default()
                    .help_from_tree()
                    .help_status(status),
            )
            .await?;
            let error = stopped(crawl_tuned(address, scratch.path(), |_| {}).await)?;
            assert!(
                matches!(error, CompleteError::Rci(RciError::Http { status: reported }) if reported == code),
                "{code}: {error}"
            );
            assert_eq!(
                help_lines(&handle),
                [String::new()],
                "{code}: one request, for the root line"
            );
            assert!(!scratch.path().join("tree.json").exists(), "{code}");
            handle.shutdown().await?;
        }
        Ok(())
    }

    /// An answer that lists 10,000 children is no router's: the crawl stops within a few
    /// requests and keeps a small checkpoint.
    #[tokio::test]
    async fn an_answer_with_ten_thousand_children_stops_the_crawl() -> TestResult {
        let scratch = TempDir::new()?;
        let faults = FaultInjection::default()
            .help_answer("", listing((0..10_000_usize).map(|n| format!("c{n}"))));
        let (address, handle) = serve(faults).await?;
        let error = stopped(crawl_tuned(address, scratch.path(), |_| {}).await)?;
        assert!(matches!(error, CompleteError::TooLarge), "{error}");
        assert_eq!(help_lines(&handle).len(), 1, "only the root was asked");
        assert!(!scratch.path().join("tree.json").exists());
        let kept = fs::metadata(scratch.path().join("checkpoint.json"))?.len();
        assert!(kept < 1_000, "the checkpoint is {kept} bytes");
        handle.shutdown().await?;
        Ok(())
    }

    /// A syntax hint of 900 KB is not stored: the crawl stops with the same typed error.
    #[tokio::test]
    async fn a_huge_hint_stops_the_crawl() -> TestResult {
        let scratch = TempDir::new()?;
        let faults = FaultInjection::default()
            .help_answer("", json!({"completion": "", "hint": "a".repeat(900_000)}));
        let (address, handle) = serve(faults).await?;
        let error = stopped(crawl_tuned(address, scratch.path(), |_| {}).await)?;
        assert!(matches!(error, CompleteError::TooLarge), "{error}");
        let kept = fs::metadata(scratch.path().join("checkpoint.json"))?.len();
        assert!(kept < 1_000, "the checkpoint is {kept} bytes");
        handle.shutdown().await?;
        Ok(())
    }

    /// Answers that each list the most children a router may, repeated down the tree, grow
    /// the queue without end: the crawl stops when the queue passes its bound, with a small
    /// checkpoint.
    #[tokio::test]
    async fn a_queue_that_keeps_growing_stops_the_crawl() -> TestResult {
        let scratch = TempDir::new()?;
        let wide = || listing((0..500_usize).map(|n| format!("c{n:03}")));
        let faults = (0..40_usize).fold(
            FaultInjection::default().help_answer("", wide()),
            |faults, n| faults.help_answer(format!("c{n:03} "), wide()),
        );
        let (address, handle) = serve(faults).await?;
        let error = stopped(crawl_tuned(address, scratch.path(), |_| {}).await)?;
        assert!(matches!(error, CompleteError::TooLarge), "{error}");
        let asked = help_lines(&handle).len();
        assert!(asked < 60, "{asked} requests before the stop");
        let kept = fs::metadata(scratch.path().join("checkpoint.json"))?.len();
        assert!(kept < 1_000_000, "the checkpoint is {kept} bytes");
        handle.shutdown().await?;
        Ok(())
    }

    /// A stale `.part` file does not decide the mode of the checkpoint or the tree.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stale_part_file_does_not_widen_the_files() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = TempDir::new()?;
        for name in ["checkpoint.part", "tree.part"] {
            let stale = scratch.path().join(name);
            fs::write(&stale, "stale")?;
            fs::set_permissions(&stale, fs::Permissions::from_mode(0o644))?;
        }
        let (address, handle) = serve(FaultInjection::default().help_from_tree()).await?;
        let summary = crawl_tuned(address, scratch.path(), |_| {}).await?;
        assert!(summary.complete, "{summary:?}");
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

    /// A symlink planted at a `.part` name is not followed: the file it points to stays as
    /// it was and the checkpoint is a regular file of its own.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_planted_part_symlink_is_not_followed() -> TestResult {
        use std::os::unix::fs::symlink;

        let scratch = TempDir::new()?;
        let outside = TempDir::new()?;
        let victim = outside.path().join("victim.txt");
        fs::write(&victim, "untouched")?;
        symlink(&victim, scratch.path().join("checkpoint.part"))?;
        symlink(&victim, scratch.path().join("tree.part"))?;
        let (address, handle) = serve(FaultInjection::default().help_from_tree()).await?;
        let summary = crawl_tuned(address, scratch.path(), |_| {}).await?;
        assert!(summary.complete, "{summary:?}");
        assert!(
            fs::read_to_string(&victim)? == "untouched",
            "the file behind the symlink was written"
        );
        for name in ["checkpoint.json", "tree.json"] {
            let kind = fs::symlink_metadata(scratch.path().join(name))?.file_type();
            assert!(
                !kind.is_dir() && !kind.is_symlink(),
                "{name} is a regular file"
            );
        }
        handle.shutdown().await?;
        Ok(())
    }

    /// A checkpoint whose queue holds lines the crawler never builds (a `;`, a newline, a
    /// word of 130 characters) sends none of them; its one safe line is still asked.
    #[tokio::test]
    async fn a_tampered_checkpoint_sends_nothing_but_safe_lines() -> TestResult {
        let scratch = TempDir::new()?;
        let long = "a".repeat(130);
        let queue = ["a;b", "x\ny", long.as_str(), "q\"r", "{s}", "show"]
            .iter()
            .map(|word| json!([[word, word]]))
            .collect::<Vec<_>>();
        fs::write(
            scratch.path().join("checkpoint.json"),
            json!({"requests": 0_u8, "nodes": {}, "queue": queue}).to_string(),
        )?;
        let faults =
            FaultInjection::default().help_answer("show ", json!({"completion": "", "hint": ""}));
        let (address, handle) = serve(faults).await?;
        let summary = crawl_tuned(address, scratch.path(), |_| {}).await?;
        assert!(summary.complete, "{summary:?}");
        assert_eq!(
            help_lines(&handle),
            ["show "],
            "only the safe line reached the router"
        );
        handle.shutdown().await?;
        Ok(())
    }

    /// A tree that never ends is cut at the depth cap: a line of at most `max_depth` words
    /// is asked, and no line of more than the walk's own 14 words, whatever the option says.
    #[tokio::test]
    async fn an_endless_chain_stops_at_the_depth_cap() -> TestResult {
        for (max_depth, asked) in [(3_usize, 4_usize), (14, 15), (40, 15)] {
            let scratch = TempDir::new()?;
            let faults = (0..40_usize).fold(FaultInjection::default(), |faults, n| {
                let mut prefix = (0..n)
                    .map(|word| format!("w{word}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                if n > 0 {
                    prefix.push(' ');
                }
                faults.help_answer(prefix, listing([format!("w{n}")].into_iter()))
            });
            let (address, handle) = serve(faults).await?;
            let summary = crawl_tuned(address, scratch.path(), |options| {
                options.max_depth = max_depth;
            })
            .await?;
            assert!(summary.complete, "{summary:?}");
            assert_eq!(help_lines(&handle).len(), asked, "max_depth {max_depth}");
            handle.shutdown().await?;
        }
        Ok(())
    }
}
