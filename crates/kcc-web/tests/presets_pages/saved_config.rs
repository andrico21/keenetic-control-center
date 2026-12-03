//! A new preset reads the file a real router sends (CRLF endings, a checksum over the raw body).
//!
//! Every source takes it, and a file whose digest differs is refused with its cause and one
//! WARN that holds no value.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::{http::StatusCode, response::Response};
    use kcc_i18n::keys;
    use kcc_rci::ConfigKind;
    use kcc_testkit::{
        FaultInjection, log_capture,
        saved_config::{self, stated, with_checksum},
    };
    use secrecy::{ExposeSecret as _, SecretString};

    use crate::{
        flow::{DNS_LINES, redirected, seed},
        setup,
        support::{
            outcome::TestResult,
            page::{en, text},
            web::{Browser, Fixture},
        },
    };

    /// Posts the new-preset source form of `kind` with `fields`, and `file` as the file.
    async fn read(
        fixture: &Fixture,
        browser: &Browser,
        fields: &[(&str, &str)],
        file: Option<&str>,
    ) -> TestResult<Response> {
        fixture
            .post_multipart("/ui/presets/new", browser, (fields, file))
            .await
    }

    /// Todo 42: the file a real router sends is taken from an uploaded file, a stored
    /// backup (kept byte for byte) and the router itself.
    #[tokio::test]
    async fn a_real_shape_file_is_read_from_a_file_a_backup_and_a_router() -> TestResult {
        let fixture = setup::fixture().await?;
        seed(&fixture, "prod-1", &DNS_LINES).await?;
        let admin = fixture.login("admin").await?;
        let file = saved_config::committed()?;

        let uploaded = read(&fixture, &admin, &[("kind", "file")], Some(&file)).await?;
        assert!(
            redirected(&uploaded)?.starts_with("/ui/presets/new/"),
            "an uploaded file is read"
        );

        let store = fixture.backup_store()?;
        let info = store.create("prod-1", "real-shape", &SecretString::from(file.clone()))?;
        assert_eq!(
            store.get("prod-1", &info.name)?.expose_secret(),
            &file,
            "the backup keeps the exact bytes, CRLF included"
        );
        let value = format!("prod-1/{}", info.name);
        let stored = read(
            &fixture,
            &admin,
            &[("kind", "backup"), ("backup", &value)],
            None,
        )
        .await?;
        assert!(
            redirected(&stored)?.starts_with("/ui/presets/new/"),
            "a stored backup is read"
        );

        let client = fixture.registry().client("prod-1").await?;
        let download = client.download_config(ConfigKind::Startup).await?;
        let sent = String::from_utf8(download.expose_secret().to_vec())?;
        assert!(sent.contains("\r\n"), "the router sends CRLF endings");
        let router = read(
            &fixture,
            &admin,
            &[("kind", "router"), ("router", "prod-1")],
            None,
        )
        .await?;
        assert!(
            redirected(&router)?.starts_with("/ui/presets/new/"),
            "the router's own file is read"
        );
        Ok(())
    }

    /// Todo 42: an uploaded file whose digest differs is refused naming that cause, with
    /// one WARN for the refusal; the line holds neither the digest nor the text.
    #[tokio::test]
    async fn an_uploaded_file_with_another_digest_is_refused_with_one_warning() -> TestResult {
        let (captured, _guard) = log_capture::start();
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let file = saved_config::committed()?;
        let stated = stated(&file).ok_or("no checksum")?.to_owned();
        let wrong = with_checksum(&file, &"0".repeat(32));

        let refused = read(&fixture, &admin, &[("kind", "file")], Some(&wrong)).await?;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let shown = text(refused).await?;
        assert!(
            shown.contains(&en(keys::WEB_MIGRATE_SOURCE_ERROR_DIGEST)),
            "the cause is named: {shown}"
        );
        let warned: Vec<String> = captured
            .lines_at("WARN")
            .into_iter()
            .filter(|line| line.contains("configuration refused"))
            .collect();
        assert_eq!(warned.len(), 1, "one WARN: {warned:?}");
        let warn = warned.first().ok_or("one WARN")?;
        assert!(
            warn.contains("cause=\"digest_differs\"") && warn.contains("path=\"upload\""),
            "{warn}"
        );
        let all = captured.text();
        assert!(
            !all.contains(&stated) && !all.contains(&"0".repeat(32)) && !all.contains("dns-proxy"),
            "no digest and no text in the log"
        );
        Ok(())
    }

    /// Todo 42: a router that sends a file whose digest differs is refused the same way,
    /// naming the router and the path kind.
    #[tokio::test]
    async fn a_router_file_with_another_digest_is_refused_with_one_warning() -> TestResult {
        let (captured, _guard) = log_capture::start();
        let wrong = with_checksum(&saved_config::committed()?, &"f".repeat(32));
        let faults = FaultInjection::default().config_answers_text("startup-config.txt", wrong);
        let fixture = setup::with_faults(faults).await?;
        let admin = fixture.login("admin").await?;
        let fields = [("kind", "router"), ("router", "lab-1")];

        let refused = read(&fixture, &admin, &fields, None).await?;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            text(refused)
                .await?
                .contains(&en(keys::WEB_MIGRATE_SOURCE_ERROR_DIGEST)),
            "the cause is named"
        );
        let warned: Vec<String> = captured
            .lines_at("WARN")
            .into_iter()
            .filter(|line| line.contains("configuration refused"))
            .collect();
        assert_eq!(warned.len(), 1, "one WARN: {warned:?}");
        let warn = warned.first().ok_or("one WARN")?;
        assert!(
            warn.contains("cause=\"digest_differs\"")
                && warn.contains("path=\"router\"")
                && warn.contains("router=\"lab-1\""),
            "{warn}"
        );
        Ok(())
    }
}
