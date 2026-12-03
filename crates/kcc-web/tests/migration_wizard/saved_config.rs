//! The wizard's first step reads the file a real router sends (CRLF endings, a checksum).
//!
//! It takes the file from an upload, a stored backup and a router, and refuses a file whose
//! digest differs with its cause.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::http::StatusCode;
    use fluent_bundle::FluentArgs;
    use kcc_i18n::{bundle::tr, keys, locale::Locale};
    use kcc_testkit::{
        FaultInjection, log_capture,
        saved_config::{self, digest, real_shape, split, with_checksum},
    };
    use secrecy::SecretString;

    use crate::{
        redirected, setup, start,
        support::{
            outcome::TestResult,
            page::{en, html, text},
        },
    };

    /// Todo 42: a run's source step takes a real router's file from a file, a backup and a router.
    ///
    /// The run goes on to its target with the text it sealed: nothing between the download
    /// and the check changed a byte.
    #[tokio::test]
    async fn a_real_shape_file_is_taken_from_a_file_a_backup_and_a_router() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let file = real_shape(
            &saved_config::header("Keenetic Giga", "4.3.0"),
            "interface Bridge19\n description migrated-office\n!\n",
        );
        let info = fixture.backup_store()?.create(
            "giga",
            "real-shape",
            &SecretString::from(file.clone()),
        )?;
        let backup = format!("giga/{}", info.name);
        for (kind, fields, upload) in [
            ("file", vec![("kind", "file")], Some(&file)),
            (
                "backup",
                vec![("kind", "backup"), ("backup", &backup)],
                None,
            ),
            ("router", vec![("kind", "router"), ("router", "giga")], None),
        ] {
            let page = start(&fixture, &admin).await?;
            let source = fixture
                .post_multipart(
                    &format!("{page}/source"),
                    &admin,
                    (&fields, upload.map(String::as_str)),
                )
                .await?;
            assert_eq!(redirected(&source)?, page, "the {kind} source is read");
            let target = fixture
                .post_form(&format!("{page}/target"), &admin, &[("router", "ultra")])
                .await?;
            assert_eq!(
                redirected(&target)?,
                page,
                "the {kind} source is read again"
            );
        }
        Ok(())
    }

    /// Todo 42: each of three bad files is refused naming its own cause.
    ///
    /// A file whose digest differs, a file whose digest is of LF-normalised text and a file
    /// that does not parse each leave one WARN.
    #[tokio::test]
    async fn each_refusal_names_its_cause_and_is_logged_once() -> TestResult {
        let (captured, _guard) = log_capture::start();
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let file = saved_config::committed()?;
        let (_, body) = split(&file);
        let normalised = with_checksum(&file, &digest(body.replace("\r\n", "\n").as_bytes()));
        let unparsable = real_shape(
            &saved_config::header("Keenetic Ultra", "5.1.10"),
            "interface Bridge0\n description x\n   up\n",
        );
        let bad_line = saved_config::HEADER_ORDER.len().saturating_add(3);
        let mut args = FluentArgs::new();
        args.set("line", bad_line);
        let parse = html(&tr(
            Locale::En,
            keys::WEB_MIGRATE_SOURCE_ERROR_PARSE,
            Some(&args),
        ));
        let cases = [
            (
                with_checksum(&file, &"0".repeat(32)),
                en(keys::WEB_MIGRATE_SOURCE_ERROR_DIGEST),
                "digest_differs",
            ),
            (
                normalised,
                en(keys::WEB_MIGRATE_SOURCE_ERROR_DIGEST),
                "digest_differs",
            ),
            (unparsable, parse, "does_not_parse"),
        ];
        for (sent, message, cause) in cases {
            let page = start(&fixture, &admin).await?;
            let refused = fixture
                .post_multipart(
                    &format!("{page}/source"),
                    &admin,
                    (&[("kind", "file")], Some(&sent)),
                )
                .await?;
            assert_eq!(
                refused.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{cause}"
            );
            let shown = text(refused).await?;
            assert!(shown.contains(&message), "{cause}: {shown}");
        }
        let warned: Vec<String> = captured
            .lines_at("WARN")
            .into_iter()
            .filter(|line| line.contains("configuration refused"))
            .collect();
        assert_eq!(warned.len(), 3, "one WARN per refusal: {warned:?}");
        for (line, cause) in
            warned
                .iter()
                .zip(["digest_differs", "digest_differs", "does_not_parse"])
        {
            assert!(
                line.contains(&format!("cause=\"{cause}\"")) && line.contains("path=\"upload\""),
                "{line}"
            );
        }
        assert!(
            warned
                .get(2)
                .is_some_and(|logged| logged.contains(&format!("line={bad_line}"))),
            "the line number: {warned:?}"
        );
        assert!(
            !captured.text().contains("description x"),
            "no text in the log"
        );
        Ok(())
    }

    /// Todo 42: a router whose file has another digest than its text is refused with that
    /// cause, and the WARN names the router and the path kind.
    #[tokio::test]
    async fn a_router_file_with_another_digest_is_refused() -> TestResult {
        let (captured, _guard) = log_capture::start();
        let wrong = with_checksum(&saved_config::committed()?, &"a".repeat(32));
        let faults = FaultInjection::default().config_answers_text("startup-config.txt", wrong);
        let fixture = setup::with_target_faults(faults).await?;
        let admin = fixture.login("admin").await?;
        let page = start(&fixture, &admin).await?;
        let refused = fixture
            .post_multipart(
                &format!("{page}/source"),
                &admin,
                (&[("kind", "router"), ("router", "ultra")], None),
            )
            .await?;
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
            warn.contains("path=\"router\"") && warn.contains("router=\"ultra\""),
            "{warn}"
        );
        Ok(())
    }

    /// Todo 42: a file with bare CR endings is refused at the source step, not taken as an
    /// empty source.
    ///
    /// The answer is 422 with the cause named, and ONE WARN carries a cause class, the path
    /// kind and the line, and no text of the file.
    #[tokio::test]
    async fn a_file_with_bare_cr_endings_is_refused_with_one_warning() -> TestResult {
        let (captured, _guard) = log_capture::start();
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let sent = saved_config::committed()?.replace("\r\n", "\r");
        let page = start(&fixture, &admin).await?;
        let refused = fixture
            .post_multipart(
                &format!("{page}/source"),
                &admin,
                (&[("kind", "file")], Some(&sent)),
            )
            .await?;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let mut args = FluentArgs::new();
        args.set("line", 1_usize);
        let message = html(&tr(
            Locale::En,
            keys::WEB_MIGRATE_SOURCE_ERROR_PARSE,
            Some(&args),
        ));
        let shown = text(refused).await?;
        assert!(shown.contains(&message), "the cause is named: {shown}");
        let warned: Vec<String> = captured
            .lines_at("WARN")
            .into_iter()
            .filter(|line| line.contains("configuration refused"))
            .collect();
        assert_eq!(warned.len(), 1, "one WARN: {warned:?}");
        let warn = warned.first().ok_or("one WARN")?;
        assert!(
            warn.contains("cause=\"does_not_parse\"")
                && warn.contains("path=\"upload\"")
                && warn.contains("line=1"),
            "{warn}"
        );
        assert!(
            !captured.text().contains("$$$") && !captured.text().contains("Md5"),
            "no text of the file in the log"
        );
        Ok(())
    }
}
