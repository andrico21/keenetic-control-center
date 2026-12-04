//! Step 4 with settings bound to hardware (todo 47): secrets, permissions, radio bands.
//!
//! An included secret stays masked and out of the form, the include needs the review's
//! permission and token, and a source router's own radio bands reach the review.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::http::StatusCode;
    use kcc_testkit::{
        FakeRouter, log_capture,
        model::{Model, Profile},
    };
    use serde_json::json;

    use crate::{
        flow,
        hardware_steps::{
            choose, include_box, indices, plan_text, planned, planted_pin, row, source_file,
            stored, to_review,
        },
        setup,
        support::{outcome::TestResult, page::text},
    };

    /// Todo 47: an included DECT base PIN is planned and stays masked in every page, file,
    /// header and log line; the form names settings by index only.
    #[tokio::test]
    async fn an_included_pin_is_never_shown_or_posted() -> TestResult {
        let secret = planted_pin();
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let (logs, _guard) = log_capture::start();
        let page = to_review(&fixture, &admin, &source_file(&secret)).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let (pin, _) = row(&review, "dect base pin")?;
        for value in review
            .split("name=\"include\" value=\"")
            .skip(1)
            .filter_map(|tail| tail.split('"').next())
        {
            assert!(value.parse::<usize>().is_ok(), "an index, not {value}");
        }
        let saved = fixture
            .post_form(
                &format!("{page}/review"),
                &admin,
                &[("shown", &pin.to_string()), ("include", &pin.to_string())],
            )
            .await?;
        assert_eq!(saved.status(), StatusCode::NO_CONTENT);
        let headers = format!("{:?}", saved.headers());
        let included = text(fixture.get(&page, &admin).await?).await?;
        let (_, pin_row) = row(&included, "dect base pin")?;
        assert!(pin_row.contains("data-fate=\"migrated\""), "{pin_row}");
        let plan = plan_text(&fixture, &admin, &page).await?;
        assert_eq!(
            planned(&plan, "dect base pin")?.map(|[_, reason, _]| reason),
            Some("migration-reason-operator-included".to_owned()),
            "{plan}"
        );
        let report = text(
            fixture
                .get(&format!("{page}/download/report.md"), &admin)
                .await?,
        )
        .await?;
        let record = stored(&fixture, &page)?.1.to_string();
        assert!(!record.contains("nvox"), "the record holds a line's words");
        let shown = [
            page,
            headers,
            review,
            included,
            plan,
            report,
            record,
            logs.text(),
        ];
        for (place, surface) in shown.iter().enumerate() {
            assert!(!surface.contains(&secret), "surface {place} shows the PIN");
        }
        Ok(())
    }

    /// Todo 47: a setting is included by the words of its own line, not by its masked
    /// text. The two differ here: the PIN is masked and is not the line's last word.
    #[tokio::test]
    async fn a_setting_is_included_by_its_own_words() -> TestResult {
        let (secret, tail) = (planted_pin(), format!("{}{}", 61_u8, 552_u16));
        let file = format!(
            "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\nnvox dect base pin {secret} {tail}\n"
        );
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, &file).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let (pin, pin_row) = row(&review, "dect base pin")?;
        assert!(pin_row.contains("data-fate=\"skipped\""), "{pin_row}");
        assert!(!review.contains(&secret), "the PIN is shown");
        let sent = choose(&fixture, &admin, &page, (&[pin], &[pin])).await?;
        assert_eq!(sent, StatusCode::NO_CONTENT);
        let after = text(fixture.get(&page, &admin).await?).await?;
        let (_, included_row) = row(&after, "dect base pin")?;
        assert!(
            !included_row.contains("data-fate=\"skipped\""),
            "{included_row}"
        );
        assert_eq!(include_box(included_row, pin), Some(true), "{included_row}");
        assert!(!after.contains(&secret), "the included PIN is shown");
        Ok(())
    }

    /// Todo 47: the Migrate box of a setting left out for its hardware keeps the review's
    /// permission and CSRF rules.
    #[tokio::test]
    async fn including_needs_the_permission_and_the_token() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, &source_file(&planted_pin())).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let (port, _) = row(&review, "host-2")?;
        let viewer = fixture.login("viewer").await?;
        let refused = choose(&fixture, &viewer, &page, (&[port], &[port])).await?;
        assert_eq!(refused, StatusCode::FORBIDDEN, "a viewer");
        let forged = fixture
            .post_without_token(
                &format!("{page}/review"),
                &admin,
                &format!("shown={port}&include={port}"),
            )
            .await?;
        assert_eq!(forged.status(), StatusCode::FORBIDDEN, "no CSRF token");
        let (_, record) = stored(&fixture, &page)?;
        assert_eq!(
            indices(&record, "included"),
            Vec::<usize>::new(),
            "{record}"
        );
        Ok(())
    }

    /// Todo 47: a radio whose bands the source router reports differ from the target's is
    /// left out and says so, because the source router's own bands reach the planner.
    #[tokio::test]
    async fn a_source_radio_on_other_bands_differs() -> TestResult {
        let source = FakeRouter::builder(Profile::latest(Model::Kn1010))
            .show_fixture("interface/bands", json!({"WifiMaster0": "6"}));
        let target = FakeRouter::builder(Profile::default())
            .show_fixture("interface/bands", json!({"WifiMaster0": "2.4"}));
        let fixture = setup::with_routers("router", source, target).await?;
        let client = fixture.registry().client("giga").await?;
        for line in [
            "interface WifiMaster0 description host-3",
            "system configuration save",
        ] {
            drop(client.parse(line).await?);
        }
        let admin = fixture.login("admin").await?;
        let page = flow::to_review(&fixture, &admin).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let (index, radio_row) = row(&review, "host-3")?;
        assert!(
            radio_row.contains("data-evidence=\"migration-evidence-differs\""),
            "{radio_row}"
        );
        assert!(radio_row.contains("data-fate=\"skipped\""), "{radio_row}");
        assert_eq!(include_box(radio_row, index), Some(false), "{radio_row}");
        Ok(())
    }
}
