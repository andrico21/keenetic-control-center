//! Step 4 with settings bound to hardware (todo 47).
//!
//! Each says what the target answered, one left out for its hardware can be migrated
//! anyway, and the choice is kept by source index and planned by the setting's own words.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use std::fs;

    use axum::http::StatusCode;
    use kcc_i18n::keys;
    use serde_json::json;

    use crate::{
        hardware_steps::{
            choose, include_box, indices, plan_text, planned, planted_pin, row, source_file,
            stored, to_review,
        },
        setup,
        support::{
            outcome::TestResult,
            page::{en_with, text},
        },
    };

    /// Todo 47: a port the target lacks shows the answer and an unchecked Migrate box.
    ///
    /// A forged box for the packet capture is ignored, and an included port is planned with
    /// its reason through a second, trimmed round.
    #[tokio::test]
    async fn a_port_the_target_lacks_can_be_included_and_stays_included() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, &source_file(&planted_pin())).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let (bridge, bridge_row) = row(&review, "host-1")?;
        let (port, port_row) = row(&review, "host-2")?;
        let (capture, capture_row) = row(&review, "monitor capture")?;
        let (pin, pin_row) = row(&review, "dect base pin")?;
        assert!(port_row.contains("data-fate=\"skipped\""), "{port_row}");
        assert!(
            port_row.contains("data-evidence=\"migration-evidence-target-lacks\""),
            "{port_row}"
        );
        assert_eq!(include_box(port_row, port), Some(false), "{port_row}");
        assert!(
            pin_row.contains("data-evidence=\"migration-evidence-not-asked\""),
            "{pin_row}"
        );
        assert_eq!(include_box(pin_row, pin), Some(false), "{pin_row}");
        assert_eq!(include_box(capture_row, capture), None, "{capture_row}");
        assert!(!capture_row.contains("data-evidence"), "{capture_row}");
        assert_eq!(include_box(bridge_row, bridge), Some(true), "{bridge_row}");
        assert!(!bridge_row.contains("data-evidence"), "{bridge_row}");
        let counts = en_with(
            keys::WEB_MIGRATE_REVIEW_HARDWARE,
            &[("total", "2"), ("count", "1")],
        );
        assert!(review.contains(&counts), "the counts: {review}");
        let form = review
            .split_once("<form class=\"wizard-review\"")
            .and_then(|(_, rest)| rest.split_once("</form>"))
            .map(|(form, _)| form)
            .ok_or("no review form")?;
        assert!(
            form.contains(&format!("action=\"{page}/review\"")) && form.contains("method=\"post\""),
            "the form posts without a script: {form}"
        );
        assert!(
            form.contains(&format!(
                "<input type=\"checkbox\" name=\"include\" value=\"{port}\""
            )),
            "the box is a plain control of the form: {form}"
        );

        let all = [bridge, port, capture, pin];
        let sent = choose(&fixture, &admin, &page, (&all, &[bridge, port, capture])).await?;
        assert_eq!(sent, StatusCode::NO_CONTENT);
        let record = stored(&fixture, &page)?.1;
        assert_eq!(indices(&record, "included"), [port], "{record}");
        assert_eq!(
            indices(&record, "excluded"),
            Vec::<usize>::new(),
            "{record}"
        );
        let included = [
            "copy".to_owned(),
            "migration-reason-operator-included".to_owned(),
            "migration-evidence-target-lacks".to_owned(),
        ];
        let plan = plan_text(&fixture, &admin, &page).await?;
        assert_eq!(planned(&plan, "host-2")?, Some(included.clone()), "{plan}");
        assert_eq!(
            planned(&plan, "monitor capture")?.map(|[disposition, ..]| disposition),
            Some("skip-hardware".to_owned()),
            "the forged box changed nothing: {plan}"
        );

        let second = choose(&fixture, &admin, &page, (&[bridge], &[])).await?;
        assert_eq!(second, StatusCode::NO_CONTENT);
        let trimmed = stored(&fixture, &page)?.1;
        assert_eq!(indices(&trimmed, "excluded"), [bridge], "{trimmed}");
        assert_eq!(indices(&trimmed, "included"), [port], "{trimmed}");
        let replanned = plan_text(&fixture, &admin, &page).await?;
        assert_eq!(
            planned(&replanned, "host-1")?,
            None,
            "the bridge is left out"
        );
        assert_eq!(
            planned(&replanned, "host-2")?,
            Some(included),
            "{replanned}"
        );
        let shown = text(fixture.get(&page, &admin).await?).await?;
        let (_, kept_row) = row(&shown, "host-2")?;
        assert!(kept_row.contains("data-fate=\"migrated\""), "{kept_row}");
        assert_eq!(include_box(kept_row, port), Some(true), "{kept_row}");

        Ok(())
    }

    /// Todo 47: a record of the earlier format opens, and an include is undone by the box.
    ///
    /// A bridge left out stays left out meanwhile.
    #[tokio::test]
    async fn an_older_record_opens_and_an_include_can_be_undone() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, &source_file(&planted_pin())).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let (bridge, _) = row(&review, "host-1")?;
        let (port, _) = row(&review, "host-2")?;
        let sent = choose(&fixture, &admin, &page, (&[bridge, port], &[port])).await?;
        assert_eq!(sent, StatusCode::NO_CONTENT);
        let (file, mut older) = stored(&fixture, &page)?;
        let removed = older
            .as_object_mut()
            .ok_or("no record object")?
            .remove("included");
        assert_eq!(removed, Some(json!([port])), "the record kept the include");
        fs::write(&file, serde_json::to_vec(&older)?)?;
        let opened = fixture.get(&page, &admin).await?;
        assert_eq!(opened.status(), StatusCode::OK, "an older record opens");
        let reopened = text(opened).await?;
        let (_, port_row) = row(&reopened, "host-2")?;
        assert_eq!(include_box(port_row, port), Some(false), "{port_row}");
        assert!(port_row.contains("data-fate=\"skipped\""), "{port_row}");

        let again = choose(&fixture, &admin, &page, (&[port], &[port])).await?;
        assert_eq!(again, StatusCode::NO_CONTENT);
        assert_eq!(indices(&stored(&fixture, &page)?.1, "included"), [port]);
        let unchecked = choose(&fixture, &admin, &page, (&[port], &[])).await?;
        assert_eq!(unchecked, StatusCode::NO_CONTENT);
        let (_, record) = stored(&fixture, &page)?;
        assert_eq!(
            indices(&record, "included"),
            Vec::<usize>::new(),
            "{record}"
        );
        assert_eq!(indices(&record, "excluded"), [bridge], "{record}");
        Ok(())
    }
}
