//! Step 4 with settings that differ only in their last word (todo 47): one Migrate box
//! includes one setting, the choice survives another round, and a new target starts over.
//!
//! The review names a setting by its number in the source, and the plan includes exactly
//! the settings whose boxes are checked.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use axum::http::StatusCode;

    use crate::{
        hardware_steps::{
            choose, include_box, indices, plan_text, planned, row, stored, to_review,
        },
        setup,
        support::{outcome::TestResult, page::text},
    };

    /// Two phone ports and a radio with three keyword-only flag lines: settings that differ
    /// only in their last word, none of which the target has.
    const SIBLINGS: &str = "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\nnvox fxs port 1\nnvox fxs port 2\ninterface WifiMaster7\n up\n tx-burst\n spatial-reuse\n!\n";

    /// The needles of the five settings of [`SIBLINGS`].
    const NEEDLES: [&str; 5] = [
        "fxs port 1",
        "fxs port 2",
        "WifiMaster7 up",
        "WifiMaster7 tx-burst",
        "WifiMaster7 spatial-reuse",
    ];

    /// The review's source indices of [`NEEDLES`], in order.
    fn numbers(review: &str) -> TestResult<Vec<usize>> {
        NEEDLES
            .iter()
            .map(|needle| row(review, needle).map(|(index, _)| index))
            .collect()
    }

    /// The disposition of each of [`NEEDLES`] in the plan, in order.
    fn dispositions(plan: &str) -> TestResult<Vec<String>> {
        NEEDLES
            .iter()
            .map(|needle| {
                planned(plan, needle)?
                    .map(|[disposition, ..]| disposition)
                    .ok_or_else(|| format!("no plan item for {needle}").into())
            })
            .collect()
    }

    /// Todo 47: ticking one box includes that setting and no other, in every group.
    ///
    /// The plan, the review and the stored record agree, a second round keeps the first
    /// tick, and unticking it leaves the setting out again.
    #[tokio::test]
    async fn ticking_one_row_changes_that_row_only() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, SIBLINGS).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let all = numbers(&review)?;
        for (needle, index) in NEEDLES.iter().zip(&all) {
            let (_, markup) = row(&review, needle)?;
            assert_eq!(include_box(markup, *index), Some(false), "{needle}");
            assert!(markup.contains("data-fate=\"skipped\""), "{needle}");
        }

        for tick in [0_usize, 2] {
            let chosen = [*all.get(tick).ok_or("no row")?];
            let sent = choose(&fixture, &admin, &page, (&all, &chosen)).await?;
            assert_eq!(sent, StatusCode::NO_CONTENT);
            assert_eq!(indices(&stored(&fixture, &page)?.1, "included"), chosen);
            let plan = plan_text(&fixture, &admin, &page).await?;
            let expected = (0..NEEDLES.len())
                .map(|position| {
                    if position == tick {
                        "copy"
                    } else {
                        "skip-hardware"
                    }
                    .to_owned()
                })
                .collect::<Vec<_>>();
            assert_eq!(dispositions(&plan)?, expected, "tick {tick}: {plan}");
            let shown = text(fixture.get(&page, &admin).await?).await?;
            for (position, (needle, index)) in NEEDLES.iter().zip(&all).enumerate() {
                let (_, markup) = row(&shown, needle)?;
                assert_eq!(
                    markup.contains("data-fate=\"skipped\""),
                    position != tick,
                    "tick {tick}, row {needle}: {markup}"
                );
                assert_eq!(
                    include_box(markup, *index),
                    Some(position == tick),
                    "tick {tick}, row {needle}"
                );
            }
        }

        let both = [*all.first().ok_or("no row")?, *all.get(2).ok_or("no row")?];
        assert_eq!(
            choose(&fixture, &admin, &page, (&all, &both)).await?,
            StatusCode::NO_CONTENT
        );
        let plan = plan_text(&fixture, &admin, &page).await?;
        assert_eq!(
            dispositions(&plan)?,
            [
                "copy",
                "skip-hardware",
                "copy",
                "skip-hardware",
                "skip-hardware"
            ],
            "a second round keeps the first tick: {plan}"
        );
        let none = choose(&fixture, &admin, &page, (&all, &[])).await?;
        assert_eq!(none, StatusCode::NO_CONTENT);
        assert_eq!(
            indices(&stored(&fixture, &page)?.1, "included"),
            Vec::<usize>::new()
        );
        Ok(())
    }

    /// Todo 47: choosing the target again starts the choices over.
    ///
    /// An include approved for one target must never apply to another.
    #[tokio::test]
    async fn a_changed_target_clears_the_includes() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, SIBLINGS).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let all = numbers(&review)?;
        let chosen = [*all.first().ok_or("no row")?];
        assert_eq!(
            choose(&fixture, &admin, &page, (&all, &chosen)).await?,
            StatusCode::NO_CONTENT
        );
        assert_eq!(indices(&stored(&fixture, &page)?.1, "included"), chosen);
        let back = fixture
            .post_form(&format!("{page}/back"), &admin, &[("step", "target")])
            .await?;
        assert!(back.status().is_success(), "{}", back.status());
        let again = fixture
            .post_form(&format!("{page}/target"), &admin, &[("router", "ultra")])
            .await?;
        assert!(again.status().is_success(), "{}", again.status());
        let record = stored(&fixture, &page)?.1;
        assert_eq!(
            indices(&record, "included"),
            Vec::<usize>::new(),
            "{record}"
        );
        Ok(())
    }
}
