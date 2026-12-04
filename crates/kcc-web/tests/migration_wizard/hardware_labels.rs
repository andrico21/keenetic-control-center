//! Step 4 with settings bound to hardware: how the review names its rows and counts them.
//!
//! Every row shows its item number, the number `--include` and `--exclude` take; every
//! Migrate box is named by that number and the setting; a box on a setting left out for its
//! hardware says it migrates anyway; and the sentence above the table counts what the target
//! answered, with each count readable by machines.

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
        FakeRouter,
        model::{Model, Profile},
    };
    use serde_json::json;

    use crate::{
        flow,
        hardware_steps::{choose, planted_pin, row, source_file, to_review},
        setup,
        support::{outcome::TestResult, page::text},
    };

    /// The value of the attribute `name` of the first element of `html` that has it.
    fn attribute<'html>(html: &'html str, name: &str) -> Option<&'html str> {
        let (_, tail) = html.split_once(&format!(" {name}=\""))?;
        tail.split('"').next()
    }

    /// The text of the label of the row's Migrate box.
    fn box_label(markup: &str) -> Option<&str> {
        let (_, after_box) = markup.split_once("name=\"include\"")?;
        let (_, label) = after_box.split_once("<span>")?;
        label.split("</span>").next()
    }

    /// The counts of the sentence above the review's table: bound, left out, the target
    /// lacks, not checked, other bands.
    fn counts(review: &str) -> Option<[String; 5]> {
        let (_, tail) = review.split_once("<p class=\"page__text\" data-bound=\"")?;
        let tag = tail.split('>').next()?;
        let head = format!(" data-bound=\"{tag}");
        let read = |name: &str| attribute(&head, name).map(str::to_owned);
        Some([
            read("data-bound")?,
            read("data-left-out")?,
            read("data-lacks")?,
            read("data-not-checked")?,
            read("data-other-bands")?,
        ])
    }

    /// Todo 47: a row shows its item number, and its box is named by the number and the
    /// setting, never by a secret.
    #[tokio::test]
    async fn every_row_shows_its_item_number_and_a_box_named_by_it() -> TestResult {
        let secret = planted_pin();
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, &source_file(&secret)).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        for needle in ["host-1", "host-2", "dect base pin", "monitor capture"] {
            let (index, markup) = row(&review, needle)?;
            assert_eq!(
                attribute(markup, "data-item"),
                Some(index.to_string().as_str()),
                "{needle}: the row shows its number: {markup}"
            );
            if markup.contains("name=\"include\"") {
                let name = attribute(markup, "aria-label").ok_or("an unnamed box")?;
                assert!(name.contains(&format!("#{index}")), "{needle}: {name}");
                assert!(!name.contains(&secret), "{needle} names the PIN");
            }
        }
        let (_, port) = row(&review, "host-2")?;
        let name = attribute(port, "aria-label").ok_or("an unnamed box")?;
        assert!(
            name.contains("GigabitEthernet0/9 description"),
            "the name carries the setting without its value: {name}"
        );
        assert!(
            !name.contains("host-2"),
            "the name stops before the last word of the line: {name}"
        );
        Ok(())
    }

    /// Todo 47: the box of a setting left out for its hardware says it migrates anyway,
    /// where a setting the plan migrates keeps the plain word; ticking changes neither.
    #[tokio::test]
    async fn the_box_of_a_hardware_row_says_anyway_and_a_copy_row_does_not() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, &source_file(&planted_pin())).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        let (_, copy) = row(&review, "host-1")?;
        let (port, hardware) = row(&review, "host-2")?;
        let plain = box_label(copy).ok_or("no box on the copy row")?;
        let anyway = box_label(hardware).ok_or("no box on the hardware row")?;
        assert_ne!(plain, anyway, "the two boxes read alike");
        let (bridge, _) = row(&review, "host-1")?;
        let sent = choose(&fixture, &admin, &page, (&[bridge, port], &[bridge, port])).await?;
        assert_eq!(sent, StatusCode::NO_CONTENT);
        let ticked = text(fixture.get(&page, &admin).await?).await?;
        let (_, after) = row(&ticked, "host-2")?;
        assert_eq!(
            box_label(after),
            Some(anyway),
            "an included row keeps its box"
        );
        Ok(())
    }

    /// Todo 47: the sentence counts the settings bound to hardware, those left out, and why,
    /// from what the target answered.
    ///
    /// The source has a port the target lacks and a DECT base the target was not asked
    /// about; including the port leaves one setting out.
    #[tokio::test]
    async fn the_sentence_counts_what_is_left_out_and_why() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let page = to_review(&fixture, &admin, &source_file(&planted_pin())).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        assert_eq!(
            counts(&review),
            Some(["2", "2", "1", "1", "0"].map(str::to_owned)),
            "{review}"
        );
        let (bridge, _) = row(&review, "host-1")?;
        let (port, _) = row(&review, "host-2")?;
        let (pin, _) = row(&review, "dect base pin")?;
        let sent = choose(
            &fixture,
            &admin,
            &page,
            (&[bridge, port, pin], &[bridge, port]),
        )
        .await?;
        assert_eq!(sent, StatusCode::NO_CONTENT);
        let after = text(fixture.get(&page, &admin).await?).await?;
        assert_eq!(
            counts(&after),
            Some(["2", "1", "0", "1", "0"].map(str::to_owned)),
            "{after}"
        );
        Ok(())
    }

    /// Todo 47: a source with nothing bound to hardware has no such sentence.
    #[tokio::test]
    async fn a_source_without_hardware_has_no_sentence() -> TestResult {
        let fixture = setup::fixture().await?;
        let admin = fixture.login("admin").await?;
        let file = "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\ninterface Bridge19\n description host-1\n!\n";
        let page = to_review(&fixture, &admin, file).await?;
        let review = text(fixture.get(&page, &admin).await?).await?;
        assert_eq!(counts(&review), None, "{review}");
        Ok(())
    }

    /// Todo 47: a radio on other bands is counted as such.
    #[tokio::test]
    async fn a_radio_on_other_bands_is_counted_as_such() -> TestResult {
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
        let found = counts(&review).ok_or("no sentence")?;
        let [bound, left, lacks, unchecked, other] = found;
        assert!(bound.parse::<usize>()? >= 1, "{review}");
        assert_eq!(other, "1", "{review}");
        assert_eq!(
            lacks.parse::<usize>()? + unchecked.parse::<usize>()? + 1,
            left.parse::<usize>()?
        );
        Ok(())
    }
}
