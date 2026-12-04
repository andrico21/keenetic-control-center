//! The Markdown and HTML migration reports print each item's number.
//!
//! `--include` and `--exclude` take the item number, the `source_index` the JSON report
//! carries. A report an operator reads must show the same number, in every language.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use core::error::Error;

    use kcc_i18n::locale::Locale;
    use kcc_migrate::report::MigrationReport;

    /// Numbers no position in the list has, so a count of rows cannot pass for them. The
    /// `before` text has no digit.
    const NUMBERS: [usize; 3] = [7, 40, 1203];

    /// A report whose items carry `NUMBERS`, one of them with hardware evidence.
    fn report() -> Result<MigrationReport, Box<dyn Error>> {
        let items = NUMBERS
            .iter()
            .enumerate()
            .map(|(position, number)| {
                serde_json::json!({
                    "source_index": number, "disposition": "skip-hardware",
                    "before": format!("interface Bridge{} up", "x".repeat(position.saturating_add(1))),
                    "after": null, "reason": "r",
                    "evidence": (position == 1).then_some("migration-evidence-target-lacks")
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::from_value(serde_json::json!({
            "schema_version": 1_u32, "plan_id": "p", "counts": {}, "hardware_bound": 1_usize,
            "items": items, "target_not_clean": false, "residual": []
        }))?)
    }

    /// The decimal numbers in `text`, in order.
    fn numbers_in(text: &str) -> Vec<usize> {
        text.split(|character: char| !character.is_ascii_digit())
            .filter(|run| !run.is_empty())
            .filter_map(|run| run.parse().ok())
            .collect()
    }

    /// `text` without the spans that open with `open` and end with `close`.
    fn without_spans(text: &str, open: &str, close: &str) -> String {
        let mut kept = String::new();
        let mut rest = text;
        while let Some((before, from)) = rest.split_once(open) {
            kept.push_str(before);
            kept.push(' ');
            rest = from.split_once(close).map_or("", |(_, after)| after);
        }
        kept.push_str(rest);
        kept
    }

    /// Todo 47 follow-up: every item line of the Markdown report names its item number.
    ///
    /// The number is the item's `source_index` (not its place in the list), it is the only
    /// number on the line outside the command's code span, and it is there in every
    /// language.
    #[test]
    fn markdown_prints_each_items_source_index() -> Result<(), Box<dyn Error>> {
        let report = report()?;
        for locale in Locale::ALL {
            let markdown = report.to_markdown(locale);
            let printed = markdown
                .lines()
                .filter(|line| line.starts_with("- `interface Bridge"))
                .map(|line| numbers_in(&without_spans(line, "`", "`")))
                .collect::<Vec<_>>();
            let expected = NUMBERS
                .iter()
                .map(|number| vec![*number])
                .collect::<Vec<_>>();
            assert_eq!(printed, expected, "{}", locale.tag());
        }
        Ok(())
    }

    /// Todo 47 follow-up: every item of the HTML report names its item number.
    ///
    /// The number is in the item's own text and in the `value` of its list marker, so the
    /// marker of an ordered list does not show another number.
    #[test]
    fn html_prints_each_items_source_index() -> Result<(), Box<dyn Error>> {
        let report = report()?;
        for locale in Locale::ALL {
            let html = report.to_html(locale)?;
            let items = html
                .split("<li")
                .skip(1)
                .filter(|chunk| chunk.contains("<code>interface Bridge"))
                .map(|chunk| {
                    let (marker, rest) = chunk.split_once('>').unwrap_or_default();
                    let item = rest.split("</li>").next().unwrap_or_default();
                    let text = without_spans(item, "<code>", "</code>");
                    (
                        numbers_in(marker),
                        numbers_in(&without_spans(&text, "<", ">")),
                    )
                })
                .collect::<Vec<_>>();
            let expected = NUMBERS
                .iter()
                .map(|number| (vec![*number], vec![*number]))
                .collect::<Vec<_>>();
            assert_eq!(items, expected, "{}", locale.tag());
        }
        Ok(())
    }

    /// Todo 47 follow-up: the numbers of the Markdown and HTML reports are the JSON report's
    /// `source_index` values, the numbers `--include` and `--exclude` take.
    #[test]
    fn the_printed_numbers_are_the_json_reports_source_indices() -> Result<(), Box<dyn Error>> {
        let report = report()?;
        let json: serde_json::Value = serde_json::from_str(&report.to_json()?)?;
        let indices = json
            .get("items")
            .and_then(serde_json::Value::as_array)
            .ok_or("no items")?
            .iter()
            .filter_map(|item| item.get("source_index").and_then(serde_json::Value::as_u64))
            .collect::<Vec<_>>();
        assert_eq!(indices, [7, 40, 1203]);
        let markdown = report.to_markdown(Locale::En);
        let printed = markdown
            .lines()
            .filter(|line| line.starts_with("- `interface Bridge"))
            .flat_map(|line| numbers_in(&without_spans(line, "`", "`")))
            .map(|number| u64::try_from(number).unwrap_or_default())
            .collect::<Vec<_>>();
        assert_eq!(printed, indices);
        Ok(())
    }
}
