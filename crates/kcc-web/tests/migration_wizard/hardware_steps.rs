//! Driving step 4 with settings bound to hardware, for the tests of todo 47: the source,
//! the review's rows and Migrate boxes, the stored record and the plan.
#![expect(
    clippy::missing_errors_doc,
    reason = "test support is not rendered API documentation; every error fails the test"
)]

use std::{fs, path::PathBuf};

use axum::http::StatusCode;
use serde_json::Value;

use crate::{
    flow::{form_values, moved},
    start,
    support::{
        outcome::TestResult,
        page::text,
        web::{Browser, Fixture},
    },
};

/// The source: a bridge, a port the target lacks, the source's packet capture (no
/// hardware) and the DECT base PIN `pin`.
pub(crate) fn source_file(pin: &str) -> String {
    format!(
        "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\ninterface Bridge19\n description host-1\n!\ninterface GigabitEthernet0/9\n description host-2\n!\nmonitor capture interface Bridge0 enable\nnvox dect base pin {pin}\n"
    )
}

/// A PIN built at run time.
pub(crate) fn planted_pin() -> String {
    format!("{}{}", 90_417_u32, 23_u8)
}

/// Steps 1 to 3 from the uploaded `file` to `ultra` with the proposed maps; returns the
/// migration's page at its review.
pub(crate) async fn to_review(
    fixture: &Fixture,
    browser: &Browser,
    file: &str,
) -> TestResult<String> {
    let page = start(fixture, browser).await?;
    let kind = [("kind", "file")];
    let read = fixture
        .post_multipart(&format!("{page}/source"), browser, (&kind, Some(file)))
        .await?;
    moved(&read, &page)?;
    let chosen = [("router", "ultra")];
    let target = fixture
        .post_form(&format!("{page}/target"), browser, &chosen)
        .await?;
    moved(&target, &page)?;
    let acknowledged = [("acknowledge", "yes")];
    let next = format!("{page}/target/continue");
    moved(
        &fixture.post_form(&next, browser, &acknowledged).await?,
        &page,
    )?;
    let maps = text(fixture.get(&page, browser).await?).await?;
    let fields = form_values(&maps);
    let pairs = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    let mapped = fixture
        .post_form(&format!("{page}/mapping"), browser, &pairs)
        .await?;
    moved(&mapped, &page)?;
    Ok(page)
}

/// The source index and the markup of the review row whose setting contains `needle`.
pub(crate) fn row<'html>(html: &'html str, needle: &str) -> TestResult<(usize, &'html str)> {
    html.split("id=\"item-")
        .skip(1)
        .filter_map(|chunk| chunk.split("</tr>").next())
        .find(|chunk| chunk.contains(needle))
        .and_then(|chunk| {
            let digits = chunk
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>();
            digits.parse().ok().map(|index| (index, chunk))
        })
        .ok_or_else(|| format!("no row for {needle} in {html}").into())
}

/// The row's Migrate box: `None` without one, else whether it is checked.
pub(crate) fn include_box(markup: &str, index: usize) -> Option<bool> {
    let marker = format!("name=\"include\" value=\"{index}\"");
    let (_, tail) = markup.split_once(&marker)?;
    Some(
        tail.split('>')
            .next()
            .is_some_and(|tag| tag.contains(" checked")),
    )
}

/// The migration's stored record.
pub(crate) fn stored(fixture: &Fixture, page: &str) -> TestResult<(PathBuf, Value)> {
    let id = page.rsplit('/').next().ok_or("no id")?;
    let file = fixture
        .state_dir()
        .join("migrations")
        .join(id)
        .join("wizard.json");
    let record = serde_json::from_slice(&fs::read(&file)?)?;
    Ok((file, record))
}

/// The indices of the record's `field`.
pub(crate) fn indices(record: &Value, field: &str) -> Vec<usize> {
    record
        .get(field)
        .and_then(Value::as_array)
        .map_or_default(|values| {
            values
                .iter()
                .filter_map(Value::as_u64)
                .filter_map(|index| usize::try_from(index).ok())
                .collect()
        })
}

/// The plan the wizard would build now, as JSON text.
pub(crate) async fn plan_text(
    fixture: &Fixture,
    browser: &Browser,
    page: &str,
) -> TestResult<String> {
    let response = fixture
        .get(&format!("{page}/download/plan.json"), browser)
        .await?;
    if response.status() != StatusCode::OK {
        return Err(format!("plan.json answered {}", response.status()).into());
    }
    text(response).await
}

/// The disposition, reason and evidence keys of the planned setting containing `needle`.
pub(crate) fn planned(json: &str, needle: &str) -> TestResult<Option<[String; 3]>> {
    let plan: Value = serde_json::from_str(json)?;
    let items = plan
        .get("items")
        .and_then(Value::as_array)
        .ok_or("no items")?;
    let field = |item: &Value, key: &str| {
        item.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Ok(items
        .iter()
        .find(|item| field(item, "before").contains(needle))
        .map(|item| ["disposition", "reason_key", "evidence"].map(|key| field(item, key))))
}

/// Posts the review's choices: every index of `shown`, and `include` checked.
pub(crate) async fn choose(
    fixture: &Fixture,
    browser: &Browser,
    page: &str,
    (shown, include): (&[usize], &[usize]),
) -> TestResult<StatusCode> {
    let fields = shown
        .iter()
        .map(|index| ("shown", index.to_string()))
        .chain(include.iter().map(|index| ("include", index.to_string())))
        .collect::<Vec<_>>();
    let pairs = fields
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect::<Vec<_>>();
    let response = fixture
        .post_form(&format!("{page}/review"), browser, &pairs)
        .await?;
    Ok(response.status())
}
