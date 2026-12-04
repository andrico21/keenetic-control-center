//! Every command of the 5.1 catalog whose GET validates above a read meets the console's
//! check.

use kcc_catalog::Risk;
use kcc_i18n::keys;
use kcc_rci::RciPath;
use serde_json::json;

use super::{CHECK, assert_refused, catalog, class_of, console_form, refusal, warm};
use crate::support::{
    outcome::TestResult,
    page::{en_with, text},
};

/// One command in this many is also sent.
const SENT_EVERY: usize = 50;

/// The sentence that refuses a GET of `path`: a word that cannot be part of a URL is
/// refused before the catalog is asked, every other command by its class.
fn refusal_of(path: &str) -> String {
    if RciPath::from_segments(path.split(' ')).is_ok() {
        refusal()
    } else {
        en_with(keys::WEB_EXPLORER_ISSUE_SEGMENT, &[("path", path)])
    }
}

/// The check refuses a GET of every command classed above a read, and the send refuses a
/// sample of them; the router is never asked.
// NOT cancel-safe: the fixture owns router and HTTP tasks.
#[tokio::test]
async fn every_command_classed_above_read_is_refused() -> TestResult {
    let catalog = catalog()?;
    let commands = catalog
        .commands()
        .filter(|command| {
            class_of(&catalog, &command.path, &json!({})).is_some_and(|risk| risk > Risk::Read)
        })
        .map(|command| command.path.clone())
        .collect::<Vec<_>>();
    assert!(
        !commands.is_empty(),
        "the catalog has no command above a read"
    );
    let (fixture, browser) = warm().await?;
    let before = fixture.handle().request_count();
    let mut accepted = Vec::new();
    for path in &commands {
        let request = console_form("GET", path, &json!({}));
        let checked = text(fixture.post(CHECK, &browser, &request).await?).await?;
        if !checked.contains(&refusal_of(path)) {
            accepted.push(path.as_str());
        }
    }
    assert!(
        accepted.is_empty(),
        "{} of {} commands above a read were not refused: {:?}",
        accepted.len(),
        commands.len(),
        accepted.iter().take(5).collect::<Vec<_>>()
    );
    for path in commands.iter().step_by(SENT_EVERY) {
        let request = console_form("GET", path, &json!({}));
        assert_refused(&fixture, &browser, &request, &refusal_of(path)).await?;
    }
    assert_eq!(
        fixture.handle().request_count(),
        before,
        "the router heard nothing"
    );
    Ok(())
}
