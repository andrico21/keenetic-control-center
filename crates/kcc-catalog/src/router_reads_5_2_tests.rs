//! The reads a KN-1811 on 5.2.2 answers and the 5.1 catalog knew: the 5.2 catalog knows them
//! too, as plain reads.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::json;

use crate::{CommandKind, HttpMethod, Risk, firmware_5_2_tests::catalog_of};

/// The committed list: one command path per line, `#` lines are comments.
const READS: &str = include_str!("../fixtures/router-reads-5-2.txt");

/// Every listed path is a read of the 5.2 catalog of a KN-1811: a `show` command a GET
/// validates, classed `Read`, which the model is not marked to lack.
#[test]
fn every_read_a_5_2_router_answers_is_a_known_get_read_on_5_2() -> Result<(), Box<dyn Error>> {
    let catalog = catalog_of("5.02.C.2.0-1")?;
    let paths = READS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>();
    assert!(!paths.is_empty(), "the file lists paths");
    for path in paths {
        let command = catalog
            .lookup(path)
            .ok_or_else(|| format!("{path}: unknown on 5.2"))?;
        assert_eq!(command.kind, CommandKind::Show, "{path}");
        assert_eq!(catalog.risk(path), Some(Risk::Read), "{path}");
        assert!(!catalog.lacks(path), "{path}: marked absent on the model");
        drop(
            catalog
                .validate(path, HttpMethod::Get, &json!({}))
                .map_err(|issues| format!("{path}: {issues:?}"))?,
        );
    }
    Ok(())
}
