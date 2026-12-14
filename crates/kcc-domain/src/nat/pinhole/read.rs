//! The pinholes of the running configuration.

use serde::Serialize;

use crate::{
    Result, RouterCtx,
    nat::pinhole::model::Pinhole,
    system::setting::{Lines, running_lines, starting},
};

/// One `ipv6 static` row of the running configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Row {
    /// The words after `ipv6 static`.
    pub words: Vec<String>,
    /// The pinhole, when its line is one this crate models.
    pub pinhole: Option<Pinhole>,
    /// Whether the row is switched off.
    pub disabled: bool,
    /// The schedule that gates the row.
    pub schedule: Option<String>,
}

/// The pinhole rows of the configuration `lines`, in order. A `rule <number> ...` line sets a
/// property of the row at that position, counted from zero.
pub(crate) fn from_lines(lines: &Lines) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    for line in starting(lines, &["ipv6", "static"]) {
        let tail = line.get(2..).unwrap_or_default();
        match tail {
            [rule, number, property, rest @ ..] if rule == "rule" => {
                let Some(row) = number
                    .parse::<usize>()
                    .ok()
                    .and_then(|position| rows.get_mut(position))
                else {
                    continue;
                };
                match (property.as_str(), rest) {
                    ("disable", []) => row.disabled = true,
                    ("schedule", [name]) => row.schedule = Some(name.clone()),
                    _ => {}
                }
            }
            [] => {}
            words => rows.push(Row {
                words: words.to_vec(),
                pinhole: Pinhole::from_words(words),
                disabled: false,
                schedule: None,
            }),
        }
    }
    rows
}

/// Reads the pinholes of the running configuration.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download; cancellation changes nothing on the router.
#[inline]
pub async fn rows(router: &RouterCtx) -> Result<Vec<Row>> {
    Ok(from_lines(&running_lines(router).await?))
}
