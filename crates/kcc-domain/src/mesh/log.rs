//! The mesh transition log: `show mws log`, a background read continued in the session.
//!
//! KN-1811 on 5.1.10 answers the POST with the first chunk marked `continued: true`, then
//! each `GET` of the same resource in the session answers the next chunk; a chunk holds new
//! records in `log`, an object keyed by record id, and a stream that has nothing more says
//! only `continued`. kcc asks for a bounded number of lines with `once` and reads chunks until
//! the router stops continuing, the lines asked for are in, or two chunks in a row add none,
//! then ends the command. A record is a client joining an access point (`ap`, `band`), leaving
//! one (`left`) or moving between two (both, `roam` naming the kind).

use alloc::{collections::BTreeMap, vec};
use core::time::Duration;

use kcc_catalog::ValidationIssue;
use kcc_rci::{RciBody, RciError, RciPath};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::{DomainError, Result, RouterCtx, decode, lenient};

/// The most lines one read asks for.
pub const MAX_LINES: u32 = 1000;

/// The lines a read asks for when the caller names none.
pub const DEFAULT_LINES: u32 = 100;

/// The longest a read waits for the router to finish its chunks.
const DEADLINE: Duration = Duration::from_secs(10);

/// How often the read asks the router for its next chunk.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Chunks in a row that add no record before the read ends the command.
const IDLE_CHUNKS: u8 = 2;

/// The access point and band a client left.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Attachment {
    /// The access point, as the router names it.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub ap: Option<String>,
    /// The Wi-Fi band index.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub band: Option<u64>,
}

/// One record of the mesh transition log.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct TransitionEntry {
    /// The record id, which grows with time.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub id: Option<u64>,
    /// The router's timestamp text.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub timestamp: Option<String>,
    /// The client MAC address.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub mac: Option<String>,
    /// The segment index of the client.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub segment: Option<u64>,
    /// The access point the client joined, for a join or a move.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub ap: Option<String>,
    /// The band the client joined on.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub band: Option<u64>,
    /// Where the client was, for a leave or a move.
    pub left: Option<Attachment>,
    /// The kind of move the router names, such as `ft`.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub roam: Option<String>,
}

/// Reads the newest `max_lines` records of the mesh transition log, oldest first.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for `max_lines` outside `1..=1000` before any request,
/// an error when a router request fails or the deadline passes ([`DomainError::Rci`]), and
/// [`DomainError::UnreadableAnswer`] when a record does not decode.
// NOT cancel-safe: the command runs in a dedicated router session; dropped mid-way, the session's
// sign-out is left to the handle's drop. Apart from that, it only reads.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the read is named after the log it returns, like the reads of the other domain modules"
)]
pub async fn read_log(router: &RouterCtx, max_lines: u32) -> Result<Vec<TransitionEntry>> {
    if !(1..=MAX_LINES).contains(&max_lines) {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::InvalidValue {
                field: "max-lines".to_owned(),
            }],
        });
    }
    let path = RciPath::from_segments(["show", "mws", "log"])
        .map_err(|_error| DomainError::InvalidResponse)?;
    let handle = router
        .client
        .start(path, &json!({"max-lines": max_lines, "once": true}))
        .await?
        .with_poll_interval(POLL_INTERVAL)
        .with_deadline(DEADLINE);
    let token = CancellationToken::new();
    let mut records: BTreeMap<u64, Value> = BTreeMap::new();
    let mut idle = 0_u8;
    let wanted = usize::try_from(max_lines).unwrap_or(usize::MAX);
    let outcome = handle
        .poll_each(&token, |chunk| {
            let before = records.len();
            collect(&mut records, chunk);
            idle = if records.len() == before {
                idle.saturating_add(1)
            } else {
                0
            };
            if records.len() >= wanted || idle >= IDLE_CHUNKS {
                token.cancel();
            }
        })
        .await;
    match outcome {
        Ok(_) | Err(RciError::Cancelled) => {}
        Err(error) => return Err(error.into()),
    }
    let newest = records
        .into_iter()
        .rev()
        .take(wanted)
        .map(|(_id, record)| record)
        .collect::<Vec<_>>();
    let mut rows: Vec<TransitionEntry> = decode::value(
        router.client.log_id(),
        "show mws log",
        &Value::Array(newest),
    )?;
    rows.reverse();
    Ok(rows)
}

/// Adds the records one chunk holds to `records`, by their ids; a record without a usable
/// id is left for the decoder to refuse by its row.
fn collect(records: &mut BTreeMap<u64, Value>, chunk: &RciBody) {
    let RciBody::Json(response) = chunk else {
        return;
    };
    let Some(Value::Object(log)) = response.value.get("log") else {
        return;
    };
    for (key, record) in log {
        if let Ok(id) = key.parse::<u64>() {
            drop(records.insert(id, record.clone()));
        }
    }
}
