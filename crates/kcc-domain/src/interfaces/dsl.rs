//! The xDSL line statistics of KeeneticOS 5.2: `show interface <name> dsl stats`.
//!
//! Read only and bounded: the six error counters of each direction (`ds` downstream, `us`
//! upstream) are kept and every other member of the answer is dropped. The read is asked for a
//! listed DSL interface only; a router or firmware without the read answers "not available".
//! The answer's shape is taken from the catalog's description and no capture (the owner's router
//! has no DSL port), so it is assumed.

use kcc_catalog::ValidationIssue;
use kcc_rci::RciError;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{DomainError, Result, RouterCtx, decode, interfaces::listed, lenient, show_args};

/// The catalog path of the read.
const PATH: &str = "show interface dsl stats";

/// The error counters of one direction of the line; a counter the router did not report is
/// `None`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Counters {
    /// Forward error corrections.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub fec: Option<u64>,
    /// Cyclic redundancy check errors.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub crc: Option<u64>,
    /// Header error checks.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub hec: Option<u64>,
    /// Errored seconds.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub es: Option<u64>,
    /// Severely errored seconds.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub ses: Option<u64>,
    /// Unavailable seconds.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub uas: Option<u64>,
}

/// The error counters of both directions of a DSL line.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Stats {
    /// Downstream (towards the router).
    #[serde(rename = "ds")]
    pub downstream: Counters,
    /// Upstream (towards the provider).
    #[serde(rename = "us")]
    pub upstream: Counters,
}

/// What the router answered for a DSL interface.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "state", content = "stats", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Outcome {
    /// The line's counters.
    Available(Stats),
    /// The firmware or the router has no such statistics.
    NotAvailable,
}

/// Whether the interface type the router reports is a DSL line (`Dsl`, `Adsl` or `Vdsl`, in any
/// letter case).
#[inline]
#[must_use]
pub fn is_dsl_kind(kind: &str) -> bool {
    ["Dsl", "Adsl", "Vdsl"]
        .iter()
        .any(|word| kind.eq_ignore_ascii_case(word))
}

/// Reads the error counters of the DSL interface `name`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router does not list `name` in that very
/// spelling, [`DomainError::Validation`] when the listed interface is not a DSL interface or the
/// name is not one request word, and the errors of the interface listing, of a request that does
/// not reach the router, and of an answer that does not decode ([`DomainError::Rci`],
/// [`DomainError::UnreadableAnswer`]). A firmware whose catalog lacks the read and a router that
/// answers it with an error status (no DSL port) are [`Outcome::NotAvailable`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, two read requests; cancellation changes nothing on the router.
#[inline]
pub async fn read_stats(router: &RouterCtx, name: &str) -> Result<Outcome> {
    let row = listed::read(router).await?.row(name)?;
    if !row.is_dsl() {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::InvalidValue {
                field: "name".to_owned(),
            }],
        });
    }
    let answer = match show_args::read(router, PATH, json!({"name": row.id.as_str()})).await {
        Ok(answer) => answer,
        Err(
            DomainError::Validation { issues: _ }
            | DomainError::InvalidResponse
            | DomainError::Rci(RciError::Rci {
                pointer: _,
                code: _,
                ident: _,
                message: _,
            }),
        ) => return Ok(Outcome::NotAvailable),
        Err(other) => return Err(other),
    };
    Ok(Outcome::Available(decode::value(
        router.client.log_id(),
        PATH,
        &answer,
    )?))
}
