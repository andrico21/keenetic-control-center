//! The PPPoE Host-Uniq tag of a connection: its read and its plans to set and clear it.
//!
//! The tag is the identifier the connection sends in its PPPoE discovery frames. A wrong value
//! can leave the provider's access concentrator unable to match the session, so a change on the
//! connection kcc itself reaches the router through is a management change, with its recovery
//! timer.

use alloc::collections::BTreeMap;

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use kcc_catalog::{Risk, ValidationIssue};
use kcc_rci::ObjectName;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ConnectionKind, classified, plan_with_risk, read_connections};
use crate::{ChangeOp, DomainError, Result, RouterCtx, decode, lenient, pointer, rc_nodes};

/// The path of the line in the catalog.
const PATH: &str = "interface pppoe host-uniq";

/// The most hexadecimal digits a tag may have: 32 bytes, far above what providers send.
pub const MAX_DIGITS: usize = 64;

/// One PPPoE connection and the Host-Uniq tag its configuration sets.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct HostUniq {
    /// The interface name, spelled as the router spells it.
    pub id: String,
    /// The tag as hexadecimal digits, when the configuration sets one.
    pub host_uniq: Option<String>,
}

/// The `pppoe` member of an interface of the `interface` configuration node.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Pppoe {
    /// The tag.
    #[serde(rename = "host-uniq", deserialize_with = "lenient::opt_text")]
    host_uniq: Option<String>,
}

/// One interface of the `interface` configuration node, as far as the tag is read from it.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Configured {
    /// The PPPoE settings.
    pppoe: Pppoe,
}

/// Whether `text` is a tag: an even number of 2 to [`MAX_DIGITS`] hexadecimal digits.
#[inline]
#[must_use]
pub fn is_valid(text: &str) -> bool {
    (2..=MAX_DIGITS).contains(&text.len())
        && text.len().is_multiple_of(2)
        && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Reads the PPPoE connections with the tag each sets: `show interface` for the connections
/// and the `interface` configuration node for their tags.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<HostUniq>> {
    let connections = read_connections(router).await?;
    let node = rc_nodes::read(router, &[("interface", json!({}))])
        .await?
        .pop()
        .flatten();
    let mut configured: BTreeMap<String, Configured> = match &node {
        Some(tree) => decode::value(router.client.log_id(), "show rc interface", tree)?,
        None => BTreeMap::new(),
    };
    Ok(connections
        .into_iter()
        .filter(|(_, connection)| connection.kind == Some(ConnectionKind::Pppoe))
        .map(|(id, _)| HostUniq {
            host_uniq: configured
                .remove(&id)
                .and_then(|interface| interface.pppoe.host_uniq),
            id,
        })
        .collect())
}

/// The read-back of the tag of `id`: set to `tag`, or gone.
fn spec(id: &str, tag: Option<&str>) -> VerificationSpec {
    let path = vec!["show".to_owned(), "rc".to_owned()];
    let field = format!("/interface/{}/pppoe/host-uniq", pointer::escape(id));
    tag.map_or_else(
        || VerificationSpec::presence(path.clone(), field.clone(), PresencePredicate::Absent),
        |digits| VerificationSpec::new(path.clone(), field.clone(), json!(digits)),
    )
}

/// Plans setting the Host-Uniq tag of the PPPoE connection the router lists as `typed` to
/// `tag`, or clearing it with `None`.
///
/// The tag is checked before anything is read: an even number of 2 to [`MAX_DIGITS`]
/// hexadecimal digits, sent in lower case. The connection must be listed under exactly that
/// spelling, and its row's own name goes into the line, the verdict and the read-back. The
/// read-back holds the tag of every other connection beside it. The change is a management
/// change, with the recovery timer, when the connection carries kcc's own connection.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a tag that breaks the rule or that the catalog
/// refuses (a router without the command included), [`DomainError::ItemAbsent`] when the router
/// lists no PPPoE connection of that name or when a tag is to be cleared that is not set, and
/// the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan(router: &RouterCtx, typed: &str, tag: Option<&str>) -> Result<ChangeOp> {
    if tag.is_some_and(|digits| !is_valid(digits)) {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::InvalidValue {
                field: "host-uniq".to_owned(),
            }],
        });
    }
    let lower = tag.map(str::to_ascii_lowercase);
    let rows = read(router).await?;
    let row = rows
        .iter()
        .find(|row| row.id == typed)
        .ok_or(DomainError::ItemAbsent)?;
    if lower.is_none() && row.host_uniq.is_none() {
        return Err(DomainError::ItemAbsent);
    }
    let body = lower.as_deref().map_or_else(
        || json!({"no": true}),
        |digits| json!({"host-uniq": digits}),
    );
    let mut verify = vec![spec(&row.id, lower.as_deref())];
    verify.extend(
        rows.iter()
            .filter(|other| other.id != row.id)
            .filter_map(|other| Some(spec(&other.id, Some(other.host_uniq.as_deref()?)))),
    );
    let name =
        ObjectName::try_from(row.id.clone()).map_err(|_error| DomainError::InvalidResponse)?;
    let operation = plan_with_risk(router, PATH, &body, verify, Risk::Write)?;
    classified(router, &name, operation).await
}
