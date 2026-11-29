//! Whole `show rc` nodes, each asked as its own item of one batch.
//!
//! KN-1811 5.1.10 answers a `show rc` node the running configuration lacks with an error
//! status ("not found"), and fails the whole request with HTTP 500 when it is asked with two
//! or more sub-keys. One item per node keeps such a status to its node, so a missing node
//! reads as absent instead of failing the others.

use kcc_rci::{DecodeDetail, DecodeProblem, RciError, RciResponse};
use serde_json::{Value, json};

use crate::{DomainError, RouterCtx};

/// The router's ident of a "not found" configuration node.
const NOT_FOUND_IDENT: &str = "Core::Configurator";

/// The router's code of a "not found" configuration node on 5.1.10.
const NOT_FOUND_CODE: &str = "1179781";

/// Reads `nodes` (a top-level node and the request below it, `{}` for the whole node) in
/// one batch: each node's answer, or `None` for a node the router answers "not found".
///
/// # Errors
///
/// Returns [`DomainError::Rci`] when the batch or an item fails otherwise.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(crate) async fn read(
    router: &RouterCtx,
    nodes: &[(&str, Value)],
) -> Result<Vec<Option<Value>>, DomainError> {
    let items = nodes
        .iter()
        .map(|(node, below)| json!({"show": {"rc": {*node: below}}}))
        .collect();
    let answers = router.client.batch(items).await.map_err(RciError::from)?;
    nodes
        .iter()
        .zip(answers)
        .map(|((node, _), answer)| answered(router, node, answer))
        .collect()
}

/// The node `node` of one item's `answer`; `None` when the router answered "not found".
///
/// # Errors
///
/// Returns the item's error, or [`RciError::Decode`] for an answer without `/show/rc`.
fn answered(
    router: &RouterCtx,
    node: &str,
    answer: Result<RciResponse, RciError>,
) -> Result<Option<Value>, DomainError> {
    match answer {
        Ok(response) => {
            let tree = response.value.pointer("/show/rc").ok_or_else(|| {
                RciError::Decode(DecodeDetail::new(
                    &format!("show rc {node}"),
                    "$",
                    DecodeProblem::MissingPointer {
                        pointer: "/show/rc".to_owned(),
                    },
                ))
            })?;
            Ok(tree.get(node).cloned())
        }
        Err(RciError::Rci {
            pointer: _,
            code,
            ident,
            message,
        }) if ident == NOT_FOUND_IDENT
            && (code == NOT_FOUND_CODE || message.starts_with("not found")) =>
        {
            tracing::debug!(
                target: "kcc_domain::rc_nodes",
                router = %router.client.log_id(),
                node,
                "configuration node not configured"
            );
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}
