//! `show` reads that take arguments, sent as a root POST.
//!
//! The router's `show interface <name> rrd ...` and `show ip hotspot summary ...` carry their
//! arguments as members of the command's own object, so a name or a MAC address stays data
//! and never becomes a second command. The arguments are validated against the catalog first,
//! so a keyword the router does not know, a detail out of range or a path the router's model
//! lacks is refused before anything is sent.

use kcc_catalog::{HttpMethod, ValidationIssue};
use serde_json::{Map, Value};

use crate::{DomainError, Result, RouterCtx, decode, pointer};

/// Reads the catalog command `path` (`show ...`) with `arguments`, and returns the answer
/// below the command's own place in the reply.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the command or an argument
/// (nothing is sent), [`DomainError::Rci`] when the request fails, and
/// [`DomainError::InvalidResponse`] when the reply holds nothing at the command's place.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, one read-only request; cancellation changes nothing on the
// router.
pub(crate) async fn read(router: &RouterCtx, path: &str, arguments: Value) -> Result<Value> {
    if router.catalog.lacks(path) {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::UnknownPath {
                path: path.to_owned(),
            }],
        });
    }
    drop(
        router
            .catalog
            .validate(path, HttpMethod::Post, &arguments)
            .map_err(|issues| DomainError::Validation { issues })?,
    );
    let words: Vec<&str> = path.split(' ').collect();
    let request = words.iter().rev().fold(arguments, |inner, word| {
        let mut node = Map::new();
        drop(node.insert((*word).to_owned(), inner));
        Value::Object(node)
    });
    let body = router.client.post_root(&request).await?;
    let answer: Value = decode::body(router.client.log_id(), path, &body)?;
    let place = words
        .iter()
        .map(|word| pointer::escape(word))
        .fold(String::new(), |pointer, word| format!("{pointer}/{word}"));
    answer
        .pointer(&place)
        .cloned()
        .ok_or(DomainError::InvalidResponse)
}
