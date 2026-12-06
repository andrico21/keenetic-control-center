//! The learned names that the capture's own answers use as the key of a name-keyed map.
//!
//! The anonymizer aliases a key elsewhere only for such a name (a proxy or a user that one
//! answer keys by name and another lists as a plain key); a firmware field that a client
//! happens to be called stays as it is. This reads the raw answers for those names, with the
//! same map places [`Holder`] gives the schema, so the check does not trust the anonymizer's
//! own record of them.

use alloc::collections::BTreeSet;

use serde_json::Value;

use super::holder::Holder;
use crate::{
    anonymize::{Identifier, IdentifierKind},
    capture::{Captured, Raw, RawBody},
};

/// The values among `identifiers` that are names (a host, SSID, user or schedule name) and
/// are the key of a name-keyed map in some JSON answer of `captured`.
pub(super) fn keyed<'run>(
    captured: &[Captured],
    identifiers: &'run [Identifier],
) -> BTreeSet<&'run str> {
    let learned: BTreeSet<&str> = identifiers
        .iter()
        .filter(|identifier| match identifier.kind {
            IdentifierKind::Host
            | IdentifierKind::Ssid
            | IdentifierKind::User
            | IdentifierKind::Schedule => true,
            IdentifierKind::Serial
            | IdentifierKind::Secret
            | IdentifierKind::Mac
            | IdentifierKind::Address => false,
        })
        .map(|identifier| identifier.value.as_str())
        .collect();
    let mut found = BTreeSet::new();
    for (item, result) in captured {
        let Ok(RawBody(Raw::Json(value))) = result else {
            continue;
        };
        let mut pending = vec![(value, Holder::root(&item.request, value))];
        while let Some((node, holder)) = pending.pop() {
            match node {
                Value::Object(object) => {
                    for (key, member) in object {
                        if holder.is_name_keyed()
                            && let Some(name) = learned.get(key.as_str())
                        {
                            let _: bool = found.insert(*name);
                        }
                        pending.push((member, holder.below(key, member)));
                    }
                }
                Value::Array(members) => pending.extend(
                    members
                        .iter()
                        .map(|member| (member, Holder::element(holder.is_secret()))),
                ),
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            }
        }
    }
    found
}
