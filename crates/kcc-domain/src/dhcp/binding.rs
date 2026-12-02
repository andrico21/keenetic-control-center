//! The interface a DHCP pool binds, by id or by name.
//!
//! The running configuration prints `bind` with the interface's name, `show interface` keys
//! each row by the interface id and carries the name as `interface-name`, and a renamed
//! interface answers to its name only.

use core::{net::Ipv4Addr, str::FromStr as _};

use kcc_rci::{DecodeDetail, DecodeProblem};
use serde_json::Value;

use super::model::Pool;
use crate::{DomainError, Result};

/// What a failed placement says, never a name of the router.
const UNPLACED: &str = "a pool binds a name that no single interface answers to";

/// The row of `show interface` that the `bind` word of a pool names: the one whose key, `id`
/// or `interface-name` it is. A word that no row, or more than one row, answers to places
/// nothing.
fn placed<'rows>(interfaces: &'rows Value, bind: &str) -> Option<&'rows Value> {
    let mut named = interfaces
        .as_object()?
        .iter()
        .filter(|(key, row)| {
            key.as_str() == bind
                || ["id", "interface-name"]
                    .iter()
                    .any(|field| row.get(field).and_then(Value::as_str) == Some(bind))
        })
        .map(|(_key, row)| row);
    let first = named.next()?;
    named.next().is_none().then_some(first)
}

/// The IPv4 network and mask of an interface row; `None` without an address.
fn subnet(row: &Value) -> Option<(u32, u32)> {
    let address = Ipv4Addr::from_str(row.get("address")?.as_str()?).ok()?;
    let mask = u32::from(Ipv4Addr::from_str(row.get("mask")?.as_str()?).ok()?);
    Some((u32::from(address) & mask, mask))
}

/// Whether `address` lies in the subnet of the interface a pool binds.
///
/// A pool whose name cannot be placed proves nothing, and an address that no placed pool
/// contains is then not "outside": the answer is unreadable instead.
///
/// # Errors
///
/// Returns [`DomainError::UnreadableAnswer`] when no placed pool contains `address` and some
/// pool binds a name that no single row of `interfaces` answers to.
pub(super) fn contains(pools: &[Pool], interfaces: &Value, address: Ipv4Addr) -> Result<bool> {
    let mut unplaced = false;
    for bind in pools.iter().filter_map(|pool| pool.interface.as_deref()) {
        match placed(interfaces, bind) {
            Some(row) => {
                if subnet(row).is_some_and(|(network, mask)| network == u32::from(address) & mask) {
                    return Ok(true);
                }
            }
            None => unplaced = true,
        }
    }
    if unplaced {
        return Err(DomainError::UnreadableAnswer(DecodeDetail::new(
            "show interface",
            "$.*",
            DecodeProblem::Other { category: UNPLACED },
        )));
    }
    Ok(false)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions report regressions"
)]
mod tests {
    use serde_json::json;

    use super::placed;

    /// Todo 34: a bind word names a row by its key, `id` or `interface-name` and by nothing
    /// else: the free text of `description` and `label` is no name.
    #[test]
    fn a_bind_word_is_a_key_an_id_or_an_interface_name_only() {
        let interfaces = json!({
            "Bridge0": {"id": "Bridge0", "interface-name": "net-1", "description": "text-1"},
            "Bridge1": {"id": "Bridge1", "interface-name": "Bridge1", "label": "text-2"},
            "Port1": {"id": "Port-1", "interface-name": "port-1"}
        });
        let row = |word: &str| {
            let found = placed(&interfaces, word)?;
            found.get("id")
        };

        assert_eq!(row("Bridge0"), Some(&json!("Bridge0")));
        assert_eq!(row("net-1"), Some(&json!("Bridge0")));
        assert_eq!(row("Port1"), Some(&json!("Port-1")));
        assert_eq!(row("Port-1"), Some(&json!("Port-1")));
        for free_text in ["text-1", "text-2", "net-9"] {
            assert_eq!(row(free_text), None, "{free_text}");
        }
    }

    /// Todo 34: a word two rows answer to places nothing.
    #[test]
    fn a_word_two_rows_answer_to_places_nothing() {
        let interfaces = json!({
            "Bridge0": {"id": "Bridge0", "interface-name": "net-1"},
            "Bridge1": {"id": "Bridge1", "interface-name": "net-1"},
            "Bridge2": {"id": "Bridge2", "interface-name": "Bridge0"}
        });

        assert_eq!(placed(&interfaces, "net-1"), None);
        assert_eq!(placed(&interfaces, "Bridge0"), None);
        assert!(placed(&interfaces, "Bridge1").is_some());
    }
}
