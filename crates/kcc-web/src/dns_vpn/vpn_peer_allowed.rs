//! A peer's allowed addresses as the edit dialog shows and submits them: the list the table
//! shows, which submitting makes the peer's own.

use core::net::Ipv4Addr;

use kcc_domain::vpn_clients::WireGuardPeerStatus;
use kcc_i18n::{bundle::MessageKey, keys};

use super::{check, vpn_read};
use crate::page_kit::{form::Errors, request::Params};

/// The allowed addresses a submitted list adds to a peer and removes from it, each as the
/// address and its dotted mask.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Difference {
    /// Addresses the list has and the peer does not.
    pub add: Vec<(String, String)>,
    /// Addresses the peer has and the list dropped.
    pub remove: Vec<(String, String)>,
}

/// The difference between the allowed addresses `peer` has and the comma-separated `list`.
///
/// An item that reads as an address the peer has (as the table shows it, or as an IPv4
/// range with the same mask) stays; any other item is an IPv4 range to add; a held address
/// the list leaves out is removed.
///
/// # Errors
///
/// Returns the finding for the field when an item is neither a held address nor an IPv4
/// range, when the list drops an address the catalog has no removal for (not an IPv4
/// address with a contiguous mask), or when the list is empty and the peer holds addresses:
/// emptying it would remove every one without a question, which the peer's Remove action does
/// for the whole peer.
pub(crate) fn difference(peer: &WireGuardPeerStatus, list: &str) -> Result<Difference, MessageKey> {
    let held = vpn_read::held(peer);
    let items: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    if items.is_empty() && !held.is_empty() {
        return Err(keys::WEB_VPN_ERROR_ALLOWED);
    }
    let mut kept = vec![false; held.len()];
    let mut add = Vec::new();
    for item in items {
        let range = check::ipv4_range(item);
        let position = held
            .iter()
            .position(|row| row.shown == item || (range.is_some() && row.pair == range));
        match (position, range) {
            (Some(index), _) => {
                if let Some(flag) = kept.get_mut(index) {
                    *flag = true;
                }
            }
            (None, Some(new)) if add.contains(&new) => {}
            (None, Some(new)) => add.push(new),
            (None, None) => return Err(keys::WEB_VPN_ERROR_ALLOWED),
        }
    }
    let mut remove = Vec::new();
    for (row, kept_row) in held.into_iter().zip(kept) {
        if kept_row {
            continue;
        }
        match row.pair.filter(|(address, mask)| removable(address, mask)) {
            Some(pair) => remove.push(pair),
            None => return Err(keys::WEB_VPN_ERROR_ALLOWED_KEPT),
        }
    }
    Ok(Difference { add, remove })
}

/// The allowed addresses a peer dialog adds and removes, recording the finding in `errors`.
///
/// A new peer (`held` is `None`) gets the typed IPv4 ranges. An edited peer gets what makes
/// its allowed addresses equal the typed list, and no change when the form carries no list.
pub(crate) fn changes(
    values: &Params,
    errors: &mut Errors,
    held: Option<&WireGuardPeerStatus>,
) -> Difference {
    let Some(peer) = held else {
        return check::ipv4_ranges(values.text("allowed")).map_or_else(
            || {
                errors.push(("allowed", keys::WEB_VPN_ERROR_ALLOWED));
                Difference::default()
            },
            |add| Difference {
                add,
                remove: Vec::new(),
            },
        );
    };
    let Some(list) = values.get("allowed") else {
        return Difference::default();
    };
    difference(peer, list).unwrap_or_else(|finding| {
        errors.push(("allowed", finding));
        Difference::default()
    })
}

/// Whether the catalog can name the held address `address` with `mask` in a removal: an IPv4
/// address and a contiguous dotted mask.
fn removable(address: &str, mask: &str) -> bool {
    let contiguous = mask
        .parse::<Ipv4Addr>()
        .map(u32::from)
        .is_ok_and(|bits| bits.leading_ones() == bits.count_ones());
    address.parse::<Ipv4Addr>().is_ok() && contiguous
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use kcc_domain::vpn_clients::WireGuardPeerStatus;
    use kcc_i18n::keys;
    use serde_json::json;

    use super::{Difference, difference};

    /// A peer holding the allowed-address arguments `held`.
    fn peer(held: &[&str]) -> WireGuardPeerStatus {
        serde_json::from_value(json!({"allow-ips": held})).unwrap_or_default()
    }

    /// The pairs `list` as owned strings.
    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(address, mask)| ((*address).to_owned(), (*mask).to_owned()))
            .collect()
    }

    /// Todo 37: a list adds what the peer lacks, removes what it dropped and keeps the rest,
    /// whatever its order, spacing or repeats.
    #[test]
    fn a_list_adds_removes_and_keeps_by_address_and_mask() {
        let held = peer(&[
            "192.0.2.0",
            "255.255.255.0",
            "198.51.100.0",
            "255.255.255.128",
        ]);
        assert_eq!(
            difference(&held, "198.51.100.0/25 , 203.0.113.0/24,203.0.113.0/24,,"),
            Ok(Difference {
                add: pairs(&[("203.0.113.0", "255.255.255.0")]),
                remove: pairs(&[("192.0.2.0", "255.255.255.0")]),
            })
        );
        assert_eq!(
            difference(&held, "192.0.2.0/24, 198.51.100.0/25"),
            Ok(Difference::default())
        );
        assert_eq!(
            difference(&held, " , ,"),
            Err(keys::WEB_VPN_ERROR_ALLOWED),
            "an emptied list would remove every address"
        );
        assert_eq!(
            difference(&WireGuardPeerStatus::default(), ""),
            Ok(Difference::default()),
            "a peer with no address has nothing to remove"
        );
        assert_eq!(
            difference(&WireGuardPeerStatus::default(), "192.0.2.0/24"),
            Ok(Difference {
                add: pairs(&[("192.0.2.0", "255.255.255.0")]),
                remove: Vec::new(),
            })
        );
    }

    /// Todo 37: an item that is no held address and no IPv4 range names the `allowed` finding.
    #[test]
    fn an_item_that_is_no_range_is_refused() {
        let held = peer(&["192.0.2.0", "255.255.255.0"]);
        for list in [
            "192.0.2.0/24, 203.0.113.0/33",
            "203.0.113.7",
            "2001:db8::/32",
            "x/24",
        ] {
            assert_eq!(
                difference(&held, list),
                Err(keys::WEB_VPN_ERROR_ALLOWED),
                "{list}"
            );
        }
    }

    /// Todo 37: an address the catalog has no removal for stays in the list: it is kept by the
    /// text the table shows, and dropping it is the `allowed-kept` finding.
    #[test]
    fn an_address_that_cannot_be_removed_has_to_stay() {
        let held = peer(&[
            "2001:db8::",
            "32",
            "10.0.0.0",
            "255.0.255.0",
            "192.0.2.0",
            "24",
            "192.0.2.64",
        ]);
        let all = "2001:db8::/32, 10.0.0.0 255.0.255.0, 192.0.2.0/24, 192.0.2.64";
        assert_eq!(difference(&held, all), Ok(Difference::default()));
        for dropped in [
            "10.0.0.0 255.0.255.0, 192.0.2.0/24, 192.0.2.64",
            "2001:db8::/32, 192.0.2.0/24, 192.0.2.64",
            "2001:db8::/32, 10.0.0.0 255.0.255.0, 192.0.2.64",
            "2001:db8::/32, 10.0.0.0 255.0.255.0, 192.0.2.0/24",
        ] {
            assert_eq!(
                difference(&held, dropped),
                Err(keys::WEB_VPN_ERROR_ALLOWED_KEPT),
                "{dropped}"
            );
        }
    }
}
