//! Wireless access lists: the type and the client addresses of a segment or an access point.
//!
//! A 5.1.10 router keeps a list on every bridge (a segment) and every access point, in
//! `show rc interface` below `mac.access-list`: a `type` of `none`, `permit` (a whitelist:
//! only the listed clients may join) or `deny` (a blacklist), and the `address` list, which
//! the router keeps whatever the type. The addresses are client MAC addresses, which are
//! private: nothing here logs one.

use alloc::collections::BTreeMap;
use core::str::FromStr as _;

use kcc_rci::Mac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Result, RouterCtx, decode, interfaces, lenient, rc_nodes};

/// How a list restricts the clients of its interface.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, CLI and MCP front ends use"
)]
pub enum AclType {
    /// The list restricts nothing.
    None,
    /// A whitelist: only the listed clients may join.
    Permit,
    /// A blacklist: the listed clients may not join.
    Deny,
}

impl AclType {
    /// Every type, in the order a page offers them.
    pub const ALL: [Self; 3] = [Self::None, Self::Permit, Self::Deny];

    /// The router's word for the type.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Permit => "permit",
            Self::Deny => "deny",
        }
    }

    /// The type a router word names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.word().eq_ignore_ascii_case(word))
    }
}

/// The MAC address of a client: six octets, a unicast address, not all zeros, spelled
/// canonically in lowercase.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, CLI and MCP front ends use"
)]
pub struct AclAddress(String);

impl AclAddress {
    /// `text` as a client address, in any letter case, when it is one.
    #[inline]
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mac = Mac::from_str(text).ok()?;
        let octets = mac.octets();
        let unicast = octets.first().is_some_and(|first| first.is_multiple_of(2));
        (unicast && octets != [0; 6]).then(|| Self(mac.to_string()))
    }

    /// The address in its canonical spelling.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The access list of one interface.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Acl {
    /// The interface, as the router lists it.
    pub interface: String,
    /// The interface's type: `Bridge` (a segment) or `AccessPoint`.
    pub kind: String,
    /// What the list does, when the router says.
    pub mode: Option<AclType>,
    /// The client addresses, in the router's spelling and order.
    pub addresses: Vec<String>,
}

impl Acl {
    /// The listed address that is `address`, whatever the letter case it is listed in.
    #[inline]
    #[must_use]
    pub fn listed(&self, address: &AclAddress) -> Option<&str> {
        self.addresses
            .iter()
            .map(String::as_str)
            .find(|listed| listed.eq_ignore_ascii_case(address.as_str()))
    }
}

/// The `mac` member of an interface of `show rc interface`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Slot {
    /// The member's access list.
    mac: MacNode,
}

/// The `mac` object.
#[derive(Default, Deserialize)]
#[serde(default)]
struct MacNode {
    /// The access list.
    #[serde(rename = "access-list")]
    list: Listing,
}

/// The `access-list` object.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Listing {
    /// The type word.
    #[serde(rename = "type", deserialize_with = "lenient::opt_text")]
    kind: Option<String>,
    /// The addresses: a list of texts, or one text.
    address: Option<Value>,
}

/// The addresses `found` lists: the text of each scalar of a list, or of a lone text.
fn addresses(found: Option<&Value>) -> Vec<String> {
    match found {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(ToOwned::to_owned))
            .collect(),
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_)) | None => {
            Vec::new()
        }
    }
}

/// Reads the access list of every segment and access point the router lists.
///
/// The interfaces come from `show interface` and the lists from `show rc interface`; an
/// interface the configuration gives no list has an empty one with no type.
///
/// # Errors
///
/// Returns an error when a router request fails or an answer does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<Acl>> {
    let listed = interfaces::read_interfaces(router).await?;
    let mut nodes = rc_nodes::read(router, &[("interface", json!({}))]).await?;
    let node = nodes
        .pop()
        .flatten()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
    let slots: BTreeMap<String, Slot> =
        decode::value(router.client.log_id(), "show rc interface", &node)?;
    let mut lists = Vec::new();
    for (key, interface) in listed {
        let kind = interface.kind.unwrap_or_default();
        if !matches!(kind.as_str(), "Bridge" | "AccessPoint") {
            continue;
        }
        let name = interface.id.unwrap_or(key);
        let listing = slots.get(&name).map(|slot| &slot.mac.list);
        lists.push(Acl {
            mode: listing
                .and_then(|found| found.kind.as_deref())
                .and_then(AclType::from_word),
            addresses: addresses(listing.and_then(|found| found.address.as_ref())),
            interface: name,
            kind,
        });
    }
    Ok(lists)
}
