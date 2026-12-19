//! The leak rule of the capture self-check, shared by the check and its diagnostics.

use alloc::collections::BTreeSet;
use core::net::{IpAddr, Ipv4Addr};

use crate::anonymize::{
    Identifier, IdentifierKind,
    fold::{ANYWHERE_MIN_CHARS, contains_folded, fold, percent_decoded},
    ipv4_forms, mac_forms,
    runs::{self, has_foreign_ipv6, learned_prefixes},
};

/// What a text leaks: the identifier kind and, for a learned value, its index among the
/// identifiers the detector was built from.
pub(crate) type Finding = (IdentifierKind, Option<usize>);

/// Where a learned value is looked for.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Scope {
    /// In every text, JSON keys included.
    Anywhere,
    /// In the data of a text: its values and the keys that the owner could have chosen, not the
    /// keys of the firmware.
    Data,
}

/// One folded spelling of a learned identifier.
struct Needle {
    /// The spelling, folded.
    folded: String,
    /// The identifier's kind.
    kind: IdentifierKind,
    /// The identifier's index among those the detector was built from.
    index: usize,
    /// Where it is looked for.
    scope: Scope,
}

/// Where `identifier` is looked for.
///
/// A short generic name, one an owner chose of fewer than [`ANYWHERE_MIN_CHARS`] letters (the
/// length below which the anonymizer and the check read a value as a whole word only), can be
/// spelled like a key of the firmware without being it, so it is not looked for among those
/// keys; everything else is looked for everywhere.
fn scope_of(identifier: &Identifier) -> Scope {
    let generic = identifier.value.chars().count() < ANYWHERE_MIN_CHARS
        && identifier
            .value
            .chars()
            .all(|letter| letter.is_ascii_alphabetic());
    if identifier.kind.is_name() && generic {
        Scope::Data
    } else {
        Scope::Anywhere
    }
}

/// Every learned identifier in each spelling the self-check looks for.
pub(crate) struct Detector<'identifiers> {
    /// The identifiers, for naming the one behind an address hit.
    identifiers: &'identifiers [Identifier],
    /// Folded spellings with their kind, identifier index and scope.
    needles: Vec<Needle>,
    /// Learned IPv4 addresses, also looked for in other spellings.
    ipv4: BTreeSet<Ipv4Addr>,
    /// `/48` prefixes of learned IPv6 addresses, also looked for inside other addresses.
    prefixes: BTreeSet<[u16; 3]>,
}

impl<'identifiers> Detector<'identifiers> {
    /// Prepares every spelling of `identifiers`.
    pub(crate) fn new(identifiers: &'identifiers [Identifier]) -> Self {
        let mut needles = Vec::new();
        let mut ipv4 = BTreeSet::new();
        let mut prefixes = BTreeSet::new();
        for (index, identifier) in identifiers.iter().enumerate() {
            let spellings = if identifier.kind == IdentifierKind::Mac {
                mac_forms::spellings(&identifier.value).to_vec()
            } else {
                vec![fold(&identifier.value)]
            };
            let scope = scope_of(identifier);
            needles.extend(spellings.into_iter().map(|folded| Needle {
                folded,
                kind: identifier.kind,
                index,
                scope,
            }));
            match identifier.value.parse::<IpAddr>() {
                Ok(IpAddr::V4(address)) => {
                    let _: bool = ipv4.insert(address);
                }
                Ok(IpAddr::V6(address)) => prefixes.extend(learned_prefixes(address)),
                Err(_) => {}
            }
        }
        Self {
            identifiers,
            needles,
            ipv4,
            prefixes,
        }
    }

    /// What `text` leaks under the self-check's rule: a learned value in any of its
    /// spellings, as written or percent-decoded, with Unicode case ignored; then a learned
    /// IPv4 address in another spelling, a learned IPv6 `/48` inside another address, or a
    /// foreign IPv6 address.
    pub(crate) fn finding(&self, text: &str) -> Option<Finding> {
        self.finding_in(text, text)
    }

    /// What `text` leaks when `data` is `text` with the keys of the firmware blanked: as
    /// [`Detector::finding`], except that a short generic name is looked for in `data` only.
    pub(crate) fn finding_in(&self, text: &str, data: &str) -> Option<Finding> {
        let haystacks = spellings_of(text);
        let blanked = (data != text).then(|| spellings_of(data));
        let data_haystacks = blanked.as_ref().unwrap_or(&haystacks);
        if let Some(needle) = self.needles.iter().find(|needle| {
            let held = match needle.scope {
                Scope::Anywhere => &haystacks,
                Scope::Data => data_haystacks,
            };
            held.iter()
                .any(|haystack| contains_folded(haystack, &needle.folded))
        }) {
            return Some((needle.kind, Some(needle.index)));
        }
        let address = |ipv4: &BTreeSet<Ipv4Addr>, prefixes: &BTreeSet<[u16; 3]>| {
            haystacks.iter().any(|haystack| {
                ipv4_forms::holds_learned(haystack, ipv4) || runs::holds_prefix(haystack, prefixes)
            })
        };
        if address(&self.ipv4, &self.prefixes) {
            let index = self.identifiers.iter().position(|identifier| {
                match identifier.value.parse::<IpAddr>() {
                    Ok(IpAddr::V4(learned)) => {
                        address(&BTreeSet::from([learned]), &BTreeSet::new())
                    }
                    Ok(IpAddr::V6(learned)) => address(
                        &BTreeSet::new(),
                        &learned_prefixes(learned).into_iter().collect(),
                    ),
                    Err(_) => false,
                }
            });
            return Some((IdentifierKind::Address, index));
        }
        haystacks
            .iter()
            .any(|haystack| has_foreign_ipv6(haystack))
            .then_some((IdentifierKind::Address, None))
    }
}

/// `text` folded, and also percent-decoded and folded when it holds an escape or a plus.
fn spellings_of(text: &str) -> Vec<String> {
    let decoded = text
        .contains(['%', '+'])
        .then(|| fold(&percent_decoded(text)));
    [Some(fold(text)), decoded].into_iter().flatten().collect()
}
