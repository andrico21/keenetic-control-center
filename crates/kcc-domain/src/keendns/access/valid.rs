//! The forms of an entry's name and of its upstream host, checked before anything is sent.
//!
//! The name is the label of the entry's address under the KeenDNS name; the catalog documents
//! the host as a MAC address, an IP address or a fully qualified domain name.

use core::net::IpAddr;

use kcc_catalog::ValidationIssue;

use crate::{DomainError, Result};

/// The longest label a domain name may have.
const LABEL_LIMIT: usize = 63;

/// The longest fully qualified domain name.
const FQDN_LIMIT: usize = 253;

/// Words the router reads as options of `ip http proxy <name>`, never as a name.
const RESERVED: [&str; 6] = ["upstream", "no", "auth", "security-level", "ssl", "domain"];

/// The refusal of the member `field` before anything is sent.
pub(super) fn refused(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// Whether `label` is one DNS label of lowercase letters, digits and inner hyphens.
fn is_label(label: &str, lowercase_only: bool) -> bool {
    !label.is_empty()
        && label.len() <= LABEL_LIMIT
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|byte| {
            byte.is_ascii_digit()
                || byte == b'-'
                || if lowercase_only {
                    byte.is_ascii_lowercase()
                } else {
                    byte.is_ascii_alphabetic()
                }
        })
}

/// Whether `text` is six pairs of hex digits joined by colons.
fn is_mac(text: &str) -> bool {
    let pairs: Vec<&str> = text.split(':').collect();
    pairs.len() == 6
        && pairs
            .iter()
            .all(|pair| pair.len() == 2 && pair.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// An entry name accepted as one DNS label the router does not read as an option.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] naming `name`.
pub(super) fn name(typed: &str) -> Result<()> {
    if is_label(typed, true) && !RESERVED.contains(&typed) {
        Ok(())
    } else {
        Err(refused("name"))
    }
}

/// An upstream host accepted as an IP address, a MAC address or an ASCII domain name (an
/// international name goes in as its punycode); an address-like name that is no address is
/// refused.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] naming `host`.
pub(super) fn host(typed: &str) -> Result<()> {
    if typed.len() > FQDN_LIMIT {
        return Err(refused("host"));
    }
    let domain = typed.split('.').all(|label| is_label(label, false))
        && typed
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|byte| byte.is_ascii_digit()));
    if domain || typed.parse::<IpAddr>().is_ok() || is_mac(typed) {
        Ok(())
    } else {
        Err(refused("host"))
    }
}
