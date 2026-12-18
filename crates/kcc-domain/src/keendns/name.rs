//! The booked KeenDNS name: the state read from an answer, its label and domain, and whether
//! kcc reaches the router by it.

use alloc::format;

use serde_json::Value;

use super::KeenDnsState;
use crate::{Result, decode};

impl KeenDnsState {
    /// The state of a `show ndns` `answer` already read from the router logged as `router`,
    /// such as the poller's.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::UnreadableAnswer`] naming the first value that does not
    /// fit the state.
    #[inline]
    pub fn from_answer(router: &str, answer: &Value) -> Result<Self> {
        decode::value(router, "show ndns", answer)
    }

    /// The full booked name, `label.domain` (or the full `name` other firmware reports),
    /// when a name is booked: `booked` says so, or is not reported and a name is.
    #[inline]
    #[must_use]
    pub fn booked_name(&self) -> Option<String> {
        if self.booked == Some(false) {
            return None;
        }
        self.label_and_domain()
            .map(|(label, domain)| format!("{label}.{domain}"))
            .or_else(|| self.name.clone().filter(|name| !name.is_empty()))
    }

    /// The name as its label and domain: `name` and `domain` as 5.1.10 reports them, or a
    /// full `name` split at its first dot when no domain is reported.
    #[inline]
    #[must_use]
    pub fn label_and_domain(&self) -> Option<(&str, &str)> {
        let name = self.name.as_deref().filter(|name| !name.is_empty())?;
        self.domain
            .as_deref()
            .filter(|domain| !domain.is_empty())
            .map_or_else(|| name.split_once('.'), |domain| Some((name, domain)))
    }
}

/// Whether the router address `host` is the booked name or a name under it.
pub(super) fn reached_by(host: Option<&str>, booked: &str) -> bool {
    host.map(|found| found.trim_suffix('.'))
        .is_some_and(|found| {
            found.eq_ignore_ascii_case(booked)
                || found
                    .len()
                    .checked_sub(booked.len())
                    .and_then(|start| found.split_at_checked(start))
                    .is_some_and(|(label, rest)| {
                        label.ends_with('.') && rest.eq_ignore_ascii_case(booked)
                    })
        })
}
