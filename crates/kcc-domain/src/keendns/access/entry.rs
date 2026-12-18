//! Adding a published web application: its plan and its application as one or two changes.
//!
//! The router runs every line of a batch whatever an earlier line did, so an entry sent as one
//! batch can be left holding some of its lines, or published without its `auth`. The lines
//! that build the entry (its upstream, its options and, for a password protected one, its
//! `auth`) therefore go as one change, read back; only a built and verified entry is
//! published, as a second change. A change that fails after it may have sent its lines is
//! followed by the removal of the entry, but only when the router lists it holding no more
//! than the addition set; an entry that holds another upstream, option or exposure is left
//! alone.
//!
//! Two windows stay open, because RCI has no create-if-absent and no conditional delete: an
//! entry somebody else creates under the name between the build's own conflict check and the
//! router running the build is overwritten by it, and a change that reaches the router while
//! the removal is on its way is removed with the entry.
//!
//! The plan is here; `apply` sends it and `undo` takes back what a failure left.

use super::{AccessMode, Listed};
use crate::{ChangeOp, Result, RouterCtx};

pub mod apply;
mod plan;
mod undo;

/// The protocol a published entry speaks to its LAN host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UpstreamProtocol {
    /// Plain HTTP.
    Http,
    /// HTTPS.
    Https,
    /// HTTP CONNECT.
    Connect,
}

impl UpstreamProtocol {
    /// The router's word for the protocol.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Connect => "connect",
        }
    }

    /// The protocol a word names, in any letter case, as the catalog matches its keywords.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        [Self::Http, Self::Https, Self::Connect]
            .into_iter()
            .find(|protocol| protocol.word().eq_ignore_ascii_case(word))
    }
}

/// The LAN host and port an entry forwards to.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct UpstreamTarget {
    /// The protocol.
    pub protocol: UpstreamProtocol,
    /// The LAN host: an address, a MAC address or a host name, one plain word.
    pub host: String,
    /// The TCP port, 1 to 65535.
    pub port: u16,
}

impl UpstreamTarget {
    /// A target on `host` and `port` over `protocol`.
    #[inline]
    #[must_use]
    pub const fn new(protocol: UpstreamProtocol, host: String, port: u16) -> Self {
        Self {
            protocol,
            host,
            port,
        }
    }

    /// The router's `upstream` line words after the entry's name.
    pub(super) fn line(&self, name: &str) -> String {
        format!(
            "ip http proxy {name} upstream {} {} {}",
            self.protocol.word(),
            self.host,
            self.port
        )
    }

    /// Whether the router's `held` upstream is exactly this one.
    pub(super) fn is_exactly(&self, held: &super::Upstream) -> bool {
        held.protocol.is_some()
            && held.host.is_some()
            && held.port.is_some()
            && self.holds_no_more(held)
    }

    /// Whether the router's `held` upstream holds no more than this one: each member it has
    /// is the one set (the port is text there).
    pub(super) fn holds_no_more(&self, held: &super::Upstream) -> bool {
        let same =
            |seen: Option<&str>, set: &str| seen.is_none_or(|text| text.eq_ignore_ascii_case(set));
        held.protocol
            .as_deref()
            .is_none_or(|word| word.eq_ignore_ascii_case(self.protocol.word()))
            && same(held.host.as_deref(), &self.host)
            && same(held.port.as_deref(), &self.port.to_string())
    }
}

/// A published web application to add.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub struct EntrySpec {
    /// The entry's name: the label of its address under the KeenDNS name, one plain word.
    pub name: String,
    /// Where it forwards to.
    pub upstream: UpstreamTarget,
    /// Whether HTTP is redirected to HTTPS.
    pub ssl_redirect: bool,
    /// Whether it is published under the booked KeenDNS domain.
    pub ndns_domain: bool,
    /// Who may reach it from the Internet; anything but none is a second change.
    pub mode: AccessMode,
}

impl EntrySpec {
    /// An entry `name` forwarding to `upstream`, private and with no option.
    #[inline]
    #[must_use]
    pub const fn new(name: String, upstream: UpstreamTarget) -> Self {
        Self {
            name,
            upstream,
            ssl_redirect: false,
            ndns_domain: false,
            mode: AccessMode::None,
        }
    }

    /// Whether the router's `listed` entry is what this addition made, as far as `held` says
    /// the addition got.
    pub(super) fn describes(&self, listed: &Listed, held: Held) -> bool {
        let entry = &listed.entry;
        let published = listed.wire.public;
        match held {
            Held::Partial => {
                entry
                    .upstream
                    .as_ref()
                    .is_none_or(|upstream| self.upstream.holds_no_more(upstream))
                    && (!entry.ssl_redirect || self.ssl_redirect)
                    && (!entry.ndns_domain || self.ndns_domain)
                    && (!listed.wire.auth || self.mode == AccessMode::PasswordProtected)
                    && !published
            }
            Held::Built { publishing } => {
                entry
                    .upstream
                    .as_ref()
                    .is_some_and(|upstream| self.upstream.is_exactly(upstream))
                    && entry.ssl_redirect == self.ssl_redirect
                    && entry.ndns_domain == self.ndns_domain
                    && listed.wire.auth == (self.mode == AccessMode::PasswordProtected)
                    && (!published || (publishing && self.mode != AccessMode::None))
            }
        }
    }
}

/// How much of an addition the router's entry is expected to hold when the addition failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Held {
    /// The change that builds the entry failed part-way: any part of it, and never published.
    Partial,
    /// The build was read back: all of it, and published only when the publishing was sent.
    Built {
        /// Whether the failed change was the one that publishes it.
        publishing: bool,
    },
}

/// Plans the addition of the entry `spec` describes: the lines of both changes.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemExists`] when the router lists an entry of that name in any
/// letter case, [`crate::DomainError::InvalidCliToken`] for a word that is not one plain token,
/// [`crate::DomainError::Validation`] when the catalog refuses a line (an unknown host form, port 0)
/// and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_entry_add(router: &RouterCtx, spec: &EntrySpec) -> Result<ChangeOp> {
    Ok(plan::build(router, spec).await?.whole())
}
