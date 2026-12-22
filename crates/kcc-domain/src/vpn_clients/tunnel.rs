//! Tunnel connections: PPTP, L2TP and SSTP client connections, OpenVPN connections, and the
//! IPIP, GRE, `EoIP` and IPv6-in-IPv4 tunnels.
//!
//! A connection is an interface of the router's configuration, named by its kind and a number.
//! The server or far end of a connection and its password are secrets: a read shows only
//! whether each is set, a plan holds them in protected storage and reads them back only as
//! stored and different from what was there.
//!
//! An OpenVPN or WireGuard connection is added by importing a profile: the router fetches the
//! URL and makes the interface from it, so kcc never holds the profile's keys or peers. The URL
//! is as secret as the server of a PPP connection, since it can carry a token.

pub mod add;
mod import_host;
mod import_url;
mod item;
mod lines;
mod plan;
mod read;
pub mod spec;
mod undo;

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeResult};
use serde::Serialize;

use self::{add::TunnelAddError, spec::TunnelSpec};
use crate::{ChangeOp, Result, RouterCtx};

/// A kind of tunnel connection.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the type is named after what it is, as the neighbours' types are, and surfaces import it through its module"
)]
pub enum TunnelKind {
    /// A PPTP client connection.
    Pptp,
    /// An L2TP client connection.
    L2tp,
    /// An SSTP client connection.
    Sstp,
    /// An OpenVPN client connection.
    #[serde(rename = "openvpn")]
    OpenVpn,
    /// A WireGuard connection.
    #[serde(rename = "wireguard")]
    WireGuard,
    /// An IP-in-IP tunnel.
    Ipip,
    /// A GRE tunnel.
    Gre,
    /// An Ethernet-over-IP (`EoIP`) tunnel.
    Eoip,
    /// An IPv6-in-IPv4 tunnel.
    #[serde(rename = "ipv6in4")]
    Ipv6In4,
}

impl TunnelKind {
    /// Every kind.
    pub const ALL: [Self; 9] = [
        Self::Pptp,
        Self::L2tp,
        Self::Sstp,
        Self::OpenVpn,
        Self::WireGuard,
        Self::Ipip,
        Self::Gre,
        Self::Eoip,
        Self::Ipv6In4,
    ];

    /// The prefix of the name of every interface of the kind.
    #[inline]
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Pptp => "PPTP",
            Self::L2tp => "L2TP",
            Self::Sstp => "SSTP",
            Self::OpenVpn => "OpenVPN",
            Self::WireGuard => "Wireguard",
            Self::Ipip => "IPIP",
            Self::Gre => "Gre",
            Self::Eoip => "EoIP",
            Self::Ipv6In4 => "IPv6in4",
        }
    }

    /// The word the command line and the tool arguments call the kind.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Pptp => "pptp",
            Self::L2tp => "l2tp",
            Self::Sstp => "sstp",
            Self::OpenVpn => "openvpn",
            Self::WireGuard => "wireguard",
            Self::Ipip => "ipip",
            Self::Gre => "gre",
            Self::Eoip => "eoip",
            Self::Ipv6In4 => "ipv6in4",
        }
    }

    /// The kind `word` names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.word().eq_ignore_ascii_case(word))
    }

    /// Whether the kind is a PPP connection: a server, a login and a password.
    #[inline]
    #[must_use]
    pub const fn is_ppp(self) -> bool {
        matches!(self, Self::Pptp | Self::L2tp | Self::Sstp)
    }

    /// Whether a connection of the kind is added by importing the profile the router fetches
    /// from a URL, which is also the only thing it takes to add one.
    #[inline]
    #[must_use]
    pub const fn imports(self) -> bool {
        matches!(self, Self::OpenVpn | Self::WireGuard)
    }

    /// Whether `name` is an interface name of the kind: its prefix and a number.
    #[inline]
    #[must_use]
    pub fn names(self, name: &str) -> bool {
        spec::is_numbered(name, self.prefix())
    }

    /// The kind of the interface `name` that `show interface` reports as `reported`, in any
    /// letter case; the name tells when the router reports no type.
    pub(super) fn of_interface(reported: Option<&str>, name: &str) -> Option<Self> {
        let by_type = reported.and_then(|word| {
            let folded = word.to_ascii_lowercase();
            match folded.as_str() {
                "ip6in4" | "6in4" => Some(Self::Ipv6In4),
                other => Self::from_word(other),
            }
        });
        by_type.or_else(|| Self::ALL.into_iter().find(|kind| kind.names(name)))
    }
}

/// A tunnel connection as the router lists it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Tunnel {
    /// The interface name, exactly as the router spells it.
    pub id: String,
    /// The kind of connection.
    pub kind: TunnelKind,
    /// Whether the configuration brings the connection up.
    pub up: bool,
    /// The state the router reports.
    pub state: Option<String>,
    /// The description.
    pub description: Option<String>,
    /// The login of a PPP connection.
    pub login: Option<String>,
    /// The near end of an IP tunnel.
    pub source: Option<String>,
    /// The number of an `EoIP` tunnel.
    pub eoip_id: Option<u32>,
    /// Whether a server or far end is set; its value is never read into this model.
    pub peer_set: bool,
    /// Whether a password is set; its value is never read into this model.
    pub password_set: bool,
}

/// What a switch does to a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a connection is up or down: nothing else can be asked"
)]
#[expect(
    clippy::module_name_repetitions,
    reason = "the type is named after what it is, as the neighbours' types are, and surfaces import it through its module"
)]
pub enum TunnelSwitch {
    /// Bring the connection up.
    Up,
    /// Bring the connection down.
    Down,
}

/// Reads the tunnel connections of the router in name order.
///
/// A WireGuard connection is not listed here: [`crate::vpn_clients::read_clients`] lists it with its
/// peers. It is a kind of this module for what kcc adds, removes and switches, and the addition
/// reads it back among the rows of every kind.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<Tunnel>> {
    let rows = read::tunnels(router).await?;
    Ok(rows
        .into_iter()
        .filter(|row| row.kind != TunnelKind::WireGuard)
        .collect())
}

/// Plans a new connection: its lines and its read-backs, as the one operation
/// [`apply_add`] sends in two changes.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when a field breaks a rule, the catalog lacks a
/// command the kind needs on this router, or a listed interface is required that the router
/// does not list; [`crate::DomainError::ItemExists`] when the router already has an interface
/// of that name (up to letter case and leading zeros); and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_add(router: &RouterCtx, spec: &TunnelSpec) -> Result<ChangeOp> {
    plan::whole(router, spec).await
}

/// Plans the removal of the connection the router lists as `typed`, spelled exactly as the
/// router spells it: the line, the verdict and the read-back use the listed row's own name.
///
/// The removal is a write, and a management change when the connection may carry kcc's own
/// connection.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no connection of that
/// name, [`crate::DomainError::Validation`] when the catalog refuses the line, and the
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove(router: &RouterCtx, typed: &str) -> Result<ChangeOp> {
    item::remove(router, typed).await
}

/// Plans bringing the connection the router lists as `typed` up or down.
///
/// # Errors
///
/// As [`plan_remove`].
// NOT cancel-safe: see [`plan_remove`].
#[inline]
pub async fn plan_switch(
    router: &RouterCtx,
    typed: &str,
    switch: TunnelSwitch,
) -> Result<ChangeOp> {
    item::switch(router, typed, switch).await
}

/// Adds the connection `spec` describes, as the plan of [`plan_add`] and the removal of a
/// connection that fails to be made.
///
/// # Errors
///
/// Returns [`TunnelAddError::Domain`] for what [`plan_add`] refuses, and otherwise the error
/// that says what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
#[inline]
pub async fn apply_add(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &TunnelSpec,
) -> CoreResult<CliChangeResult, TunnelAddError> {
    add::run(changes, router, spec).await
}
