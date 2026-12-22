//! What a new tunnel connection is made of, and the rules every surface shares.

use core::net::{IpAddr, Ipv4Addr};

use kcc_catalog::ValidationIssue;
use secrecy::{ExposeSecret, SecretString};

use super::{TunnelKind, import_url};
use crate::{DomainError, Result};

/// The most digits the number of an interface name may have.
const NUMBER_DIGITS: usize = 6;

/// The longest description, login and interface name, in bytes.
const TEXT_BYTES: usize = 64;

/// The longest host name or address of a peer, in bytes.
const PEER_BYTES: usize = 253;

/// The longest password, in bytes.
const PASSWORD_BYTES: usize = 128;

/// A field of a new tunnel that a rule refuses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "callers match every field; a new one has to break their build"
)]
pub enum TunnelField {
    /// The kind of connection.
    Kind,
    /// The interface name.
    Id,
    /// The description.
    Description,
    /// The server (PPP kinds) or the far end of the tunnel.
    Peer,
    /// The URL the profile of an OpenVPN or WireGuard connection is imported from.
    Url,
    /// The login of a PPP connection.
    Login,
    /// The password of a PPP connection.
    Password,
    /// The near end of a tunnel: an address or an interface.
    Source,
    /// The address of the tunnel interface.
    Address,
    /// The mask of the address of the tunnel interface.
    Mask,
    /// The `EoIP` tunnel number.
    EoipId,
    /// The interface a PPP connection is made through.
    Via,
}

impl TunnelField {
    /// The name the field has in a validation finding.
    #[must_use]
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kind => "kind",
            Self::Id => "id",
            Self::Description => "description",
            Self::Peer => "peer",
            Self::Url => "url",
            Self::Login => "login",
            Self::Password => "password",
            Self::Source => "source",
            Self::Address => "address",
            Self::Mask => "mask",
            Self::EoipId => "eoip-id",
            Self::Via => "via",
        }
    }
}

/// A tunnel connection to add.
///
/// The server or far end, the login's password and nothing else of it that a router keeps
/// private is held in protected storage: no printable form of a spec shows them.
#[derive(Clone, Debug)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the type is named after what it is, as the neighbours' types are, and surfaces import it through its module"
)]
pub struct TunnelSpec {
    /// The kind of connection.
    pub kind: TunnelKind,
    /// The interface name: the kind's prefix and a number.
    pub id: String,
    /// The description.
    pub description: Option<String>,
    /// The server of a PPP connection, the far end of an IP tunnel, or the URL the router
    /// fetches the profile of an OpenVPN or WireGuard connection from: a URL can carry a token,
    /// so it is never shown.
    pub peer: SecretString,
    /// The login of a PPP connection.
    pub login: Option<String>,
    /// The password of a PPP connection.
    pub password: Option<SecretString>,
    /// The near end of an IP tunnel: an IPv4 address or a listed interface.
    pub source: Option<String>,
    /// The address and mask of an IP tunnel's own interface.
    pub address: Option<(String, String)>,
    /// The number of an `EoIP` tunnel.
    pub eoip_id: Option<u16>,
    /// The interface a PPP connection is made through.
    pub via: Option<String>,
    /// Whether to bring the connection up once it is built, as a second change.
    pub enabled: bool,
}

impl TunnelSpec {
    /// A connection `id` of `kind` to `peer`, built down and with nothing else set.
    #[inline]
    #[must_use]
    pub const fn new(kind: TunnelKind, id: String, peer: SecretString) -> Self {
        Self {
            kind,
            id,
            description: None,
            peer,
            login: None,
            password: None,
            source: None,
            address: None,
            eoip_id: None,
            via: None,
            enabled: false,
        }
    }

    /// The fields no router would take whatever it holds, so that nothing is sent for them.
    #[inline]
    #[must_use]
    pub fn invalid_fields(&self) -> Vec<TunnelField> {
        let ppp = self.kind.is_ppp();
        let imports = self.kind.imports();
        let ip_tunnel = !ppp && !imports;
        let eoip = self.kind == TunnelKind::Eoip;
        let password = self.password.as_ref().map(ExposeSecret::expose_secret);
        let (address, mask) = self
            .address
            .as_ref()
            .map_or((None, None), |(address, mask)| (Some(address), Some(mask)));
        [
            (TunnelField::Id, self.kind.names(&self.id)),
            (
                TunnelField::Description,
                self.description
                    .as_deref()
                    .is_none_or(|text| !imports && is_text(text)),
            ),
            (
                if imports {
                    TunnelField::Url
                } else {
                    TunnelField::Peer
                },
                peer_is_valid(self, ppp),
            ),
            (
                TunnelField::Login,
                self.login
                    .as_deref()
                    .map_or(!ppp, |login| ppp && is_text(login)),
            ),
            (
                TunnelField::Password,
                password.map_or(!ppp, |text| ppp && is_password(text)),
            ),
            (
                TunnelField::Source,
                self.source
                    .as_deref()
                    .is_none_or(|source| ip_tunnel && (is_address(source) || is_name(source))),
            ),
            (
                TunnelField::Address,
                address.is_none_or(|text| ip_tunnel && is_address(text)),
            ),
            (
                TunnelField::Mask,
                mask.is_none_or(|text| ip_tunnel && is_mask(text)),
            ),
            (
                TunnelField::EoipId,
                match (eoip, self.eoip_id) {
                    (true, Some(number)) => number != 0,
                    (false, None) => true,
                    (true, None) | (false, Some(_)) => false,
                },
            ),
            (
                TunnelField::Via,
                self.via.as_deref().is_none_or(|name| ppp && is_name(name)),
            ),
        ]
        .into_iter()
        .filter_map(|(field, valid)| (!valid).then_some(field))
        .collect()
    }

    /// The fields refused, as the catalog's finding.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] naming each refused field.
    pub(super) fn checked(&self) -> Result<()> {
        let fields = self.invalid_fields();
        if fields.is_empty() {
            return Ok(());
        }
        Err(DomainError::Validation {
            issues: fields
                .into_iter()
                .map(|field| ValidationIssue::InvalidValue {
                    field: field.name().to_owned(),
                })
                .collect(),
        })
    }
}

/// Whether the peer of `spec` is one its kind takes: a host name or address for a PPP
/// connection, an IP address for a tunnel, a URL the router may fetch for an import.
fn peer_is_valid(spec: &TunnelSpec, ppp: bool) -> bool {
    let peer = spec.peer.expose_secret();
    if spec.kind.imports() {
        import_url::is_valid(peer)
    } else if ppp {
        (1..=PEER_BYTES).contains(&peer.len())
            && peer.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'_')
            })
    } else {
        peer.parse::<IpAddr>().is_ok()
    }
}

/// Whether `text` is a description or a login: 1 to 64 bytes and no control character.
fn is_text(text: &str) -> bool {
    (1..=TEXT_BYTES).contains(&text.len()) && !text.chars().any(char::is_control)
}

/// Whether `text` is a password: 1 to 128 bytes and no control character.
fn is_password(text: &str) -> bool {
    (1..=PASSWORD_BYTES).contains(&text.len()) && !text.chars().any(char::is_control)
}

/// Whether `text` is an IPv4 address.
fn is_address(text: &str) -> bool {
    text.parse::<Ipv4Addr>().is_ok()
}

/// Whether `text` is an IPv4 mask: ones, then zeros.
fn is_mask(text: &str) -> bool {
    text.parse::<Ipv4Addr>().is_ok_and(|mask| {
        let bits = u32::from(mask);
        bits.leading_ones() == bits.count_ones()
    })
}

/// Whether `text` can name an interface: 1 to 64 letters, digits and `/_.-`, starting with a
/// letter. Whether the router lists it is the planner's to check.
fn is_name(text: &str) -> bool {
    (1..=TEXT_BYTES).contains(&text.len())
        && text.starts_with(|first: char| first.is_ascii_alphabetic())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'.' | b'-'))
}

/// Whether `name` is `prefix` and a number of at most [`NUMBER_DIGITS`] digits.
pub(super) fn is_numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|number| {
        (1..=NUMBER_DIGITS).contains(&number.len())
            && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}
