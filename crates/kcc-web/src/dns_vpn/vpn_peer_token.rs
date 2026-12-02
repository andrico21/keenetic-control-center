//! A peer's row token: how a peers page names a peer without carrying its key.
//!
//! An edit link or dialog names a peer by its position in the connection's list of peers,
//! which is kept in key order, and the fingerprint of its key. A write never trusts that:
//! it reads the peers again, finds the peer at that position, checks that its fingerprint
//! still matches and takes the key from the router's own answer, so a token that no longer
//! names the same peer names none and nothing is sent.

use core::fmt;

use kcc_domain::{
    Result as DomainResult, RouterCtx,
    vpn_clients::{
        self, WireGuardPeerStatus,
        wireguard_status::{FINGERPRINT_CHARS, PublicKey},
    },
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{vpn_actions::reading, vpn_forms::VpnForm};
use crate::page_kit::{action::Action, request::Params, respond::Answer};

/// The finding of a token that names no peer any more; a dialog shows it as its problem.
pub(crate) const CHANGED: (&str, MessageKey) = ("peer_row", keys::WEB_VPN_ERROR_PEER_CHANGED);

/// Most digits of a position in a token.
const INDEX_DIGITS: usize = 4;

/// The token of one peer of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerToken {
    /// The peer's position in the connection's list of peers.
    index: usize,
    /// The fingerprint of the peer's key.
    fingerprint: String,
}

impl PeerToken {
    /// The token of the peer at `index` of its connection's peers, when it reports a key.
    pub(crate) fn of(index: usize, peer: &WireGuardPeerStatus) -> Option<Self> {
        let key = peer.public_key.as_ref()?;
        Some(Self {
            index,
            fingerprint: key.fingerprint().to_owned(),
        })
    }

    /// The token written as `text`, or `None` when `text` is not one.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (index, fingerprint) = text.trim().split_once('.')?;
        let digits = (1..=INDEX_DIGITS).contains(&index.len())
            && index.bytes().all(|byte| byte.is_ascii_digit());
        let named = (1..=FINGERPRINT_CHARS).contains(&fingerprint.chars().count())
            && !fingerprint.chars().any(char::is_control);
        if !(digits && named) {
            return None;
        }
        Some(Self {
            index: index.parse().ok()?,
            fingerprint: fingerprint.to_owned(),
        })
    }

    /// The fingerprint of the peer the token names.
    pub(crate) fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The key of the peer this token names among `peers`, if the peer at its position
    /// still has its fingerprint.
    fn key_in<'peers>(&self, peers: &'peers [WireGuardPeerStatus]) -> Option<&'peers PublicKey> {
        let key = peers.get(self.index)?.public_key.as_ref()?;
        (key.fingerprint() == self.fingerprint).then_some(key)
    }
}

impl fmt::Display for PeerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.index, self.fingerprint)
    }
}

/// `action` again, and the key of the peer the form edits, as the peers the router reports
/// now name it; `None` for a form that edits none, and for a token that names no peer.
///
/// # Errors
///
/// Answers the audited failure when the connections cannot be read.
// NOT cancel-safe: an abandoned append may still be written.
pub(super) async fn edited<'call>(
    action: Action<'call>,
    form: VpnForm,
    values: &Params,
) -> Result<(Action<'call>, Option<String>), Answer> {
    let Some(token) = PeerToken::parse(values.text("peer")).filter(|_| form == VpnForm::PeerEdit)
    else {
        return Ok((action, None));
    };
    let tunnel = values.text("tunnel").trim();
    reading(action, async |ctx| named(ctx, tunnel, &token).await).await
}

/// The key of the peer of the connection `tunnel` that `token` names, from the peers the
/// router reports now; `None` when the list changed and the token names no peer any more.
///
/// # Errors
///
/// Returns the domain's error when the connections cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn named(ctx: &RouterCtx, tunnel: &str, token: &PeerToken) -> DomainResult<Option<String>> {
    let clients = vpn_clients::read_clients(ctx).await?;
    Ok(clients
        .iter()
        .find(|client| client.id == tunnel)
        .and_then(|client| client.wireguard.as_ref())
        .and_then(|wireguard| token.key_in(&wireguard.peers))
        .map(|key| key.expose().to_owned()))
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use kcc_domain::vpn_clients::WireGuardPeerStatus;
    use serde_json::json;

    use super::PeerToken;

    /// A peer reporting `key`.
    fn peer(key: &str) -> WireGuardPeerStatus {
        serde_json::from_value(json!({"public-key": key})).unwrap_or_default()
    }

    /// Todo 32: a token carries the position and the fingerprint, and only those.
    #[test]
    fn a_token_names_a_position_and_a_fingerprint_and_nothing_longer() {
        let whole = "+/v7+/v7+/v7+/v7=";
        let token = PeerToken::of(3, &peer(whole)).map(|token| token.to_string());
        assert_eq!(token.as_deref(), Some("3.+/v7+/v7"));
        assert_eq!(
            token
                .as_deref()
                .and_then(PeerToken::parse)
                .map(|parsed| parsed.fingerprint().to_owned()),
            Some("+/v7+/v7".to_owned())
        );
        for refused in [
            "",
            "3",
            "3.",
            ".abcd",
            "x.abcd",
            "+3.abcd",
            "12345.abcd",
            "3.123456789",
            "3.a\nb",
        ] {
            assert_eq!(PeerToken::parse(refused), None, "{refused:?}");
        }
        assert_eq!(PeerToken::of(0, &WireGuardPeerStatus::default()), None);
    }
}
