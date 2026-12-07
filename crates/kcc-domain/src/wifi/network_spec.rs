//! What a new Wi-Fi network is made of: its group id, name, password, segment and security,
//! and the 802.11r mobility domain a network may be given.

use core::ops::RangeInclusive;

use kcc_rci::ObjectName;
use secrecy::{ExposeSecret as _, SecretString};

use super::networks::Network;

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    clippy::expect_used,
    reason = "test assertions are not rendered API documentation"
)]
mod tests;

/// Longest network id, in bytes.
const ID_BYTES: usize = 32;

/// Longest network name, in bytes (IEEE 802.11).
const SSID_BYTES: usize = 32;

/// Shortest and longest Wi-Fi password written as text, in bytes.
const PASSWORD_BYTES: RangeInclusive<usize> = 8..=63;

/// Length of a Wi-Fi password written as hexadecimal digits.
const PASSWORD_HEX_DIGITS: usize = 64;

/// A field of a new network that a rule refuses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "callers match every field; a new one has to break their build"
)]
pub enum NetworkField {
    /// The group id.
    Id,
    /// The network name.
    Ssid,
    /// The Wi-Fi password.
    Password,
}

impl NetworkField {
    /// The name the field has in a validation finding.
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Ssid => "ssid",
            Self::Password => "psk",
        }
    }
}

/// The security a new network is created with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NetworkEncryption {
    /// WPA2.
    Wpa2,
    /// WPA3.
    Wpa3,
}

impl NetworkEncryption {
    /// The word the router's command takes.
    pub(super) const fn word(self) -> &'static str {
        match self {
            Self::Wpa2 => "wpa2",
            Self::Wpa3 => "wpa3",
        }
    }
}

/// A network to add.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct NetworkSpec {
    /// The id of the new group.
    pub id: ObjectName,
    /// The network name.
    pub ssid: String,
    /// The Wi-Fi password, held only in protected storage.
    pub password: SecretString,
    /// The segment the network is bound to.
    pub segment: ObjectName,
    /// The security.
    pub encryption: NetworkEncryption,
}

impl NetworkSpec {
    /// A network `id` named `ssid`, protected by `password` and bound to `segment`.
    #[inline]
    #[must_use]
    pub const fn new(
        id: ObjectName,
        ssid: String,
        password: SecretString,
        segment: ObjectName,
        encryption: NetworkEncryption,
    ) -> Self {
        Self {
            id,
            ssid,
            password,
            segment,
            encryption,
        }
    }

    /// Whether `id` is a network id the router takes: 1 to 32 letters, digits, `-` and `_`,
    /// which is what the Web page takes whichever surface the id came from.
    #[inline]
    #[must_use]
    pub fn id_is_valid(id: &str) -> bool {
        (1..=ID_BYTES).contains(&id.len())
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }

    /// Whether `ssid` is a network name the router takes: 1 to 32 bytes (not characters)
    /// without a control character.
    #[inline]
    #[must_use]
    pub fn ssid_is_valid(ssid: &str) -> bool {
        (1..=SSID_BYTES).contains(&ssid.len()) && !ssid.chars().any(char::is_control)
    }

    /// Whether `password` is one the router takes for `wpa psk`: 8 to 63 printable ASCII
    /// characters, or exactly 64 hexadecimal digits (a 256-bit key). The router's manual gives
    /// these two forms; the catalog types the argument as a plain string.
    #[inline]
    #[must_use]
    pub fn password_is_valid(password: &str) -> bool {
        let text = PASSWORD_BYTES.contains(&password.len())
            && password.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
        let hex = password.len() == PASSWORD_HEX_DIGITS
            && password.bytes().all(|byte| byte.is_ascii_hexdigit());
        text || hex
    }

    /// The fields the router would refuse whatever it already holds, so that nothing is sent
    /// for them.
    #[inline]
    #[must_use]
    pub fn invalid_fields(&self) -> Vec<NetworkField> {
        [
            (NetworkField::Id, Self::id_is_valid(self.id.as_str())),
            (NetworkField::Ssid, Self::ssid_is_valid(&self.ssid)),
            (
                NetworkField::Password,
                Self::password_is_valid(self.password.expose_secret()),
            ),
        ]
        .into_iter()
        .filter_map(|(field, valid)| (!valid).then_some(field))
        .collect()
    }

    /// Whether `id` is one the router could take for the id of a listed network: it differs
    /// only by letter case or leading zeros, and a router that folds them would overwrite
    /// the network.
    #[inline]
    #[must_use]
    pub fn id_clashes(id: &str, listed: &[Network]) -> bool {
        let wanted = folded(id);
        listed.iter().any(|network| folded(&network.id) == wanted)
    }

    /// Whether `ssid` is the name of a listed network: the router's manual says a name must
    /// be unique among its networks.
    #[inline]
    #[must_use]
    pub fn ssid_clashes(ssid: &str, listed: &[Network]) -> bool {
        listed
            .iter()
            .any(|network| network.ssid.as_deref() == Some(ssid))
    }

    /// Whether `network`, listed under this spec's id, can be the one an addition of this spec
    /// builds: none of the name, segment and security the addition sets holds another value.
    /// A value the router does not list yet (a line the router refused) does not tell otherwise.
    pub(super) fn describes(&self, network: &Network) -> bool {
        let name = network.ssid.as_deref().is_none_or(|held| held == self.ssid);
        let segment = network
            .segment
            .as_deref()
            .is_none_or(|held| held == self.segment.as_str());
        let security = network
            .encryption
            .as_deref()
            .is_none_or(|held| held.eq_ignore_ascii_case(self.encryption.word()));
        name && segment && security
    }

    /// The fields that clash with a network the router lists.
    #[inline]
    #[must_use]
    pub fn clashes(&self, listed: &[Network]) -> Vec<NetworkField> {
        [
            (NetworkField::Id, Self::id_clashes(self.id.as_str(), listed)),
            (NetworkField::Ssid, Self::ssid_clashes(&self.ssid, listed)),
        ]
        .into_iter()
        .filter_map(|(field, clash)| clash.then_some(field))
        .collect()
    }
}

/// `id` in lower case with the leading zeros of every run of digits dropped.
fn folded(id: &str) -> String {
    let mut folded = String::with_capacity(id.len());
    let mut chars = id.chars().peekable();
    let mut after_digit = false;
    while let Some(character) = chars.next() {
        if character == '0' && !after_digit && chars.peek().is_some_and(char::is_ascii_digit) {
            continue;
        }
        after_digit = character.is_ascii_digit();
        folded.push(character.to_ascii_lowercase());
    }
    folded
}

/// An 802.11r mobility domain: two bytes, as four hexadecimal digits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MobilityDomain(String);

impl MobilityDomain {
    /// The mobility domain `text` spells, or `None` when it is not four hexadecimal digits.
    #[inline]
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        (text.len() == 4 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| Self(text.to_owned()))
    }

    /// The four digits.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
