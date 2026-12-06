//! What a new Wi-Fi network is made of: its group id, name, password, segment and security,
//! and the 802.11r mobility domain a network may be given.

use kcc_rci::ObjectName;
use secrecy::SecretString;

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
