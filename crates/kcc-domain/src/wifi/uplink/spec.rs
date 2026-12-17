//! What a connection of a station is made of: its network name, security, password and
//! description, with every rule checked before anything is sent.

use kcc_rci::ObjectName;
use secrecy::{ExposeSecret as _, SecretString};

use crate::wifi::network_spec::NetworkSpec;

/// The most characters a description holds.
const DESCRIPTION_CHARS: usize = 64;

/// The security of the network a station connects to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UplinkSecurity {
    /// An open network: no password.
    Open,
    /// WPA2 with a password.
    Wpa2,
    /// WPA3 with a password.
    Wpa3,
    /// Opportunistic wireless encryption: encrypted, no password.
    Owe,
}

impl UplinkSecurity {
    /// Every security.
    pub const ALL: [Self; 4] = [Self::Open, Self::Wpa2, Self::Wpa3, Self::Owe];

    /// The word the command line and the tool arguments call the security, which is the word
    /// of the router's `encryption` command for every security but an open network.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wpa2 => "wpa2",
            Self::Wpa3 => "wpa3",
            Self::Owe => "owe",
        }
    }

    /// The security `word` names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|security| security.word().eq_ignore_ascii_case(word))
    }

    /// Whether the security takes a password.
    #[inline]
    #[must_use]
    pub const fn has_password(self) -> bool {
        matches!(self, Self::Wpa2 | Self::Wpa3)
    }

    /// The catalog command that sets the security, none for an open network.
    pub(super) const fn command(self) -> Option<&'static str> {
        match self {
            Self::Open => None,
            Self::Wpa2 => Some("interface encryption wpa2"),
            Self::Wpa3 => Some("interface encryption wpa3"),
            Self::Owe => Some("interface encryption owe"),
        }
    }
}

/// A field of a connection that a rule refuses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "callers match every field; a new one has to break their build"
)]
pub enum UplinkField {
    /// The network name.
    Ssid,
    /// The password.
    Password,
    /// The description.
    Description,
}

impl UplinkField {
    /// The name the field has in a validation finding.
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Ssid => "ssid",
            Self::Password => "psk",
            Self::Description => "description",
        }
    }
}

/// A connection of a station.
#[derive(Clone, Debug)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the type is named after what it is, as the neighbours' specs are, and surfaces import it through its module"
)]
pub struct UplinkSpec {
    /// The station, spelled as the router lists it.
    pub station: ObjectName,
    /// The network name.
    pub ssid: String,
    /// The security of the network.
    pub security: UplinkSecurity,
    /// The password, held only in protected storage; present exactly for a security that
    /// takes one.
    pub password: Option<SecretString>,
    /// The name of the provider, kept as the station's description.
    pub description: Option<String>,
}

impl UplinkSpec {
    /// A connection of `station` to the network `ssid` with `security`.
    #[inline]
    #[must_use]
    pub const fn new(station: ObjectName, ssid: String, security: UplinkSecurity) -> Self {
        Self {
            station,
            ssid,
            security,
            password: None,
            description: None,
        }
    }

    /// The fields a rule refuses whatever the router holds: a network name the router does
    /// not take, a password that is missing, one for a network without a password, or one the
    /// router does not take, and a description that is empty, long or holds a control
    /// character.
    #[inline]
    #[must_use]
    pub fn invalid_fields(&self) -> Vec<UplinkField> {
        let password = match (&self.password, self.security.has_password()) {
            (Some(text), true) => NetworkSpec::password_is_valid(text.expose_secret()),
            (None, false) => true,
            (Some(_), false) | (None, true) => false,
        };
        let description = self.description.as_ref().is_none_or(|text| {
            !text.is_empty()
                && text.chars().count() <= DESCRIPTION_CHARS
                && !text.chars().any(char::is_control)
        });
        [
            (UplinkField::Ssid, NetworkSpec::ssid_is_valid(&self.ssid)),
            (UplinkField::Password, password),
            (UplinkField::Description, description),
        ]
        .into_iter()
        .filter_map(|(field, valid)| (!valid).then_some(field))
        .collect()
    }
}
