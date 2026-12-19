//! The Domain name card: the booked KeenDNS name of `show ndns` and whether its addresses
//! are up to date. Read only; the KeenDNS page books and releases names.

use kcc_domain::keendns::KeenDnsState;
use kcc_i18n::{bundle::MessageKey, keys};
use serde_json::Value;

/// What the Domain name card shows.
#[derive(Debug, Clone, Default)]
pub(crate) enum DomainCard {
    /// The read failed or its answer does not decode.
    #[default]
    Unavailable,
    /// The router has no name booked.
    Unbooked,
    /// The booked name.
    Booked {
        /// The full name, `label.domain`.
        name: String,
        /// Whether its addresses are up to date, when the router says.
        updated: Option<bool>,
    },
}

impl DomainCard {
    /// The card of the `show ndns` answer `ndns` of the router `router`.
    pub(crate) fn new(router: &str, ndns: &Value) -> Self {
        if ndns.is_null() {
            return Self::Unavailable;
        }
        let Ok(state) = KeenDnsState::from_answer(router, ndns) else {
            return Self::Unavailable;
        };
        state
            .booked_name()
            .map_or(Self::Unbooked, |name| Self::Booked {
                name: super::bounded(name),
                updated: state.updated,
            })
    }

    /// The booked name, cut to the length a card shows.
    pub(crate) fn name(&self) -> Option<&str> {
        match self {
            Self::Booked { name, updated: _ } => Some(name),
            Self::Unavailable | Self::Unbooked => None,
        }
    }

    /// The note shown instead of a name: "not available" or "no name is booked".
    pub(crate) const fn note(&self) -> Option<MessageKey> {
        match self {
            Self::Unavailable => Some(keys::WEB_DASHBOARD_DOMAIN_UNAVAILABLE),
            Self::Unbooked => Some(keys::WEB_SYSTEM_KEENDNS_NONE),
            Self::Booked {
                name: _,
                updated: _,
            } => None,
        }
    }

    /// Whether the booked name's addresses are up to date.
    pub(crate) const fn update(&self) -> MessageKey {
        match self {
            Self::Booked {
                name: _,
                updated: Some(true),
            } => keys::WEB_DASHBOARD_DOMAIN_UPDATED,
            Self::Booked {
                name: _,
                updated: Some(false),
            } => keys::WEB_DASHBOARD_DOMAIN_PENDING,
            Self::Booked {
                name: _,
                updated: None,
            }
            | Self::Unavailable
            | Self::Unbooked => keys::WEB_KIT_NOT_REPORTED,
        }
    }
}
