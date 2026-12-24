//! What a removal's operation, labels and refreshed tab are, per kind of entry.

use kcc_domain::dns;
use kcc_i18n::{bundle::MessageKey, keys};

use super::{dns_entry_target::Target, screen::Tab};
use crate::page_kit::action::Operation;

impl Target {
    /// The DNS write whose permission the removal needs, audited as its own action.
    pub(crate) const fn operation(&self) -> Operation {
        let (name, action) = match self {
            Self::Record {
                domain: _,
                address: _,
            } => ("static_host", "web.dns_record_remove"),
            Self::List { list: _ } => ("fqdn_group", "web.dns_list_remove"),
            Self::Entry {
                list: _,
                excluded: _,
                domain: _,
            } => ("fqdn_group", "web.dns_list_entry_remove"),
            Self::Route {
                list: _,
                interface: _,
            } => ("route", "web.dns_route_remove"),
            Self::Assignment {
                host: _,
                profile: _,
                name: _,
            } => ("filter_profile", "web.dns_assignment_remove"),
            Self::Profile(_) => ("filter_profile", "web.dns_profile_remove"),
        };
        Operation::write(&dns::DESCRIPTOR, name, action)
    }

    /// The label of the row action, and the confirmation's title and text.
    pub(crate) const fn texts(&self) -> (MessageKey, MessageKey, MessageKey) {
        match self {
            Self::Record {
                domain: _,
                address: _,
            } => (
                keys::WEB_DNS_RECORD_REMOVE,
                keys::WEB_DNS_RECORD_REMOVE_TITLE,
                keys::WEB_DNS_RECORD_REMOVE_TEXT,
            ),
            Self::List { list: _ } => (
                keys::WEB_DNS_LIST_REMOVE,
                keys::WEB_DNS_LIST_REMOVE_TITLE,
                keys::WEB_DNS_LIST_REMOVE_TEXT,
            ),
            Self::Entry {
                list: _,
                excluded: _,
                domain: _,
            } => (
                keys::WEB_DNS_ENTRY_REMOVE,
                keys::WEB_DNS_ENTRY_REMOVE_TITLE,
                keys::WEB_DNS_ENTRY_REMOVE_TEXT,
            ),
            Self::Route {
                list: _,
                interface: _,
            } => (
                keys::WEB_DNS_ROUTE_REMOVE,
                keys::WEB_DNS_ROUTE_REMOVE_TITLE,
                keys::WEB_DNS_ROUTE_REMOVE_TEXT,
            ),
            Self::Profile(_) => (
                keys::WEB_DNS_PROFILE_REMOVE,
                keys::WEB_DNS_PROFILE_REMOVE_TITLE,
                keys::WEB_DNS_PROFILE_REMOVE_TEXT,
            ),
            Self::Assignment {
                host: _,
                profile: _,
                name: _,
            } => (
                keys::WEB_DNS_ASSIGNMENT_REMOVE,
                keys::WEB_DNS_ASSIGNMENT_REMOVE_TITLE,
                keys::WEB_DNS_ASSIGNMENT_REMOVE_TEXT,
            ),
        }
    }

    /// The tab the removal refreshes.
    pub(crate) const fn tab(&self) -> Tab {
        match self {
            Self::Record {
                domain: _,
                address: _,
            } => Tab::Records,
            Self::List { list: _ }
            | Self::Entry {
                list: _,
                excluded: _,
                domain: _,
            } => Tab::Lists,
            Self::Route {
                list: _,
                interface: _,
            } => Tab::Routes,
            Self::Profile(_)
            | Self::Assignment {
                host: _,
                profile: _,
                name: _,
            } => Tab::Filtering,
        }
    }
}
