//! What a removal on the records, lists and routes tabs names.
//!
//! A static record is named by domain and address, a domain list by name, one list entry
//! by list, kind and domain, a route by list and interface. Each has the operation whose
//! permission it needs, its audit action, the name the confirmation asks for, and the
//! change that removes it.

use kcc_domain::{
    Result as DomainResult,
    dns::{self, DnsChange},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{dns_read::DnsState, screen::Tab};
use crate::page_kit::{action::Operation, request::Params};

/// One removable DNS entry, named by the key the router lists it with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// A static record.
    Record {
        /// Domain name.
        domain: String,
        /// Resolved address.
        address: String,
    },
    /// A whole domain list.
    List {
        /// List name.
        list: String,
    },
    /// One included or excluded domain of a list.
    Entry {
        /// List name.
        list: String,
        /// Whether the domain is excluded.
        excluded: bool,
        /// The domain pattern.
        domain: String,
    },
    /// The route of a list through an interface.
    Route {
        /// List name.
        list: String,
        /// Egress interface.
        interface: String,
    },
}

impl Target {
    /// The entry the route segment `what` and the query `values` name, or `None` for a
    /// malformed request.
    pub(crate) fn from_params(what: &str, values: &Params) -> Option<Self> {
        let text = |name: &str| Some(values.text(name)).filter(|value| !value.is_empty());
        let target = match what {
            "record" => Self::Record {
                domain: text("domain")?.to_owned(),
                address: text("address")?.to_owned(),
            },
            "list" => Self::List {
                list: text("list")?.to_owned(),
            },
            "entry" => Self::Entry {
                list: text("list")?.to_owned(),
                excluded: match text("kind")? {
                    "include" => false,
                    "exclude" => true,
                    _ => return None,
                },
                domain: text("domain")?.to_owned(),
            },
            "route" => Self::Route {
                list: text("list")?.to_owned(),
                interface: text("interface")?.to_owned(),
            },
            _ => return None,
        };
        Some(target)
    }

    /// The route segment of the removal.
    pub(crate) const fn slug(&self) -> &'static str {
        match self {
            Self::Record {
                domain: _,
                address: _,
            } => "record",
            Self::List { list: _ } => "list",
            Self::Entry {
                list: _,
                excluded: _,
                domain: _,
            } => "entry",
            Self::Route {
                list: _,
                interface: _,
            } => "route",
        }
    }

    /// The query pairs of the removal.
    pub(crate) fn pairs(&self) -> Vec<(&'static str, &str)> {
        match self {
            Self::Record { domain, address } => vec![("domain", domain), ("address", address)],
            Self::List { list } => vec![("list", list)],
            Self::Entry {
                list,
                excluded,
                domain,
            } => vec![
                ("list", list),
                ("kind", if *excluded { "exclude" } else { "include" }),
                ("domain", domain),
            ],
            Self::Route { list, interface } => vec![("list", list), ("interface", interface)],
        }
    }

    /// The path of the removal on `router`, without its query.
    pub(crate) fn path(&self, router: &str) -> String {
        format!("/ui/r/{router}/dns/remove/{}", self.slug())
    }

    /// The name the confirmation asks to type: the record's or entry's domain, the list's
    /// name.
    pub(crate) fn typed(&self) -> &str {
        match self {
            Self::Record { domain, address: _ }
            | Self::Entry {
                domain,
                list: _,
                excluded: _,
            } => domain,
            Self::List { list } | Self::Route { list, interface: _ } => list,
        }
    }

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
        }
    }

    /// Whether the router of `state` lists the entry with exactly this key.
    ///
    /// # Errors
    ///
    /// Returns the domain's error when the rows of the entry's family do not decode: a
    /// router whose rows kcc cannot read is not known to list the entry.
    pub(crate) fn listed(&self, state: &DnsState) -> DomainResult<bool> {
        Ok(match self {
            Self::Record { domain, address } => state
                .records()?
                .iter()
                .any(|record| record.domain == *domain && record.address == *address),
            Self::List { list } => state.lists()?.iter().any(|found| found.name == *list),
            Self::Entry {
                list,
                excluded,
                domain,
            } => state.lists()?.iter().any(|found| {
                let entries = if *excluded {
                    &found.exclude
                } else {
                    &found.include
                };
                found.name == *list && entries.contains(domain)
            }),
            Self::Route { list, interface } => state.routes()?.iter().any(|route| {
                route.group == *list && route.interface.as_deref() == Some(interface.as_str())
            }),
        })
    }

    /// The change that removes the entry.
    pub(crate) fn removal(&self) -> DnsChange {
        match self.clone() {
            Self::Record { domain, address } => DnsChange::RemoveStaticHost { domain, address },
            Self::List { list } => DnsChange::RemoveFqdnGroup { name: list },
            Self::Entry {
                list,
                excluded: false,
                domain,
            } => DnsChange::RemoveFqdnInclude {
                name: list,
                address: domain,
            },
            Self::Entry {
                list,
                excluded: true,
                domain,
            } => DnsChange::RemoveFqdnExclude {
                name: list,
                address: domain,
            },
            Self::Route { list, interface } => DnsChange::RemoveRoute {
                group: list,
                interface,
            },
        }
    }
}
