//! The options of the segments, under the segments the page lists.
//!
//! The region shows the router's multicast DNS relay, IGMP proxy and PPPoE pass-through, its
//! IPv6 subnets, and per segment its IGMP roles, speed limit and content filter. The roles
//! that may change segments get the buttons.

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_domain::{
    Result as DomainResult, RouterCtx,
    dns::configured::FilterKind,
    interfaces,
    segments::options::{self, model::Options},
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::speed::limit_text;
use crate::{
    markup::Rendered,
    page::{Localize as _, Shell},
    page_kit::{
        context::fragment_shell,
        request::{rendered, with_query},
    },
};

/// One IPv6 subnet as the page lists it.
#[derive(Debug)]
pub(crate) struct SubnetRow {
    /// The subnet's name.
    name: String,
    /// The segment's interface it is bound to.
    bind: String,
    /// How it hands out addresses, localized.
    mode: String,
    /// The prefix length.
    prefix: String,
    /// The name servers the router lists for it.
    dns: String,
}

/// One segment as the page lists it: what it has, and what may be changed on it.
#[derive(Debug)]
pub(crate) struct SegmentLine {
    /// The segment's interface.
    name: String,
    /// Its IGMP roles, localized.
    roles: String,
    /// Its speed limit as a sentence, when set.
    limit: Option<String>,
    /// Its content filter as a sentence, when set.
    filter: Option<String>,
    /// The kind of that filter, `profile` or `preset`; empty when none.
    kind: &'static str,
}

/// The options of the router and of its segments (`partials/segment_options.html`).
#[derive(Template)]
#[template(path = "partials/segment_options.html")]
pub(crate) struct OptionsRegion {
    /// Locale carrier.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// Whether the multicast DNS relay runs, and whether it is enforced.
    mdns: (bool, bool),
    /// Fast leave, and the forced IGMP version as text.
    igmp: (bool, String),
    /// The PPPoE pass-through as text, when set.
    pppoe: Option<String>,
    /// The IPv6 subnets.
    subnets: Vec<SubnetRow>,
    /// The segments.
    segments: Vec<SegmentLine>,
    /// Whether the role may change options.
    edit: bool,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(OptionsRegion);
fragment!(OptionsRegion);

impl OptionsRegion {
    /// The options `domain`'s router keeps, with its segments.
    ///
    /// # Errors
    ///
    /// Returns the read's failure.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        router: &str,
        locale: Locale,
    ) -> DomainResult<Self> {
        let found = options::read_options(domain).await?;
        let bridges = interfaces::read_interfaces(domain).await.map_or_else(
            |_error| Vec::new(),
            |listed| {
                listed
                    .into_iter()
                    .filter(|(_, interface)| interface.kind.as_deref() == Some("Bridge"))
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>()
            },
        );
        Ok(Self::of(&found, bridges, (router, locale)))
    }

    /// The region for `found`, listing `bridges` and every interface with an option set.
    fn of(found: &Options, bridges: Vec<String>, (router, locale): (&str, Locale)) -> Self {
        let mut names = bridges;
        names.extend(found.igmp_roles.iter().map(|row| row.interface.clone()));
        names.extend(found.shapes.interfaces.iter().map(|row| row.name.clone()));
        names.extend(found.filters.iter().map(|row| row.interface.clone()));
        names.sort();
        names.dedup();
        let said = |key| tr(locale, key, None);
        let version = found
            .igmp
            .force
            .clone()
            .unwrap_or_else(|| said(keys::WEB_OPTIONS_VERSION_AUTO));
        Self {
            shell: fragment_shell(locale),
            router: router.to_owned(),
            mdns: (!found.mdns.disabled, found.mdns.enforced),
            igmp: (found.igmp.fast_leave, version),
            pppoe: found.pppoe_pass.as_ref().map(|pair| {
                format!(
                    "{} \u{2192} {}",
                    pair.wan.as_deref().unwrap_or_default(),
                    pair.lan.as_deref().unwrap_or_default()
                )
            }),
            subnets: found
                .ipv6_subnets
                .iter()
                .map(|row| SubnetRow {
                    name: row.name.clone(),
                    bind: row.bind.clone().unwrap_or_default(),
                    mode: row.mode.clone().unwrap_or_default(),
                    prefix: row
                        .prefix
                        .length
                        .map_or_else(String::new, |length| length.to_string()),
                    dns: dns_servers(row.dns_server.as_ref()),
                })
                .collect(),
            segments: names
                .into_iter()
                .map(|name| segment(found, name, locale))
                .collect(),
            edit: false,
            oob: false,
        }
    }

    /// The region read back after a change, for an out-of-band swap; a failed read leaves
    /// the page's region as it is.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read_back(
        domain: &RouterCtx,
        router: &str,
        locale: Locale,
    ) -> Option<Rendered> {
        match Self::read(domain, router, locale).await {
            Ok(mut region) => {
                region.edit = true;
                region.oob = true;
                rendered(&region)
            }
            Err(error) => {
                tracing::warn!(%error, router, "segment options not read back");
                None
            }
        }
    }

    /// Offers the buttons when `edit`.
    pub(crate) const fn editable(mut self, edit: bool) -> Self {
        self.edit = edit;
        self
    }

    /// The address of the dialog of `setting`, naming `name` when it has one.
    fn open(&self, setting: &str, name: &str) -> String {
        self.open_kind(setting, name, "")
    }

    /// The address of the dialog of `setting` for `name`, and the filter `kind` when it has one.
    fn open_kind(&self, setting: &str, name: &str, kind: &str) -> String {
        let base = format!("/ui/r/{}/segments/options/{setting}", self.router);
        let pairs: Vec<(&str, &str)> = [("name", name), ("kind", kind)]
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .collect();
        with_query(&base, &pairs)
    }
}

/// The name servers a subnet lists: the addresses, or `disable`.
fn dns_servers(member: Option<&serde_json::Value>) -> String {
    let Some(serde_json::Value::Object(members)) = member else {
        return String::new();
    };
    members
        .iter()
        .filter_map(|(key, value)| match value {
            serde_json::Value::String(address) => Some(address.clone()),
            serde_json::Value::Bool(true) => Some(key.clone()),
            serde_json::Value::Null
            | serde_json::Value::Bool(false)
            | serde_json::Value::Number(_)
            | serde_json::Value::Array(_)
            | serde_json::Value::Object(_) => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The line of the segment `name`.
fn segment(found: &Options, name: String, locale: Locale) -> SegmentLine {
    let said = |key| tr(locale, key, None);
    let roles = found
        .igmp_roles
        .iter()
        .find(|row| row.interface == name)
        .map_or_else(String::new, |row| {
            [
                (row.upstream, keys::WEB_OPTIONS_ROLE_UPSTREAM),
                (row.downstream, keys::WEB_OPTIONS_ROLE_DOWNSTREAM),
                (row.fork, keys::WEB_OPTIONS_ROLE_FORK),
            ]
            .into_iter()
            .filter(|(held, _)| *held)
            .map(|(_, key)| said(key))
            .collect::<Vec<_>>()
            .join(", ")
        });
    let limit = found
        .shapes
        .interfaces
        .iter()
        .find(|row| row.name == name)
        .and_then(|row| row.limit.as_ref())
        .map(|held| limit_text(locale, held));
    let filter = found
        .filters
        .iter()
        .find(|row| row.interface == name)
        .map(|row| {
            let mut args = FluentArgs::new();
            args.set("name", row.name.clone());
            let key = if row.kind == FilterKind::Profile {
                keys::WEB_OPTIONS_FILTER_PROFILE
            } else {
                keys::WEB_OPTIONS_FILTER_PRESET
            };
            tr(locale, key, Some(&args))
        });
    let kind = found
        .filters
        .iter()
        .find(|row| row.interface == name)
        .map_or("", |row| row.kind.word());
    SegmentLine {
        name,
        roles,
        limit,
        filter,
        kind,
    }
}
