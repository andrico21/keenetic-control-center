//! What the DNS tabs show, read through the DNS domain: the filtering settings, the static
//! records, the domain lists and the routes by domain list (the servers are in
//! `dns_servers`).
//!
//! The records, lists and routes are the domain's typed reads of the running
//! configuration (`dns::configured`), decoded when a tab asks for them: a row the domain
//! cannot decode fails the read of its own family, never the other tabs. The filtering
//! settings stay untyped trees whose members follow the catalog's argument names; a
//! missing member leaves its value unreported.

use kcc_domain::{
    Result as DomainResult, RouterCtx,
    dns::{
        self, DnsConfiguration, DnsProxyState,
        configured::{self, FqdnList, ListRoute, StaticRecord},
        host_filters::{self, HostFilter},
        profiles,
    },
};
use serde_json::Value;

/// One entry of a configured list: its name and the texts the row shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The entry's name: a server, a domain, a list, a target.
    name: String,
    /// Further values, in column order; `None` where the router reported nothing.
    values: Vec<Option<String>>,
}

impl Entry {
    /// The entry's name.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Value `index`, in column order.
    pub(crate) fn value(&self, index: usize) -> Option<&str> {
        self.values.get(index).and_then(Option::as_deref)
    }
}

/// The DNS state of one router: `show dns-proxy` and the running DNS configuration.
#[derive(Debug, Clone)]
pub(crate) struct DnsState {
    /// The router, as its reads are logged.
    router: String,
    /// The DNS proxy as shown.
    proxy: DnsProxyState,
    /// The running configuration.
    config: DnsConfiguration,
}

impl DnsState {
    /// Reads the DNS state of the router of `ctx`.
    ///
    /// # Errors
    ///
    /// Returns the domain's error when either read fails.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(ctx: &RouterCtx) -> DomainResult<Self> {
        let proxy = dns::read_dns_proxy(ctx).await?;
        let config = dns::read_configuration(ctx).await?;
        Ok(Self::new(ctx.client.log_id(), proxy, config))
    }

    /// The state of `proxy` and `config` of the router logged as `router`.
    pub(crate) fn new(router: &str, proxy: DnsProxyState, config: DnsConfiguration) -> Self {
        Self {
            router: router.to_owned(),
            proxy,
            config,
        }
    }

    /// The static records.
    ///
    /// # Errors
    ///
    /// Returns the domain's error when a record does not decode.
    pub(crate) fn records(&self) -> DomainResult<Vec<StaticRecord>> {
        configured::records(&self.router, &self.config)
    }

    /// The domain lists.
    ///
    /// # Errors
    ///
    /// Returns the domain's error when a list does not decode.
    pub(crate) fn lists(&self) -> DomainResult<Vec<FqdnList>> {
        configured::lists(&self.router, &self.config)
    }

    /// The routes by domain list.
    ///
    /// # Errors
    ///
    /// Returns the domain's error when a route does not decode.
    pub(crate) fn routes(&self) -> DomainResult<Vec<ListRoute>> {
        configured::routes(&self.router, &self.config)
    }

    /// The DNS proxy as shown.
    pub(crate) const fn proxy(&self) -> &DnsProxyState {
        &self.proxy
    }

    /// The running DNS configuration.
    pub(crate) const fn configuration(&self) -> &DnsConfiguration {
        &self.config
    }

    /// The filtering engine, when one is set.
    pub(crate) fn engine(&self) -> Option<String> {
        self.proxy_tree("filter")
            .and_then(|filter| text(filter, &["engine"]))
            .or_else(|| {
                let shown = self.proxy.filter.as_ref()?;
                text(shown, &["engine"]).or_else(|| scalar(shown))
            })
    }

    /// Whether DNS interception is on; `None` when the router reports nothing.
    pub(crate) fn intercept(&self) -> Option<bool> {
        let configured = self
            .proxy_tree("intercept")
            .map(|tree| match tree.get("enable") {
                Some(Value::Bool(enabled)) => *enabled,
                Some(_) | None => tree
                    .as_object()
                    .is_some_and(|object| object.contains_key("enable")),
            });
        configured.or_else(|| self.proxy.intercept.as_ref().and_then(Value::as_bool))
    }

    /// Filter profiles: the name and the description.
    pub(crate) fn profiles(&self) -> Vec<Entry> {
        profiles::custom_filters(&self.router, self.config.dns_proxy.as_ref())
            .inspect_err(|error| tracing::warn!(%error, "DNS filter profiles could not be read"))
            .unwrap_or_default()
            .into_iter()
            .map(|row| entry(row.name, vec![row.description]))
            .collect()
    }

    /// The filters assigned to clients, as the router lists them; a row kcc cannot decode is
    /// logged and left out.
    pub(crate) fn host_filters(&self) -> Vec<HostFilter> {
        host_filters::host_filters(&self.router, &self.config)
            .inspect_err(|error| tracing::warn!(%error, "DNS client filters could not be read"))
            .unwrap_or_default()
    }

    /// Profile assignments of interfaces: the interface and the profile or preset.
    pub(crate) fn interface_assignments(&self) -> Vec<Entry> {
        let assign = self
            .proxy_tree("filter")
            .and_then(|filter| filter.get("assign"));
        items(assign.and_then(|tree| tree.get("interface")))
            .into_iter()
            .filter_map(|item| {
                let target = text(item, &["interface"])?;
                Some(entry(target, vec![text(item, &["profile", "preset"])]))
            })
            .collect()
    }

    /// The member `name` of the configured `dns-proxy` tree.
    fn proxy_tree(&self, name: &str) -> Option<&Value> {
        self.config.dns_proxy.as_ref()?.get(name)
    }
}

/// An entry named `name` with `values`.
const fn entry(name: String, values: Vec<Option<String>>) -> Entry {
    Entry { name, values }
}

/// The items of `value`: an array's members, or an object as the only item.
fn items(value: Option<&Value>) -> Vec<&Value> {
    match value {
        Some(Value::Array(members)) => members.iter().collect(),
        Some(object @ Value::Object(_)) => vec![object],
        Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)) | None => {
            Vec::new()
        }
    }
}

/// The first of the members `names` of `item` that is a string or a number.
fn text(item: &Value, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| item.get(*name).and_then(scalar))
}

/// `value` as text, when it is a string or a number.
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(string) => Some(string.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    }
}

#[cfg(test)]
#[path = "dns_read_tests.rs"]
mod tests;
