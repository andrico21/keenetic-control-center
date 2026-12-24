//! What the `IntelliQoS` page shows: the switch, the category priorities, the analyser's
//! switches, the upstream limits and one page of the traffic monitor, each with the changes the
//! role may make.

mod helpers;

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_domain::{
    DomainError, RouterCtx,
    ntce::{
        self,
        browse::{Listing, MAX_HOSTS_PAGE, Page, hosts::HostUsage},
        configured::{Configuration, UpstreamLimit},
        status::Status,
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use self::helpers::{counters, open, rate_text, size};
use super::op::Op;
use crate::{
    page::{Localize as _, Shell},
    page_kit::{
        context::fragment_shell,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::with_query,
    },
};

/// The clients of one page of the traffic monitor.
const MONITOR_ROWS: usize = 25;

/// One row of the category table.
pub(super) struct CategoryRow {
    /// The category's word.
    name: String,
    /// Its priority, when the router lists one.
    priority: String,
    /// The Set dialog's address, when the role may change it.
    set: Option<String>,
    /// The Reset dialog's address, when the router lists a priority and the role may change it.
    reset: Option<String>,
}

/// One switch of the analyser.
pub(super) struct FlagRow {
    /// The localized label.
    label: String,
    /// Whether it is on.
    on: bool,
    /// The dialog that switches it the other way, when the role may change it.
    toggle: Option<String>,
}

/// One interface with an upstream limit.
pub(super) struct LimitRow {
    /// The interface's id.
    interface: String,
    /// The incoming limit as text, empty when none.
    input: String,
    /// The outgoing limit as text, empty when none.
    output: String,
    /// The removal dialog of the incoming limit.
    remove_input: Option<String>,
    /// The removal dialog of the outgoing limit.
    remove_output: Option<String>,
}

/// One client of the traffic monitor.
pub(super) struct HostRow {
    /// The registered name, else the MAC address.
    name: String,
    /// The client's address.
    address: String,
    /// Bytes received, in words.
    received: String,
    /// Bytes sent, in words.
    sent: String,
    /// How many applications the router lists for it.
    applications: usize,
}

/// One page of the traffic monitor.
pub(super) struct Monitor {
    /// The clients of the page.
    rows: Vec<HostRow>,
    /// The range and the table's size, in words.
    range: String,
    /// The previous page's address.
    previous: Option<String>,
    /// The next page's address.
    next: Option<String>,
}

/// The `IntelliQoS` region.
#[derive(Template)]
#[template(path = "partials/ntce_qos.html")]
pub(crate) struct QosRegion {
    /// Locale carrier.
    shell: Shell,
    /// Whether application classification is on.
    enabled: bool,
    /// The dialog that switches it the other way, when the role may change it.
    switch: Option<String>,
    /// The categories.
    categories: Vec<CategoryRow>,
    /// The analyser's switches.
    flags: Vec<FlagRow>,
    /// The upstream limits.
    limits: Vec<LimitRow>,
    /// The dialog that adds a limit, when the role may.
    add_limit: Option<String>,
    /// The monitor's page, when the router answered.
    monitor: Option<Monitor>,
    /// The analyser's counters, as label and value, or why they could not be read.
    status: Result<Vec<(String, String)>, ReadProblem>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(QosRegion);
fragment!(QosRegion);

impl QosRegion {
    /// Reads the configuration, the counters and the monitor page that starts at `offset` from
    /// the router of `domain`; the counters and the monitor may be unreadable on their own.
    ///
    /// # Errors
    ///
    /// Returns the failure to read the configuration.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        (locale, router): (Locale, &str),
        controls: &Controls,
        offset: usize,
    ) -> Result<Self, DomainError> {
        let held = ntce::read_configuration(domain).await?;
        let status = ntce::read_status(domain)
            .await
            .inspect_err(|error| tracing::warn!(%error, "analyser counters not read"))
            .map_err(|error| domain_problem(&error));
        let hosts = ntce::read_hosts(domain, Page::hosts(offset, MONITOR_ROWS)).await;
        let monitor = hosts
            .inspect_err(|error| tracing::warn!(%error, "traffic monitor not read"))
            .ok()
            .map(|listing| monitor(locale, router, listing));
        Ok(Self::from_parts(
            (locale, router),
            controls,
            &held,
            (status, monitor),
        ))
    }

    /// The region from what the router answered.
    fn from_parts(
        (locale, router): (Locale, &str),
        controls: &Controls,
        held: &Configuration,
        (status, monitor): (Result<Status, ReadProblem>, Option<Monitor>),
    ) -> Self {
        let allowed = |name: &str| controls.allows(name);
        let enabled = held.qos.enabled;
        let categories = held
            .qos
            .categories
            .iter()
            .map(|row| CategoryRow {
                name: row.category.clone(),
                priority: row
                    .priority
                    .map_or_else(String::new, |found| found.to_string()),
                set: allowed("qos_priority")
                    .then(|| open(router, Op::Priority, &[("category", row.category.as_str())])),
                reset: (allowed("qos_priority") && row.priority.is_some()).then(|| {
                    open(
                        router,
                        Op::PriorityReset,
                        &[("category", row.category.as_str())],
                    )
                }),
            })
            .collect();
        let flags = [
            (
                keys::WEB_NTCE_FLAG_MEMORY_WATCHER,
                held.memory_watcher,
                "memory-watcher",
            ),
            (keys::WEB_NTCE_FLAG_DEBUG, held.debug, "debug"),
        ]
        .into_iter()
        .map(|(label, on, flag)| FlagRow {
            label: tr(locale, label, None),
            on,
            toggle: allowed("analyser_flag").then(|| {
                open(
                    router,
                    Op::Flag,
                    &[("flag", flag), ("on", if on { "0" } else { "1" })],
                )
            }),
        })
        .collect();
        Self {
            shell: fragment_shell(locale),
            enabled,
            switch: allowed("qos")
                .then(|| open(router, Op::Qos, &[("on", if enabled { "0" } else { "1" })])),
            categories,
            flags,
            limits: held
                .upstream
                .iter()
                .map(|row| limit_row(locale, router, allowed("upstream_limit"), row))
                .collect(),
            add_limit: allowed("upstream_limit").then(|| open(router, Op::Upstream, &[])),
            monitor,
            status: status.map(|found| counters(locale, &found)),
            oob: false,
        }
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}

/// One interface's limits.
fn limit_row(locale: Locale, router: &str, edit: bool, row: &UpstreamLimit) -> LimitRow {
    let remove = |direction: &str, set: bool| {
        (edit && set).then(|| {
            open(
                router,
                Op::UpstreamRemove,
                &[
                    ("interface", row.interface.as_str()),
                    ("direction", direction),
                ],
            )
        })
    };
    LimitRow {
        interface: row.interface.clone(),
        input: rate_text(locale, row.input),
        output: rate_text(locale, row.output),
        remove_input: remove("input", row.input.is_some()),
        remove_output: remove("output", row.output.is_some()),
    }
}

/// The monitor page of `listing`, with its previous and next addresses.
fn monitor(locale: Locale, router: &str, listing: Listing<HostUsage>) -> Monitor {
    let page = |offset: usize| {
        with_query(
            &format!("/ui/r/{router}/qos"),
            &[("offset", offset.to_string().as_str())],
        )
    };
    let first = listing.offset.saturating_add(1);
    let last = listing.offset.saturating_add(listing.rows.len());
    let mut args = FluentArgs::new();
    args.set("first", first);
    args.set("last", last);
    args.set("total", listing.total);
    let shown = listing.rows.len();
    Monitor {
        rows: listing
            .rows
            .into_iter()
            .map(|row| HostRow {
                name: row
                    .name
                    .clone()
                    .filter(|found| !found.is_empty())
                    .or_else(|| row.mac.clone())
                    .unwrap_or_default(),
                address: row.address.unwrap_or_default(),
                received: size(locale, row.received),
                sent: size(locale, row.sent),
                applications: row.applications_total,
            })
            .collect(),
        range: tr(locale, keys::WEB_NTCE_MONITOR_RANGE, Some(&args)),
        previous: (listing.offset > 0).then(|| {
            page(
                listing
                    .offset
                    .saturating_sub(MONITOR_ROWS.min(MAX_HOSTS_PAGE)),
            )
        }),
        next: (listing.offset.saturating_add(shown) < listing.total)
            .then(|| page(listing.offset.saturating_add(shown))),
    }
}
