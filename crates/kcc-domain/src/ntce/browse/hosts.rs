//! The traffic table: each client with what it used, its busiest applications only.

use core::cmp::Reverse;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Listing, Page, paged};
use crate::{Result, RouterCtx, lenient, read_show_with};

/// The most applications one host lists: its busiest ones.
pub const MAX_HOST_APPLICATIONS: usize = 30;

/// One application a client used.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Usage {
    /// The router's number of the application.
    #[serde(alias = "id-num", deserialize_with = "lenient::opt_number")]
    pub id: Option<u64>,
    /// The short name of the application.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub short: Option<String>,
    /// The long name of the application.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub long: Option<String>,
    /// The group of the application.
    #[serde(alias = "group-long", deserialize_with = "lenient::opt_text")]
    pub group: Option<String>,
    /// Bytes the client received.
    #[serde(alias = "rxbytes", deserialize_with = "lenient::number")]
    pub received: u64,
    /// Bytes the client sent.
    #[serde(alias = "txbytes", deserialize_with = "lenient::number")]
    pub sent: u64,
    /// Whether a filter profile blocks it for the client.
    #[serde(deserialize_with = "lenient::boolean")]
    pub blocked: bool,
}

/// What the router knows of a client in the traffic table.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct HostInfo {
    /// The client's MAC address.
    #[serde(deserialize_with = "lenient::opt_text")]
    mac: Option<String>,
    /// The name the client registered under.
    #[serde(deserialize_with = "lenient::opt_text")]
    name: Option<String>,
    /// The client's address.
    #[serde(deserialize_with = "lenient::opt_text")]
    ip: Option<String>,
}

/// One row of `show ntce hosts`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct HostRow {
    /// The client.
    host: HostInfo,
    /// The client's MAC address, beside the object.
    #[serde(deserialize_with = "lenient::opt_text")]
    mac: Option<String>,
    /// The operating system the analyser recognised.
    #[serde(rename = "os-long", deserialize_with = "lenient::opt_text")]
    os: Option<String>,
    /// What the client used.
    #[serde(deserialize_with = "lenient::lists::one_or_many")]
    application: Vec<Usage>,
}

/// One client of the traffic table and what it used.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct HostUsage {
    /// The client's MAC address.
    pub mac: Option<String>,
    /// The name the client registered under.
    pub name: Option<String>,
    /// The client's address.
    pub address: Option<String>,
    /// The operating system the analyser recognised.
    pub os: Option<String>,
    /// Bytes received over every application the router lists for it.
    pub received: u64,
    /// Bytes sent over every application the router lists for it.
    pub sent: u64,
    /// How many applications the router lists for it.
    pub applications_total: usize,
    /// Its busiest applications, at most [`MAX_HOST_APPLICATIONS`].
    pub applications: Vec<Usage>,
}

impl From<HostRow> for HostUsage {
    #[inline]
    fn from(row: HostRow) -> Self {
        let HostRow {
            host,
            mac,
            os,
            mut application,
        } = row;
        let applications_total = application.len();
        let received = application.iter().map(|usage| usage.received).sum();
        let sent = application.iter().map(|usage| usage.sent).sum();
        application.sort_by_key(|usage| Reverse(usage.received.saturating_add(usage.sent)));
        application.truncate(MAX_HOST_APPLICATIONS);
        Self {
            mac: host.mac.or(mac),
            name: host.name,
            address: host.ip,
            os,
            received,
            sent,
            applications_total,
            applications: application,
        }
    }
}

/// Reads one page of the clients of the traffic table.
///
/// # Errors
///
/// As [`table`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only request; cancellation changes nothing on the router.
pub(crate) async fn read(router: &RouterCtx, page: Page) -> Result<Listing<HostUsage>> {
    let answer: Value = read_show_with(
        &router.client,
        &["show", "ntce", "hosts"],
        |_resource, body| Ok(body.clone()),
    )
    .await?;
    let rows: Listing<HostRow> = paged(
        router.client.log_id(),
        "show ntce hosts",
        &answer,
        "host",
        page,
    )?;
    Ok(Listing {
        total: rows.total,
        offset: rows.offset,
        rows: rows.rows.into_iter().map(HostUsage::from).collect(),
    })
}
