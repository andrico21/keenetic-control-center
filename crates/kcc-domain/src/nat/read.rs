//! NAT configuration and paginated runtime reads.

use kcc_rci::RciPath;
use serde_json::json;

use super::model::{ConfiguredRule, NatPage, NatSession};
use crate::{DomainError, Result, RouterCtx, decode, lenient};

/// Maximum number of runtime NAT rows of one page.
pub const PAGE_SIZE: usize = 200;

/// Reads running `ip static` forwarding rules.
///
/// # Errors
///
/// Returns [`DomainError::Rci`] when the request for the running configuration fails, and
/// [`DomainError::InvalidResponse`] when its `ip static` entries do not decode as forwarding
/// rules; a configuration without such entries gives an empty list.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn running_forwards(router: &RouterCtx) -> Result<Vec<ConfiguredRule>> {
    configuration(router, false, "static").await
}

/// Reads startup `ip static` forwarding rules.
///
/// # Errors
///
/// Returns [`DomainError::Rci`] when the request for the startup configuration fails, and
/// [`DomainError::InvalidResponse`] when its `ip static` entries do not decode as forwarding
/// rules; a configuration without such entries gives an empty list.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn startup_forwards(router: &RouterCtx) -> Result<Vec<ConfiguredRule>> {
    configuration(router, true, "static").await
}

/// Reads running `ip nat` interface declarations.
///
/// # Errors
///
/// Returns [`DomainError::Rci`] when the request for the running configuration fails, and
/// [`DomainError::InvalidResponse`] when its `ip nat` entries do not decode as interface
/// declarations; a configuration without such entries gives an empty list.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn interfaces(router: &RouterCtx) -> Result<Vec<ConfiguredRule>> {
    configuration(router, false, "nat").await
}

/// Reads the page of `show ip nat` that starts at row `offset`, at most [`PAGE_SIZE`] rows.
///
/// The router ignores `offset` and `limit` and answers every connection at once, so the
/// request carries no query and the page is cut here; [`NatPage::total`] counts every row.
/// The client's response cap bounds the answer: a larger one is
/// [`kcc_rci::RciError::BodyTooLarge`]. An offset past the last row gives an empty page.
///
/// # Errors
///
/// Returns [`DomainError::Rci`] when the request fails, and
/// [`DomainError::UnreadableAnswer`] when the answer is not a list of rows.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn sessions_page(router: &RouterCtx, offset: usize) -> Result<NatPage> {
    let path = RciPath::from_segments(["show", "ip", "nat"])
        .map_err(|_error| DomainError::InvalidResponse)?;
    let body = router.client.show(&path, &()).await?;
    let table: Vec<NatSession> = decode::body(router.client.log_id(), "show ip nat", &body)?;
    Ok(NatPage {
        offset,
        total: table.len(),
        rows: table.into_iter().skip(offset).take(PAGE_SIZE).collect(),
    })
}

/// Reads one IP configuration collection from running or startup state.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]), or when a reply or a plan
/// does not have the expected shape ([`DomainError::InvalidResponse`]).
// NOT cancel-safe: it only reads the running or startup configuration, but it may sign in first,
// and a sign-in dropped mid-way can leave an orphaned router session.
async fn configuration(
    router: &RouterCtx,
    startup: bool,
    leaf: &str,
) -> Result<Vec<ConfiguredRule>> {
    let request = json!({"ip":{leaf:{}}});
    let body = if startup {
        router.client.show_sc(request).await?
    } else {
        router.client.show_rc(request).await?
    };
    let Some(rows) = body.configuration_tree().pointer(&format!("/ip/{leaf}")) else {
        return Ok(Vec::new());
    };
    let resource = format!("show {} ip {leaf}", if startup { "sc" } else { "rc" });
    decode::value(router.client.log_id(), &resource, &lenient::rows(rows))
}
