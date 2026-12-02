//! The check that a route a removal names is one the router keeps.

use crate::{
    DomainError, Result, RouterCtx,
    routing::{
        model::{ConfiguredRoute, Ipv4Route, Ipv6Route},
        read,
    },
};

/// Whether a row's member `row` is the `wanted` one, when one is wanted.
fn names(row: Option<&str>, wanted: Option<&str>) -> bool {
    wanted.is_none_or(|text| row == Some(text))
}

/// Whether `row` is the IPv4 route `route` names: its network and mask (or host, or the
/// default route), and each of the gateway, interface and metric the route names.
fn is_ipv4(row: &ConfiguredRoute, route: &Ipv4Route) -> bool {
    let destination = if route.destination == "default" {
        row.destination == "0.0.0.0" && row.mask.as_deref() == Some("0.0.0.0")
    } else {
        row.destination == route.destination && row.mask == route.mask
    };
    destination
        && names(row.gateway.as_deref(), route.gateway.as_deref())
        && names(row.interface.as_deref(), route.interface.as_deref())
        && route.metric.is_none_or(|metric| row.metric == Some(metric))
}

/// Refuses a removal of an IPv4 route the router does not keep, before anything is sent.
///
/// # Errors
///
/// Returns [`DomainError::RouteAbsent`] when no configured route is the one named, and the
/// read's error when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn ipv4(router: &RouterCtx, route: &Ipv4Route) -> Result<()> {
    let rows = read::ipv4_configured(router).await?;
    if rows.iter().any(|row| is_ipv4(row, route)) {
        Ok(())
    } else {
        Err(DomainError::RouteAbsent)
    }
}

/// Refuses a removal of an IPv6 route the router does not keep, before anything is sent.
///
/// # Errors
///
/// Returns [`DomainError::RouteAbsent`] when no configured route is the one named, and the
/// read's error when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn ipv6(router: &RouterCtx, route: &Ipv6Route) -> Result<()> {
    let rows = read::ipv6_configured(router).await?;
    let listed = rows.iter().any(|row| {
        let destination = if route.prefix == "default" {
            row.destination == "::/0"
        } else {
            row.destination == route.prefix
        };
        destination
            && names(row.gateway.as_deref(), route.gateway.as_deref())
            && names(row.interface.as_deref(), route.interface.as_deref())
    });
    if listed {
        Ok(())
    } else {
        Err(DomainError::RouteAbsent)
    }
}
