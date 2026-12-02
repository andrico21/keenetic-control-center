//! The one configured route a removal names.
//!
//! A removal names a route by some of its members. It is resolved to exactly one row the
//! router keeps, and the line it sends is that row's whole key (network and mask or host,
//! gateway, interface, metric), so a line naming fewer members than a row has is never
//! sent: it would remove nothing, or several rows, while its read-back (the line's
//! absence) held either way.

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

/// Whether `row` is on the destination the IPv4 route `route` names: its network and mask,
/// its host, or the default route.
fn on_ipv4_destination(row: &ConfiguredRoute, route: &Ipv4Route) -> bool {
    if route.destination == "default" {
        row.destination == "0.0.0.0" && row.mask.as_deref() == Some("0.0.0.0")
    } else {
        row.destination == route.destination && row.mask == route.mask
    }
}

/// Whether `row` is on the destination the IPv6 route `route` names.
fn on_ipv6_destination(row: &ConfiguredRoute, route: &Ipv6Route) -> bool {
    if route.prefix == "default" {
        row.destination == "::/0"
    } else {
        row.destination == route.prefix
    }
}

/// The one of `rows` that `named` accepts: the only one, else the only one `exact`
/// accepts, which is the route whose whole key the request gives.
///
/// # Errors
///
/// Returns [`DomainError::RouteAbsent`] when `named` accepts no row, and
/// [`DomainError::RouteAmbiguous`] when more than one remains.
fn one(
    rows: &[ConfiguredRoute],
    named: impl Fn(&ConfiguredRoute) -> bool,
    exact: impl Fn(&ConfiguredRoute) -> bool,
) -> Result<&ConfiguredRoute> {
    let accepted: Vec<&ConfiguredRoute> = rows.iter().filter(|row| named(row)).collect();
    match accepted.as_slice() {
        [] => Err(DomainError::RouteAbsent),
        [only] => Ok(only),
        [_first, _second, ..] => {
            let mut whole = accepted.into_iter().filter(|row| exact(row));
            match (whole.next(), whole.next()) {
                (Some(row), None) => Ok(row),
                _ => Err(DomainError::RouteAmbiguous),
            }
        }
    }
}

/// The IPv4 route of `rows` that `route` names, with the whole key of its row: the members
/// `route` leaves unnamed are the row's, never guessed.
///
/// # Errors
///
/// Returns [`DomainError::RouteAbsent`] when no row is the one named, and
/// [`DomainError::RouteAmbiguous`] when more than one is.
fn resolve_ipv4(rows: &[ConfiguredRoute], route: &Ipv4Route) -> Result<Ipv4Route> {
    let row = one(
        rows,
        |row| {
            on_ipv4_destination(row, route)
                && names(row.gateway.as_deref(), route.gateway.as_deref())
                && names(row.interface.as_deref(), route.interface.as_deref())
                && route.metric.is_none_or(|metric| row.metric == Some(metric))
        },
        |row| {
            on_ipv4_destination(row, route)
                && row.gateway == route.gateway
                && row.interface == route.interface
                && row.metric == route.metric
        },
    )?;
    let default = route.destination == "default";
    Ok(Ipv4Route {
        destination: if default {
            "default".to_owned()
        } else {
            row.destination.clone()
        },
        mask: if default { None } else { row.mask.clone() },
        gateway: row.gateway.clone(),
        interface: row.interface.clone(),
        metric: row.metric,
    })
}

/// The IPv6 route of `rows` that `route` names, with the whole key of its row.
///
/// # Errors
///
/// Returns [`DomainError::RouteAbsent`] when no row is the one named, and
/// [`DomainError::RouteAmbiguous`] when more than one is.
fn resolve_ipv6(rows: &[ConfiguredRoute], route: &Ipv6Route) -> Result<Ipv6Route> {
    let row = one(
        rows,
        |row| {
            on_ipv6_destination(row, route)
                && names(row.gateway.as_deref(), route.gateway.as_deref())
                && names(row.interface.as_deref(), route.interface.as_deref())
        },
        |row| {
            on_ipv6_destination(row, route)
                && row.gateway == route.gateway
                && row.interface == route.interface
        },
    )?;
    Ok(Ipv6Route {
        prefix: if route.prefix == "default" {
            "default".to_owned()
        } else {
            row.destination.clone()
        },
        gateway: row.gateway.clone(),
        interface: row.interface.clone(),
    })
}

/// The IPv4 route a removal of `route` removes, with its whole key, before anything is sent.
///
/// # Errors
///
/// Returns [`DomainError::RouteAbsent`] when no configured route is the one named,
/// [`DomainError::RouteAmbiguous`] when more than one is, and the read's error when the
/// router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn ipv4(router: &RouterCtx, route: &Ipv4Route) -> Result<Ipv4Route> {
    resolve_ipv4(&read::ipv4_configured(router).await?, route)
}

/// The IPv6 route a removal of `route` removes, with its whole key, before anything is sent.
///
/// # Errors
///
/// Returns [`DomainError::RouteAbsent`] when no configured route is the one named,
/// [`DomainError::RouteAmbiguous`] when more than one is, and the read's error when the
/// router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn ipv6(router: &RouterCtx, route: &Ipv6Route) -> Result<Ipv6Route> {
    resolve_ipv6(&read::ipv6_configured(router).await?, route)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::resolve_ipv4;
    use crate::{
        DomainError,
        routing::model::{ConfiguredRoute, Ipv4Route},
    };

    /// A configured IPv4 network row through `gateway` and `interface`, with `metric`.
    fn row(gateway: Option<&str>, interface: Option<&str>, metric: Option<u32>) -> ConfiguredRoute {
        ConfiguredRoute {
            destination: "198.51.100.0".to_owned(),
            mask: Some("255.255.255.0".to_owned()),
            gateway: gateway.map(str::to_owned),
            interface: interface.map(str::to_owned),
            metric,
            ..ConfiguredRoute::default()
        }
    }

    /// The removal request naming the network and the members given.
    fn request(gateway: Option<&str>, interface: Option<&str>, metric: Option<u32>) -> Ipv4Route {
        let mut route = Ipv4Route::network("198.51.100.0", "255.255.255.0", "");
        route.gateway = gateway.map(str::to_owned);
        route.interface = interface.map(str::to_owned);
        route.metric = metric;
        route
    }

    /// Stack review S2: a request that names a row's whole key is that row even when a row
    /// with more members shares the members it names; the unnamed members are never guessed.
    #[test]
    fn a_request_giving_a_rows_whole_key_is_that_row_among_wider_ones() {
        let rows = [
            row(None, Some("ISP"), None),
            row(Some("192.0.2.254"), Some("ISP"), None),
            row(Some("192.0.2.254"), Some("ISP"), Some(5)),
        ];

        let interface_only = resolve_ipv4(&rows, &request(None, Some("ISP"), None));
        let without_metric = resolve_ipv4(&rows, &request(Some("192.0.2.254"), Some("ISP"), None));
        let with_metric = resolve_ipv4(&rows, &request(Some("192.0.2.254"), Some("ISP"), Some(5)));
        let gateway_only = resolve_ipv4(&rows, &request(Some("192.0.2.254"), None, None));

        assert_eq!(interface_only.ok(), Some(request(None, Some("ISP"), None)));
        assert_eq!(
            without_metric.ok(),
            Some(request(Some("192.0.2.254"), Some("ISP"), None))
        );
        assert_eq!(
            with_metric.ok(),
            Some(request(Some("192.0.2.254"), Some("ISP"), Some(5)))
        );
        assert!(
            matches!(gateway_only, Err(DomainError::RouteAmbiguous)),
            "{gateway_only:?}"
        );
    }

    /// Stack review S2: the default route is resolved by its row and keeps its own spelling.
    #[test]
    fn the_default_route_is_resolved_by_its_row_and_stays_default() {
        let mut default = row(Some("192.0.2.1"), None, None);
        default.destination = "0.0.0.0".to_owned();
        default.mask = Some("0.0.0.0".to_owned());
        let mut named = Ipv4Route::network("default", "", "");
        named.mask = None;
        named.gateway = None;

        let resolved = resolve_ipv4(&[default], &named);

        let mut expected = Ipv4Route::network("default", "", "192.0.2.1");
        expected.mask = None;
        assert_eq!(resolved.ok(), Some(expected));
    }
}
