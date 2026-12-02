//! Routing-table reads.

use serde_json::{Value, json};

use super::{
    configured::{V4, V6},
    model::{ConfiguredRoute, RouteTableEntry},
};
use crate::{Result, RouterCtx, decode, lenient, read_show};

/// The resource the IPv6 table's decode errors name.
const IPV6_TABLE: &str = "show ipv6 route";

/// Reads the current IPv4 routing table.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn ipv4_table(router: &RouterCtx) -> Result<Vec<RouteTableEntry>> {
    read_show(&router.client, &["show", "ip", "route"]).await
}

/// Reads the current IPv6 routing table.
///
/// The router answers `{"route6": [...]}`; a bare list of rows is read as well.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`],
/// [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn ipv6_table(router: &RouterCtx) -> Result<Vec<RouteTableEntry>> {
    let answer: Value = read_show(&router.client, &["show", "ipv6", "route"]).await?;
    ipv6_rows(router.client.log_id(), &answer)
}

/// Reads the IPv4 static routes the router keeps: the rows of `show rc ip route`.
///
/// A router with none gives an empty list; a row that names no destination fails the read.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn ipv4_configured(router: &RouterCtx) -> Result<Vec<ConfiguredRoute>> {
    let answer = configured(router, "ip").await?;
    let rows: Vec<V4> = decode::value(router.client.log_id(), "show rc ip route", &answer)?;
    Ok(rows.into_iter().map(V4::into_route).collect())
}

/// Reads the IPv6 static routes the router keeps: the rows of `show rc ipv6 route`.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn ipv6_configured(router: &RouterCtx) -> Result<Vec<ConfiguredRoute>> {
    let answer = configured(router, "ipv6").await?;
    let rows: Vec<V6> = decode::value(router.client.log_id(), "show rc ipv6 route", &answer)?;
    Ok(rows.into_iter().map(V6::into_route).collect())
}

/// The rows of `<root> route` of the router's configuration, as a list.
///
/// # Errors
///
/// Returns an error when the router request fails ([`crate::DomainError::Rci`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
async fn configured(router: &RouterCtx, root: &str) -> Result<Value> {
    let body = router.client.show_rc(json!({root:{"route":{}}})).await?;
    Ok(body
        .configuration_tree()
        .pointer(&format!("/{root}/route"))
        .map_or_else(|| json!([]), lenient::rows))
}

/// The rows of an IPv6 table `answer`: its `route6` envelope, or the bare list.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] when a row does not fit.
fn ipv6_rows(router: &str, answer: &Value) -> Result<Vec<RouteTableEntry>> {
    decode::value(
        router,
        IPV6_TABLE,
        &lenient::unwrap_envelope(answer, "route6"),
    )
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::ipv6_rows;

    /// Todo 16: the `route6` envelope, the bare list and the empty object read alike.
    #[test]
    fn the_envelope_and_the_bare_list_read_the_same_rows() {
        let row = json!({"destination": "2001:db8::/64", "static": false});

        let enveloped = ipv6_rows("r", &json!({"route6": [row]})).ok();
        let bare = ipv6_rows("r", &json!([row])).ok();

        assert_eq!(enveloped.as_ref().map(Vec::len), Some(1));
        assert_eq!(enveloped, bare);
        assert_eq!(ipv6_rows("r", &json!({})).ok(), Some(Vec::new()));
    }
}
