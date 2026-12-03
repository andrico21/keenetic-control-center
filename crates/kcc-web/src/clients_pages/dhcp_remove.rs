//! Removing a static lease or a DHCP pool.
//!
//! The DHCP tables open a confirmation that asks for the lease's MAC address or the pool's
//! name typed back, then remove that one item through the change workflow and read the view
//! back. The query names the item's key; a key the router does not list is 404, and so is a
//! confirmation that names another item. A pool that is the only one serving a static lease
//! is refused with its reason, nothing sent.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{DomainError, dhcp};
use kcc_i18n::keys;
use kcc_rci::Mac;

use super::{
    dhcp::{DhcpView, Shown},
    dhcp_lease::applied,
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        confirm::TypedNameForm,
        failure::plan_failure,
        family::Family,
        removal::Removal,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::rejected::Rejected,
    },
};

/// The static lease removal, audited as `web.dhcp_static_lease_remove`.
const LEASE: Operation = Operation::write(
    &dhcp::DESCRIPTOR,
    "static_lease",
    "web.dhcp_static_lease_remove",
);

/// The pool removal, audited as `web.dhcp_pool_remove`.
const POOL: Operation = Operation::write(&dhcp::DESCRIPTOR, "pool", "web.dhcp_pool_remove");

/// The key `name` of a removal's query, when it is there.
///
/// # Errors
///
/// Answers 404 when the query does not carry it.
fn key(query: Vec<(String, String)>, name: &str) -> Result<String, Answer> {
    Some(Params::of(query).text(name).to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(missing)
}

/// The removal of the static lease of `mac` on `router`.
fn lease<'key>(router: &str, mac: &'key str) -> Removal<'key> {
    Removal::new(
        LEASE,
        with_query(
            &format!("/ui/r/{router}/dhcp/leases/remove"),
            &[("mac", mac)],
        ),
        mac,
        (
            keys::WEB_DHCP_LEASE_REMOVE_TITLE,
            keys::WEB_DHCP_LEASE_REMOVE_TEXT,
        ),
    )
}

/// The removal of the pool `name` on `router`.
fn pool<'key>(router: &str, name: &'key str) -> Removal<'key> {
    Removal::new(
        POOL,
        with_query(
            &format!("/ui/r/{router}/dhcp/pools/remove"),
            &[("name", name)],
        ),
        name,
        (
            keys::WEB_DHCP_POOL_REMOVE_TITLE,
            keys::WEB_DHCP_POOL_REMOVE_TEXT,
        ),
    )
}

/// `GET /ui/r/{router}/dhcp/leases/remove?mac=`: asks for the MAC address.
///
/// # Errors
///
/// Answers 404 for a request without a MAC address, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn lease_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let mac = key(query, "mac")?;
    lease(&router, &mac).ask(&state, &user, &router).await
}

/// `POST /ui/r/{router}/dhcp/leases/remove?mac=`: removes the lease once its MAC address is
/// typed back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed MAC address does not match, 404 for a
/// lease the router does not list, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn remove_lease(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let mac = key(query, "mac")?;
    let locale = user.locale();
    lease(&router, &mac)
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    let leases = dhcp::read_static_leases(ctx).await.map_err(|error| {
                        Rejected::from(plan_failure(Family::Changes, locale, &error))
                    })?;
                    Ok(leases.iter().any(|row| {
                        row.mac
                            .as_deref()
                            .is_some_and(|found| found.eq_ignore_ascii_case(&mac))
                    }))
                },
                async |ctx| {
                    let typed: Mac = mac.parse().map_err(|_error| DomainError::InvalidCliToken)?;
                    Ok(applied(dhcp::plan_remove_static_lease(ctx, typed).await?))
                },
                async |ctx| {
                    Shown::of_page(&headers, &router, DhcpView::Leases)
                        .read_back(ctx, &user, &router)
                        .await
                },
            ),
        )
        .await
}

/// `GET /ui/r/{router}/dhcp/pools/remove?name=`: asks for the pool's name.
///
/// # Errors
///
/// Answers 404 for a request without a name, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn pool_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let name = key(query, "name")?;
    pool(&router, &name).ask(&state, &user, &router).await
}

/// `POST /ui/r/{router}/dhcp/pools/remove?name=`: removes the pool once its name is typed
/// back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed name does not match, 404 for a pool the
/// router does not list, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn remove_pool(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let name = key(query, "name")?;
    let locale = user.locale();
    pool(&router, &name)
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    let pools = dhcp::read_pools(ctx).await.map_err(|error| {
                        Rejected::from(plan_failure(Family::Changes, locale, &error))
                    })?;
                    Ok(pools
                        .iter()
                        .any(|row| row.name.as_deref() == Some(name.as_str())))
                },
                async |ctx| Ok(applied(dhcp::plan_remove_pool(ctx, &name).await?)),
                async |ctx| {
                    Shown::of_page(&headers, &router, DhcpView::Pools)
                        .read_back(ctx, &user, &router)
                        .await
                },
            ),
        )
        .await
}
