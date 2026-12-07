//! The wireless access list changes that remove a client address and clear a list.
//!
//! Each change reads the router first and answers 404 for an interface or an address the
//! router does not list, and asks for the address or the interface name typed back. A change
//! that can shut a client out is a management change, which the kit confirms and runs inside
//! the recovery timer.

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_domain::wifi::{self, acl::AclAddress, acl_plan};
use kcc_i18n::keys;
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::CurrentUser,
    net_wifi_acl::refreshed,
    net_wifi_acl_actions::interface,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::TypedNameForm,
        failure::plan_failure,
        family::Family,
        removal::Removal,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{Planned, rejected::Rejected},
    },
};

/// Removing a client address, audited as `web.wifi_acl_remove`.
const REMOVE: Operation = Operation::write(&wifi::DESCRIPTOR, "acl_address", "web.wifi_acl_remove");

/// Clearing a list, audited as `web.wifi_acl_clear`.
const CLEAR: Operation = Operation::write(&wifi::DESCRIPTOR, "acl_clear", "web.wifi_acl_clear");

/// The removal of the address `address` of the list of `name` on `router`.
fn removal<'address>(router: &str, name: &ObjectName, address: &'address str) -> Removal<'address> {
    Removal::new(
        REMOVE,
        with_query(
            &format!("/ui/r/{router}/wifi/acl/remove"),
            &[("interface", name.as_str()), ("address", address)],
        ),
        address,
        (
            keys::WEB_WIFI_ACL_REMOVE_TITLE,
            keys::WEB_WIFI_ACL_REMOVE_TEXT,
        ),
    )
}

/// The address a removal's query names, in its canonical spelling.
///
/// # Errors
///
/// Answers 404 for a query without an address, or with one that is not.
fn address(query: &[(String, String)]) -> Result<AclAddress, Answer> {
    AclAddress::parse(Params::of(query.to_vec()).text("address")).ok_or_else(missing)
}

/// `GET /ui/r/{router}/wifi/acl/remove?interface=&address=`: asks for the address typed back.
///
/// # Errors
///
/// Answers 404 for a request that names no interface or address, and what the kit answers
/// when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn remove_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let name = interface(&query)?;
    let found = address(&query)?;
    removal(&router, &name, found.as_str())
        .ask(&state, &user, &router)
        .await
}

/// `POST /ui/r/{router}/wifi/acl/remove?interface=&address=`: removes the address once it is
/// typed back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed address does not match, 404 for an interface
/// or an address the router does not list, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let name = interface(&query)?;
    let found = address(&query)?;
    let locale = user.locale();
    removal(&router, &name, found.as_str())
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    let lists = wifi::acl::read(ctx).await.map_err(|error| {
                        Rejected::from(plan_failure(Family::Changes, locale, &error))
                    })?;
                    Ok(lists.iter().any(|list| {
                        list.interface == name.as_str() && list.listed(&found).is_some()
                    }))
                },
                async |ctx| {
                    let operation = acl_plan::plan_acl_remove(ctx, &name, &found).await?;
                    let request = acl_plan::acl_change_request(&name, &operation);
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |ctx| refreshed(ctx, (&user, &router)).await,
            ),
        )
        .await
}

/// The clearing of the list of `name` on `router`.
fn clearing<'name>(router: &str, name: &'name ObjectName) -> Removal<'name> {
    Removal::new(
        CLEAR,
        with_query(
            &format!("/ui/r/{router}/wifi/acl/clear"),
            &[("interface", name.as_str())],
        ),
        name.as_str(),
        (
            keys::WEB_WIFI_ACL_CLEAR_TITLE,
            keys::WEB_WIFI_ACL_CLEAR_TEXT,
        ),
    )
}

/// `GET /ui/r/{router}/wifi/acl/clear?interface=`: asks for the interface name typed back.
///
/// # Errors
///
/// Answers 404 for a request without an interface, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn clear_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let name = interface(&query)?;
    clearing(&router, &name).ask(&state, &user, &router).await
}

/// `POST /ui/r/{router}/wifi/acl/clear?interface=`: empties the list once the interface name
/// is typed back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed name does not match, 404 for an interface
/// the router does not list or whose list is empty, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn clear(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let name = interface(&query)?;
    let locale = user.locale();
    clearing(&router, &name)
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    let lists = wifi::acl::read(ctx).await.map_err(|error| {
                        Rejected::from(plan_failure(Family::Changes, locale, &error))
                    })?;
                    Ok(lists
                        .iter()
                        .any(|list| list.interface == name.as_str() && !list.addresses.is_empty()))
                },
                async |ctx| {
                    let operation = acl_plan::plan_acl_clear(ctx, &name).await?;
                    let request = acl_plan::acl_change_request(&name, &operation);
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |ctx| refreshed(ctx, (&user, &router)).await,
            ),
        )
        .await
}
