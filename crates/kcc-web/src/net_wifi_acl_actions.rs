//! The wireless access list changes that set a list's type and add a client address.
//!
//! Each change reads the router first and answers 404 for an interface the router does not
//! list. A change that can shut a client out of the interface kcc reaches the router through
//! is a management change, which the kit confirms and runs inside the recovery timer.

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_domain::wifi::{
    self,
    acl::{AclAddress, AclType},
    acl_plan,
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::CurrentUser,
    net_wifi_acl::refreshed,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        failure::plan_failure,
        family::Family,
        form::{Choice, FormDialog, Input},
        read_failure::domain_problem,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{self, Invalid, Planned, Submission, rejected::Rejected},
    },
    system_pages::shared::unread,
};

/// Setting a list's type, audited as `web.wifi_acl_type`.
const TYPE: Operation = Operation::write(&wifi::DESCRIPTOR, "acl_type", "web.wifi_acl_type");

/// Adding a client address, audited as `web.wifi_acl_add`.
const ADD: Operation = Operation::write(&wifi::DESCRIPTOR, "acl_address", "web.wifi_acl_add");

/// The interface a request's query names.
///
/// # Errors
///
/// Answers 404 when the query names none.
pub(super) fn interface(query: &[(String, String)]) -> Result<ObjectName, Answer> {
    Params::of(query.to_vec()).object("interface")
}

/// The localized word of a type.
const fn mode_label(mode: AclType) -> MessageKey {
    match mode {
        AclType::None => keys::WEB_WIFI_ACL_NONE,
        AclType::Permit => keys::WEB_WIFI_ACL_PERMIT,
        AclType::Deny | _ => keys::WEB_WIFI_ACL_DENY,
    }
}

/// The dialog that sets the type of the list of `name`, showing `mode` chosen.
fn type_form(router: &str, locale: Locale, name: &ObjectName, mode: &str) -> FormDialog {
    let choices = AclType::ALL
        .iter()
        .map(|found| Choice::word(locale, found.word(), mode_label(*found)))
        .collect();
    FormDialog::new(
        locale,
        keys::WEB_WIFI_ACL_TYPE_TITLE,
        with_query(
            &format!("/ui/r/{router}/wifi/acl/type"),
            &[("interface", name.as_str())],
        ),
    )
    .ids("acl")
    .with_input(
        Input::text("mode", keys::WEB_WIFI_ACL_MODE)
            .select(choices)
            .value(mode.to_owned()),
    )
}

/// The dialog that adds a client address to the list of `name`, showing `address`.
fn add_form(router: &str, locale: Locale, name: &ObjectName, address: &str) -> FormDialog {
    FormDialog::new(
        locale,
        keys::WEB_WIFI_ACL_ADD,
        with_query(
            &format!("/ui/r/{router}/wifi/acl/add"),
            &[("interface", name.as_str())],
        ),
    )
    .ids("acl")
    .with_input(
        Input::field("address", keys::WEB_WIFI_ACL_ADDRESS, address.to_owned())
            .help(keys::WEB_WIFI_ACL_ADDRESS_HELP),
    )
}

/// `GET /ui/r/{router}/wifi/acl/type?interface=`: the type dialog.
///
/// # Errors
///
/// Answers 404 for a request without an interface, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn type_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let name = interface(&query)?;
    let action = TYPE.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let lists = match wifi::acl::read(&domain).await {
        Ok(found) => found,
        Err(error) => return Err(unread(action, &domain_problem(&error)).await),
    };
    let Some(list) = lists.iter().find(|found| found.interface == name.as_str()) else {
        action.abandon("not_found").await;
        return Err(missing());
    };
    let mode = list.mode.map_or("", |found| found.word());
    Ok(type_form(&router, action.locale(), &name, mode).show())
}

/// `POST /ui/r/{router}/wifi/acl/type?interface=`: sets the type of a list.
///
/// # Errors
///
/// Answers the dialog again (422) for a type that is not one, 404 for an interface the router
/// does not list, and what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn set_type(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = interface(&query)?;
    let params = Params::new(query, form);
    let action = TYPE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let typed = params.text("mode").to_owned();
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/wifi/acl/type"),
            &[("interface", name.as_str())],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(
        action,
        &params,
        TypeAnswer(type_form(&router, locale, &name, &typed)),
        resubmit,
    )
    .submit(
        |_params| {
            AclType::from_word(&typed)
                .ok_or_else(|| Invalid::at("mode", keys::WEB_WIFI_ACL_ERROR_TYPE))
        },
        async |mode, ctx| {
            let operation = acl_plan::plan_acl_type(ctx, &name, mode).await?;
            let request = acl_plan::acl_change_request(&name, &operation);
            Ok(Planned::of(&[operation], Change::Cli(request)))
        },
        async |ctx| refreshed(ctx, (&user, &router)).await,
    )
    .await)
}

/// The type dialog answers a value that is not a type in itself.
struct TypeAnswer(FormDialog);

impl submit::Form for TypeAnswer {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        submit::Form::answer_invalid(self.0, invalid, locale)
    }
}

/// `GET /ui/r/{router}/wifi/acl/add?interface=`: the Add client dialog.
///
/// # Errors
///
/// Answers 404 for a request without an interface, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn add_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let name = interface(&query)?;
    let action = ADD.open(&state, &user, &router).await?;
    Ok(add_form(&router, action.locale(), &name, "").show())
}

/// `POST /ui/r/{router}/wifi/acl/add?interface=`: adds a client address to a list.
///
/// # Errors
///
/// Answers the dialog again (422) for an address that is not one or is listed already, 404
/// for an interface the router does not list, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = interface(&query)?;
    let params = Params::new(query, form);
    let action = ADD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let typed = params.text("address").trim().to_owned();
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/wifi/acl/add"),
            &[("interface", name.as_str())],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(
        action,
        &params,
        TypeAnswer(add_form(&router, locale, &name, &typed)),
        resubmit,
    )
    .submit_reading(
        async |_params, ctx| {
            let address = AclAddress::parse(&typed).ok_or_else(|| {
                Rejected::Invalid(Invalid::at("address", keys::WEB_WIFI_ACL_ERROR_ADDRESS))
            })?;
            let lists = wifi::acl::read(ctx)
                .await
                .map_err(|error| Rejected::from(plan_failure(Family::Changes, locale, &error)))?;
            let list = lists
                .iter()
                .find(|found| found.interface == name.as_str())
                .ok_or_else(|| {
                    Rejected::Invalid(Invalid::at("address", keys::WEB_DNS_ERROR_CHOICE))
                })?;
            if list.listed(&address).is_some() {
                return Err(Rejected::Invalid(Invalid::at(
                    "address",
                    keys::WEB_WIFI_ACL_ERROR_EXISTS,
                )));
            }
            Ok(address)
        },
        async |address, ctx| {
            let operation = acl_plan::plan_acl_add(ctx, &name, &address).await?;
            let request = acl_plan::acl_change_request(&name, &operation);
            Ok(Planned::of(&[operation], Change::Cli(request)))
        },
        async |ctx| refreshed(ctx, (&user, &router)).await,
    )
    .await)
}
