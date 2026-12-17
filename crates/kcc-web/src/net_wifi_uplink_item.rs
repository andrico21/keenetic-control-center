//! Forgetting a station's connection and starting a WPS exchange on the Wi-Fi page.
//!
//! Forgetting asks for the station's name; the Wi-Fi domain clears what the router lists under
//! that name and nothing else, and a station that may carry kcc's own connection is a
//! management change. A WPS exchange is one line sent on a listed station.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_catalog::Risk;
use kcc_domain::wifi::{
    self,
    uplink::{self, WpsDirection},
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::CurrentUser,
    errors,
    net_pages::{Call, Tab},
    net_wifi,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::{Dialog, Resubmit, TypedNameForm},
        read_failure::domain_problem,
        request::{Params, missing},
        respond::{self, Answer},
        submit::{self, Formless, Invalid, Planned, Submission, rejected::Rejected},
    },
};

/// Forgetting a connection, audited as `web.wifi_uplink_forget`.
const FORGET: Operation =
    Operation::write(&wifi::DESCRIPTOR, "uplink_forget", "web.wifi_uplink_forget");

/// A WPS exchange, audited as `web.wifi_uplink_wps`.
const WPS: Operation = Operation::write(&wifi::DESCRIPTOR, "uplink_wps", "web.wifi_uplink_wps");

/// The typed-name confirmation forgetting `name` on `router` in `locale`.
fn forget_dialog(router: &str, name: &str, locale: Locale) -> Dialog {
    Dialog::typed_name(
        locale,
        format!("/ui/r/{router}/wifi/uplink-forget"),
        name,
        (
            keys::WEB_WIFI_UPLINK_FORGET_TITLE,
            keys::WEB_WIFI_UPLINK_FORGET_TEXT,
        ),
    )
}

/// The typed-name confirmation, as the form of the removal: a mistyped name is shown in it.
struct ForgetForm(Dialog);

impl submit::Form for ForgetForm {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        let Self(mut dialog) = self;
        for (_field, rule) in invalid.into_findings() {
            dialog.set_error(tr(locale, rule, None));
        }
        respond::in_dialog(respond::unprocessable(&dialog))
    }
}

/// `GET /ui/r/{router}/wifi/uplink-forget?name=`: the confirmation.
///
/// # Errors
///
/// Answers 404 for a missing name, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn forget_confirmation(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = FORGET.open(&state, &user, &router).await?;
    Ok(respond::in_dialog(errors::render(&forget_dialog(
        &router,
        name.as_str(),
        action.locale(),
    ))))
}

/// `POST /ui/r/{router}/wifi/uplink-forget`: forgets the connection once the name was typed.
///
/// # Errors
///
/// Answers the dialog with its error (422) when the typed name does not match, 404 for a
/// station the router does not list, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn forget(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let name = ObjectName::try_from(form.name().to_owned()).map_err(|_error| missing())?;
    let action = FORGET.open(&state, &user, &router).await?;
    let locale = action.locale();
    let dialog = ForgetForm(forget_dialog(&router, name.as_str(), locale));
    let params = Params::of(Vec::new());
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/wifi/uplink-forget"),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, dialog, resubmit)
        .confirmed_by_page(Risk::Destructive)
        .landing_in("#page-outcome")
        .submit_reading(
            async |_params, domain| {
                if !form.confirmed() {
                    return Err(Invalid::at("confirm_name", keys::WEB_ADMIN_ERROR_CONFIRM).into());
                }
                match uplink::read(domain).await {
                    Ok(found) if found.iter().any(|row| row.id == name.as_str()) => Ok(()),
                    Ok(_) => Err(Rejected::Missing),
                    Err(error) => Err(Rejected::Failed(
                        domain_problem(&error).failure(locale, "unreachable"),
                    )),
                }
            },
            async |(), domain| {
                let operation = uplink::plan_forget(domain, name.as_str()).await?;
                let request = uplink::change_request(&operation, name.as_str())?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| net_wifi::refreshed(call, domain).await,
        )
        .await)
}

/// `POST /ui/r/{router}/wifi/uplink-wps?name=`: starts a WPS exchange on the station, which
/// receives the access point's credentials.
///
/// # Errors
///
/// Answers 404 for a missing name or a station the router does not list, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn wps(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let name = params.object("name")?;
    let action = WPS.open(&state, &user, &router).await?;
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/wifi/uplink-wps")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, Formless, resubmit)
        .submit(
            |_params| Ok(()),
            async |(), domain| {
                let operation =
                    uplink::plan_wps(domain, name.as_str(), WpsDirection::Receive).await?;
                let request = uplink::change_request(&operation, name.as_str())?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| net_wifi::refreshed(call, domain).await,
        )
        .await)
}
