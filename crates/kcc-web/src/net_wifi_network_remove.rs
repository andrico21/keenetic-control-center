//! Remove a Wi-Fi network on the Wi-Fi page: the network leaves the running configuration
//! once its id was typed.
//!
//! The Wi-Fi domain removes the group the router lists under that id and nothing else; a
//! network bound to the segment that carries kcc's own connection is a management change.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_catalog::Risk;
use kcc_domain::wifi::{self, network_plan::plan_network_remove};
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
        submit::{self, Invalid, Planned, Submission, rejected::Rejected},
    },
};

/// Removing a network, audited as `web.wifi_network_remove`.
const REMOVE: Operation = Operation::write(
    &wifi::DESCRIPTOR,
    "network_remove",
    "web.wifi_network_remove",
);

/// The typed-name confirmation removing `name` on `router` in `locale`.
fn remove_dialog(router: &str, name: &str, locale: Locale) -> Dialog {
    Dialog::typed_name(
        locale,
        format!("/ui/r/{router}/wifi/network-remove"),
        name,
        (
            keys::WEB_WIFI_NETWORK_REMOVE_TITLE,
            keys::WEB_WIFI_NETWORK_REMOVE_TEXT,
        ),
    )
}

/// The typed-name confirmation, as the form of the removal: a mistyped id is shown in it.
struct RemoveForm(Dialog);

impl submit::Form for RemoveForm {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        let Self(mut dialog) = self;
        for (_field, rule) in invalid.into_findings() {
            dialog.set_error(tr(locale, rule, None));
        }
        respond::in_dialog(respond::unprocessable(&dialog))
    }
}

/// `GET /ui/r/{router}/wifi/network-remove?name=`: the removal's confirmation.
///
/// # Errors
///
/// Answers 404 for a missing name, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn remove_confirmation(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = REMOVE.open(&state, &user, &router).await?;
    Ok(respond::in_dialog(errors::render(&remove_dialog(
        &router,
        name.as_str(),
        action.locale(),
    ))))
}

/// `POST /ui/r/{router}/wifi/network-remove`: removes the network once its id was typed.
///
/// # Errors
///
/// Answers the dialog with its error (422) when the typed id does not match, 404 for an id the
/// router does not list, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let name = ObjectName::try_from(form.name().to_owned()).map_err(|_error| missing())?;
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let dialog = RemoveForm(remove_dialog(&router, name.as_str(), locale));
    let params = Params::of(Vec::new());
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/wifi/network-remove"),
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
                match wifi::networks::read(domain).await {
                    Ok(found) if found.iter().any(|network| network.id == name.as_str()) => Ok(()),
                    Ok(_) => Err(Rejected::Missing),
                    Err(error) => Err(Rejected::Failed(
                        domain_problem(&error).failure(locale, "unreachable"),
                    )),
                }
            },
            async |(), domain| {
                let operation = plan_network_remove(domain, &name).await?;
                let request = wifi::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| net_wifi::refreshed(call, domain).await,
        )
        .await)
}
