//! The 802.11r key of a Wi-Fi network: 8 to 64 characters, checked by the browser and again
//! here before anything is sent; and its removal.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::wifi::{self, network_plan::plan_network_ft_key};
use kcc_i18n::{keys, locale::Locale};
use kcc_rci::ObjectName;

use super::{
    dialog::{Length, SecretDialog, entry},
    reply::{Secret, typed, unchanged},
};
use crate::{
    WebState,
    authz::CurrentUser,
    net_pages::{Call, Tab},
    net_wifi,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        read_failure::domain_problem,
        request::{Params, with_query},
        respond::Answer,
        submit::{Formless, Planned, Submission, rejected::Rejected},
    },
};

/// Setting or removing a network's 802.11r key, audited as `web.wifi_ft_key`.
const FT_KEY: Operation = Operation::write(&wifi::DESCRIPTOR, "network_ft_key", "web.wifi_ft_key");

/// An 802.11r key: 8 to 64 characters.
const LENGTH: Length = Length::new(8, 64, keys::WEB_SECRET_FT_RULE);

/// The dialog of the network `name` on `router`.
fn dialog(router: &str, name: &ObjectName, locale: Locale) -> SecretDialog {
    let post_to = with_query(
        &format!("/ui/r/{router}/wifi/network-ft-key"),
        &[("name", name.as_str())],
    );
    SecretDialog::new(
        locale,
        (keys::WEB_SECRET_FT_TITLE, name.as_str()),
        post_to,
        (keys::WEB_SECRET_NEW_PASSWORD, keys::WEB_SECRET_FT_HELP),
    )
    .intro(keys::WEB_SECRET_FT_INTRO)
    .bounded(LENGTH)
}

/// `GET /ui/r/{router}/wifi/network-ft-key?name=`: the dialog; it never holds the stored key.
///
/// # Errors
///
/// Answers 404 for a missing name, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn ft_key_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = FT_KEY.open(&state, &user, &router).await?;
    Ok(dialog(&router, &name, action.locale()).show())
}

/// `POST /ui/r/{router}/wifi/network-ft-key?name=`: sets the key typed twice in the form body;
/// a wrong length or a mismatch comes back into the dialog before anything is sent.
///
/// # Errors
///
/// Answers 404 for a missing or unlisted network, the dialog with its error (422), and what the
/// kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn ft_key(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(mut form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = FT_KEY.open(&state, &user, &router).await?;
    let locale = action.locale();
    let Some(typed) = typed(entry(&mut form)) else {
        return Ok(unchanged(action).await);
    };
    let checked = typed.and_then(|secret| LENGTH.checked(secret));
    let shown = Secret::replacing(dialog(&router, &name, locale), keys::WEB_WIFI_FT_KEY);
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let params = Params::default();
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/wifi/network-ft-key"),
            &[("name", name.as_str())],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, shown, resubmit)
        .submit_reading(
            async |_params, domain| match wifi::networks::read(domain).await {
                Ok(found) if found.iter().any(|network| network.id == name.as_str()) => {
                    Ok(checked?)
                }
                Ok(_) => Err(Rejected::Missing),
                Err(error) => Err(Rejected::Failed(
                    domain_problem(&error).failure(locale, "unreachable"),
                )),
            },
            async |secret, ctx| {
                let operation = plan_network_ft_key(ctx, &name, Some(secret)).await?;
                let request = wifi::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |ctx| net_wifi::refreshed(call, ctx).await,
        )
        .await)
}

/// `POST /ui/r/{router}/wifi/network-ft-key/clear?name=`: removes the network's 802.11r key.
///
/// # Errors
///
/// Answers 404 for a missing or unlisted network, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn clear(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, Vec::new());
    let name = params.object("name")?;
    let action = FT_KEY.open(&state, &user, &router).await?;
    let locale = action.locale();
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/wifi/network-ft-key/clear")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, Formless, resubmit)
        .submit_reading(
            async |_params, domain| match wifi::networks::read(domain).await {
                Ok(found) if found.iter().any(|network| network.id == name.as_str()) => Ok(()),
                Ok(_) => Err(Rejected::Missing),
                Err(error) => Err(Rejected::Failed(
                    domain_problem(&error).failure(locale, "unreachable"),
                )),
            },
            async |(), ctx| {
                let operation = plan_network_ft_key(ctx, &name, None).await?;
                let request = wifi::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |ctx| net_wifi::refreshed(call, ctx).await,
        )
        .await)
}
