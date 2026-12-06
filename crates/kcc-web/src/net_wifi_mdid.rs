//! The 802.11r mobility domain dialog of a Wi-Fi network: four hexadecimal digits, or empty
//! to remove it.
//!
//! `GET` shows the dialog with the network's current mobility domain, `POST` checks the
//! text, plans it with the Wi-Fi domain and runs it. A network the router does not list is a
//! 404.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    DomainError, RouterCtx,
    wifi::{self, MobilityDomain, network_plan::plan_network_mobility_domain},
};
use kcc_i18n::keys;
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{Subject, unread},
    net_pages::{Call, Tab},
    net_wifi,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        form::{FormDialog, Input},
        read_failure::domain_problem,
        request::{Params, missing},
        respond::Answer,
        submit::{Invalid, Planned, Submission, rejected::Rejected},
    },
};

/// Changing a network's mobility domain, audited as `web.wifi_network_mdid`.
const MDID: Operation = Operation::write(
    &wifi::DESCRIPTOR,
    "network_ft_mdid",
    "web.wifi_network_mdid",
);

/// The dialog of `subject` showing `value`.
fn dialog(subject: Subject<'_>, value: String) -> FormDialog {
    FormDialog::network(
        subject.locale(),
        subject.title(keys::WEB_WIFI_MDID_TITLE),
        subject.url("wifi/network-mdid", &[]),
    )
    .with_input(
        Input::new("value", keys::WEB_WIFI_MDID, value)
            .max_chars(4)
            .optional()
            .mono()
            .rule(keys::WEB_WIFI_MDID_ERROR)
            .help(keys::WEB_WIFI_MDID_HELP),
    )
    .refusing_at("value")
}

/// The mobility domain of the network `name`; `None` when the router lists no such network.
///
/// # Errors
///
/// Returns the router's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn current(domain: &RouterCtx, name: &ObjectName) -> Result<Option<String>, DomainError> {
    Ok(wifi::networks::read(domain)
        .await?
        .into_iter()
        .find(|network| network.id == name.as_str())
        .map(|network| network.mobility_domain.unwrap_or_default()))
}

/// `GET /ui/r/{router}/wifi/network-mdid?name=`: the dialog of a network's mobility domain.
///
/// # Errors
///
/// Answers 404 for a network the router does not list, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog_for(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = MDID.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let value = current(&domain, &name)
        .await
        .map_err(|error| unread(action.locale(), &error))?
        .ok_or_else(missing)?;
    Ok(dialog(Subject::new(&router, &name, action.locale()), value).show())
}

/// `POST /ui/r/{router}/wifi/network-mdid?name=`: checks the text, plans it and runs it.
///
/// # Errors
///
/// Answers the dialog with its error (422), 404 for a network the router does not list, and
/// what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn change(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let name = params.object("name")?;
    let action = MDID.open(&state, &user, &router).await?;
    let locale = action.locale();
    let shown = dialog(
        Subject::new(&router, &name, locale),
        params.text("value").to_owned(),
    );
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/wifi/network-mdid")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, shown, resubmit)
        .submit_reading(
            async |submitted, domain| {
                match current(domain, &name).await {
                    Ok(Some(_)) => {}
                    Ok(None) => return Err(Rejected::Missing),
                    Err(error) => {
                        return Err(Rejected::Failed(
                            domain_problem(&error).failure(locale, "unreachable"),
                        ));
                    }
                }
                let text = submitted.text("value").trim();
                if text.is_empty() {
                    return Ok(None);
                }
                MobilityDomain::parse(text)
                    .map(Some)
                    .ok_or_else(|| Invalid::at("value", keys::WEB_WIFI_MDID_ERROR).into())
            },
            async |parsed, domain| {
                let operation =
                    plan_network_mobility_domain(domain, &name, parsed.as_ref()).await?;
                let request = wifi::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| net_wifi::refreshed(call, domain).await,
        )
        .await)
}
