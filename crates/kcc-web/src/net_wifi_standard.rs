//! The Wi-Fi standard dialog of a radio: one of the compatibility annexes the router's
//! catalog lists.
//!
//! `GET` shows the dialog with the radio's current standard, `POST` checks the choice,
//! plans it with the Wi-Fi domain and runs it. A radio the router does not list is a 404.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{RouterCtx, wifi};
use kcc_i18n::{keys, locale::Locale};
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
        form::{Choice, FormDialog, Input},
        read_failure::domain_problem,
        request::{Params, missing},
        respond::Answer,
        submit::{Invalid, Planned, Submission, rejected::Rejected},
    },
};

/// Changing a radio's Wi-Fi standard, audited as `web.wifi_standard`.
const STANDARD: Operation = Operation::write(&wifi::DESCRIPTOR, "standard", "web.wifi_standard");

/// The standards (compatibility annexes) the router's catalog lists.
fn annexes(domain: &RouterCtx) -> Vec<String> {
    domain
        .catalog
        .lookup("interface compatibility")
        .and_then(|command| command.arguments.get("annex"))
        .map_or_default(|argument| argument.values.clone())
}

/// The dialog of `subject` showing `value`, offering `choices`.
fn dialog(subject: Subject<'_>, value: String, choices: &[String]) -> FormDialog {
    let locale: Locale = subject.locale();
    FormDialog::network(
        locale,
        subject.title(keys::WEB_WIFI_STANDARD_TITLE),
        subject.url("wifi/standard", &[]),
    )
    .with_input(
        Input::new("value", keys::WEB_WIFI_STANDARD, value)
            .select(choices.iter().map(|choice| Choice::plain(choice)).collect())
            .rule(keys::WEB_WIFI_STANDARD_ERROR),
    )
    .refusing_at("value")
}

/// The standard the radio `name` reports; `None` when the router lists no such radio.
///
/// # Errors
///
/// Returns the router's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn current(
    domain: &RouterCtx,
    name: &ObjectName,
) -> Result<Option<String>, kcc_domain::DomainError> {
    Ok(wifi::read_radios(domain)
        .await?
        .get(name.as_str())
        .map(|radio| radio.options.standard.clone().unwrap_or_default()))
}

/// `GET /ui/r/{router}/wifi/standard?name=`: the dialog of a radio's standard.
///
/// # Errors
///
/// Answers 404 for a radio the router does not list, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn standard_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = STANDARD.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let value = current(&domain, &name)
        .await
        .map_err(|error| unread(action.locale(), &error))?
        .ok_or_else(missing)?;
    let subject = Subject::new(&router, &name, action.locale());
    Ok(dialog(subject, value, &annexes(&domain)).show())
}

/// `POST /ui/r/{router}/wifi/standard?name=`: checks the choice, plans it and runs it.
///
/// # Errors
///
/// Answers the dialog with its error (422), 404 for a radio the router does not list, and what
/// the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn standard(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let name = params.object("name")?;
    let action = STANDARD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let shown = dialog(
        Subject::new(&router, &name, locale),
        params.text("value").to_owned(),
        &annexes(&action.context().await?),
    );
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/wifi/standard")),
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
                let choice = submitted.text("value").to_owned();
                if annexes(domain).contains(&choice) {
                    Ok(choice)
                } else {
                    Err(Invalid::at("value", keys::WEB_WIFI_STANDARD_ERROR).into())
                }
            },
            async |choice, domain| {
                let operation =
                    wifi::radio_options::plan_radio_standard(domain, &name, &choice).await?;
                let request = wifi::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| net_wifi::refreshed(call, domain).await,
        )
        .await)
}
