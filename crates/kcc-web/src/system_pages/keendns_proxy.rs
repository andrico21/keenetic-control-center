//! Publishing a web application of the home network under the KeenDNS name.
//!
//! It changes what the Internet may reach: a management change that needs the change's own
//! `Write`, asks first and runs inside the fail-safe timer. An addition is two changes (the entry
//! is built and read back before it is published), and the page says what is left when one
//! fails.

use core::slice;

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::keendns::{
    self,
    access::{
        AccessMode,
        entry::{
            EntrySpec, UpstreamProtocol, UpstreamTarget,
            apply::{EntryAddError, apply_entry_add},
        },
    },
};
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};

use super::{
    keendns::Viewer,
    keendns_dialog::is_label,
    keendns_mode::{Noted, mode_key},
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        request::Params,
        respond::Answer,
        submit::{
            Invalid, Planned, Submission,
            work::{Report, Stopped},
        },
    },
};

/// Publishing a web application, audited as `web.keendns_proxy`.
const ADD: Operation = Operation::write(&keendns::DESCRIPTOR, "proxy_add", "web.keendns_proxy");

/// The protocols an entry offers.
const PROTOCOLS: [UpstreamProtocol; 3] = [
    UpstreamProtocol::Http,
    UpstreamProtocol::Https,
    UpstreamProtocol::Connect,
];

/// The protocol choices; `keep` first for the form that changes an entry.
pub(super) fn protocols(keep: bool) -> Vec<Choice> {
    keep.then(|| Choice::plain(""))
        .into_iter()
        .chain(
            PROTOCOLS
                .iter()
                .map(|protocol| Choice::plain(protocol.word())),
        )
        .collect()
}

/// The form that publishes an entry; `values` fill it again after a refusal.
fn add_dialog(router: &str, locale: Locale, values: &Params) -> FormDialog {
    let modes = [
        AccessMode::None,
        AccessMode::Unrestricted,
        AccessMode::PasswordProtected,
    ]
    .into_iter()
    .map(|mode| Choice::word(locale, mode.name(), mode_key(mode)))
    .collect();
    let protocol =
        Input::text("protocol", keys::WEB_SYSTEM_KEENDNS_PROXY_PROTOCOL).select(protocols(false));
    FormDialog::new(
        locale,
        keys::WEB_SYSTEM_KEENDNS_PROXY_ADD,
        format!("/ui/r/{router}/system/keendns/proxy"),
    )
    .ids("proxy")
    .with_input(
        Input::field("name", keys::WEB_SYSTEM_KEENDNS_PROXY_NAME, String::new())
            .help(keys::WEB_SYSTEM_KEENDNS_PROXY_NAME_HELP),
    )
    .with_input(protocol)
    .with_input(
        Input::field("host", keys::WEB_SYSTEM_KEENDNS_PROXY_HOST, String::new())
            .help(keys::WEB_SYSTEM_KEENDNS_PROXY_HOST_HELP),
    )
    .with_input(Input::field(
        "port",
        keys::WEB_SYSTEM_KEENDNS_PROXY_PORT,
        "80".to_owned(),
    ))
    .with_input(Input::check(
        "ssl_redirect",
        keys::WEB_SYSTEM_KEENDNS_PROXY_SSL_REDIRECT,
        values.get("ssl_redirect").is_some(),
    ))
    .with_input(Input::check(
        "ndns_domain",
        keys::WEB_SYSTEM_KEENDNS_PROXY_NDNS,
        values.get("ndns_domain").is_some(),
    ))
    .with_input(
        Input::text("mode", keys::WEB_SYSTEM_KEENDNS_ENTRY_ACCESS)
            .select(modes)
            .help(keys::WEB_SYSTEM_KEENDNS_ENTRY_MODE_HELP),
    )
    .values(values)
    .refusing_at("name")
}

/// The failure of the addition of the entry `name`, shown with the sentence that says what the
/// router holds.
fn add_failure(name: &str, error: EntryAddError, locale: Locale) -> Stopped {
    let said = error
        .left()
        .map(|key| Report::Note(tr_named(locale, key, name)));
    Stopped::reporting(WorkflowError::from(error), said)
}

/// `GET /ui/r/{router}/system/keendns/proxy`: the form that publishes an entry.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn add_form(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = ADD.open(&state, &user, &router).await?;
    let empty = Params::new(Vec::new(), Vec::new());
    Ok(add_dialog(&router, action.locale(), &empty).show())
}

/// The entry the submitted `typed` values describe.
///
/// # Errors
///
/// Returns the finding for a name that is no DNS label, an unknown protocol, a port outside 1 to
/// 65535 or an unknown mode (none when it is left out); the host is the domain's to check.
fn spec_of(typed: &Params) -> Result<EntrySpec, Invalid> {
    let wrong = |field| Invalid::at(field, keys::WEB_SYSTEM_KEENDNS_PROXY_ERROR);
    let name = typed.text("name");
    let protocol =
        UpstreamProtocol::from_word(typed.text("protocol")).ok_or_else(|| wrong("protocol"))?;
    let port = typed
        .text("port")
        .parse::<u16>()
        .ok()
        .filter(|number| *number > 0)
        .ok_or_else(|| wrong("port"))?;
    let mode = match typed.text("mode") {
        "" => AccessMode::None,
        word => AccessMode::from_name(word)
            .ok_or_else(|| Invalid::at("mode", keys::WEB_SYSTEM_KEENDNS_ENTRY_MODE_ERROR))?,
    };
    if !is_label(name) {
        return Err(wrong("name"));
    }
    let mut spec = EntrySpec::new(
        name.to_owned(),
        UpstreamTarget::new(protocol, typed.text("host").to_owned(), port),
    );
    spec.ssl_redirect = typed.get("ssl_redirect").is_some();
    spec.ndns_domain = typed.get("ndns_domain").is_some();
    spec.mode = mode;
    Ok(spec)
}

/// `POST /ui/r/{router}/system/keendns/proxy`: publishes a home device under the KeenDNS
/// name; a management change.
///
/// # Errors
///
/// Answers the dialog with its error (422), and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let action = ADD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/system/keendns/proxy")),
        "#page-outcome",
    );
    let viewer = Viewer::new(&user, &router);
    let dialog = add_dialog(&router, locale, &params);
    Ok(
        Submission::new(action, &params, Noted::new(dialog), resubmit)
            .confirming(Risk::Management)
            .refreshing_after_failure()
            .submit(
                spec_of,
                async |spec, domain| {
                    let operation = keendns::access::entry::plan_entry_add(domain, &spec).await?;
                    Ok(Planned::reporting(
                        slice::from_ref(&operation),
                        move |changes, context| {
                            Box::pin(async move {
                                match apply_entry_add(changes, context, &spec).await {
                                    Ok(result) => Ok(Applied::Cli {
                                        unsaved: result.unsaved,
                                        responses: result.responses,
                                    }),
                                    Err(error) => Err(add_failure(&spec.name, error, locale)),
                                }
                            })
                        },
                    ))
                },
                async |domain| viewer.refreshed(domain).await,
            )
            .await,
    )
}
