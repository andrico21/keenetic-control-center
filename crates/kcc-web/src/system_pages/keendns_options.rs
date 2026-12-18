//! Changing the destination and the options of a published web application.
//!
//! A management change: it needs the change's own `Write`, asks first and runs inside the
//! fail-safe timer. Only what differs from what the entry holds is sent.

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_catalog::Risk;
use kcc_domain::keendns::{
    self,
    access::{
        entry::{UpstreamProtocol, UpstreamTarget},
        options::{EntryOptions, plan_entry_options},
    },
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::{keendns::Viewer, keendns_forms::planned, keendns_proxy::protocols};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        request::{Params, with_query},
        respond::Answer,
        submit::{Invalid, Submission},
    },
};

/// Changing the destination or options of an entry, audited as `web.keendns_proxy_options`.
const OPTIONS: Operation = Operation::write(
    &keendns::DESCRIPTOR,
    "proxy_options",
    "web.keendns_proxy_options",
);

/// The words of a switch left as it is, turned on and turned off.
const SWITCHES: [(&str, MessageKey); 3] = [
    ("", keys::WEB_SYSTEM_KEENDNS_OPTION_KEEP),
    ("on", keys::WEB_SYSTEM_KEENDNS_OPTION_ON),
    ("off", keys::WEB_SYSTEM_KEENDNS_OPTION_OFF),
];

/// The form that changes the destination and options of the entry `name`; `values` fill it
/// again after a refusal. A field left empty keeps what the entry has.
fn options_dialog(router: &str, name: &str, locale: Locale, values: &Params) -> FormDialog {
    let switch = |field: &'static str, label| {
        Input::text(field, label).select(
            SWITCHES
                .iter()
                .map(|(word, key)| Choice::word(locale, word, *key))
                .collect(),
        )
    };
    FormDialog::network(
        locale,
        tr(locale, keys::WEB_SYSTEM_KEENDNS_ENTRY_OPTIONS_TITLE, None),
        with_query(
            &format!("/ui/r/{router}/system/keendns/entry/options"),
            &[("name", name)],
        ),
    )
    .intro(keys::WEB_SYSTEM_KEENDNS_ENTRY_OPTIONS_HELP)
    .with_input(
        Input::text("protocol", keys::WEB_SYSTEM_KEENDNS_PROXY_PROTOCOL).select(protocols(true)),
    )
    .with_input(
        Input::field("host", keys::WEB_SYSTEM_KEENDNS_PROXY_HOST, String::new())
            .optional()
            .help(keys::WEB_SYSTEM_KEENDNS_PROXY_HOST_HELP),
    )
    .with_input(Input::field("port", keys::WEB_SYSTEM_KEENDNS_PROXY_PORT, String::new()).optional())
    .with_input(switch(
        "ssl_redirect",
        keys::WEB_SYSTEM_KEENDNS_PROXY_SSL_REDIRECT,
    ))
    .with_input(switch("ndns_domain", keys::WEB_SYSTEM_KEENDNS_PROXY_NDNS))
    .values(values)
    .refusing_in_dialog()
}

/// `GET /ui/r/{router}/system/keendns/entry/options?name=`: the form.
///
/// # Errors
///
/// Answers 404 for a missing name, and what the kit answers when the router or the permission
/// is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn options_form(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = OPTIONS.open(&state, &user, &router).await?;
    let empty = Params::new(Vec::new(), Vec::new());
    Ok(options_dialog(&router, name.as_str(), action.locale(), &empty).show())
}

/// The change the submitted `typed` values ask for.
///
/// # Errors
///
/// Returns the finding for an unknown protocol, a port outside 1 to 65535, a destination given
/// in part or a switch that is none of the offered words.
fn options_of(typed: &Params) -> Result<EntryOptions, Invalid> {
    let wrong = |field| Invalid::at(field, keys::WEB_SYSTEM_KEENDNS_PROXY_ERROR);
    let flag = |field: &'static str| match typed.text(field) {
        "" => Ok(None),
        "on" => Ok(Some(true)),
        "off" => Ok(Some(false)),
        _ => Err(wrong(field)),
    };
    let mut wanted = EntryOptions::new();
    wanted.ssl_redirect = flag("ssl_redirect")?;
    wanted.ndns_domain = flag("ndns_domain")?;
    let given = [
        typed.text("protocol"),
        typed.text("host"),
        typed.text("port"),
    ];
    if given.iter().any(|text| !text.is_empty()) {
        let protocol = UpstreamProtocol::from_word(given[0]).ok_or_else(|| wrong("protocol"))?;
        let port = given[2]
            .parse::<u16>()
            .ok()
            .filter(|number| *number > 0)
            .ok_or_else(|| wrong("port"))?;
        wanted.upstream = Some(UpstreamTarget::new(protocol, given[1].to_owned(), port));
    }
    Ok(wanted)
}

/// `POST /ui/r/{router}/system/keendns/entry/options?name=`: changes the entry; asks first, and
/// an entry the router does not list is refused unsent.
///
/// # Errors
///
/// Answers the dialog with its error (422) for a value the page does not offer, and what the
/// kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn options(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let name = params.object("name")?;
    let action = OPTIONS.open(&state, &user, &router).await?;
    let dialog = options_dialog(&router, name.as_str(), action.locale(), &params);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/system/keendns/entry/options")),
        "#page-outcome",
    );
    let viewer = Viewer::new(&user, &router);
    Ok(Submission::new(action, &params, dialog, resubmit)
        .confirming(Risk::Management)
        .submit(
            options_of,
            async |wanted, domain| {
                planned(plan_entry_options(domain, name.as_str(), &wanted).await?)
            },
            async |domain| viewer.refreshed(domain).await,
        )
        .await)
}
