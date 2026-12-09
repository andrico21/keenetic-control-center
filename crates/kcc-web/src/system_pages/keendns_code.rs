//! The transfer code of the booked name on the KeenDNS page.
//!
//! The transfer code is a credential: obtaining one needs `Write` and `RevealSecrets` (the
//! audited 403 otherwise), the code is shown once in a dialog the browser never stores, and
//! no page, log or audit entry keeps it.

use alloc::sync::Arc;
use std::sync::{Mutex, PoisonError};

use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderValue, header},
    response::Response,
};
use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::keendns::transfer;
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use secrecy::{ExposeSecret as _, SecretString, zeroize::Zeroizing};

use super::shared::{NoDialog, forbidden};
use crate::{
    WebState,
    authz::CurrentUser,
    errors,
    page::{Localize as _, Shell},
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::{Confirmation, Dialog, Resubmit, Words},
        context::fragment_shell,
        gate::allowed,
        request::Params,
        respond::Answer,
        submit::{Planned, Submission},
    },
};

/// Obtaining a transfer code, audited as `web.keendns_transfer_code`.
const CODE: Operation = Operation::planned(
    "ndns get-update",
    (Permission::Write, Risk::Write),
    "web.keendns_transfer_code",
);

/// What the code dialog's `Cache-Control` says: the code is never stored.
const NEVER_STORED: &str = "no-store, no-cache, max-age=0";

/// The dialog that shows a transfer code once.
#[derive(Template)]
#[template(path = "partials/system_keendns_code.html")]
struct Revealed {
    /// Locale carrier.
    shell: Shell,
    /// The code, in plaintext, for this one answer.
    code: Zeroizing<String>,
}

localized!(Revealed);

/// The question asked before a code is obtained: the command's effect beyond the code is not
/// known, so nothing is sent before it is answered.
fn confirmation(router: &str, locale: Locale) -> Dialog {
    let words = Words::new(
        tr(locale, keys::WEB_SYSTEM_KEENDNS_CODE_ASK_TITLE, None),
        tr(locale, keys::WEB_SYSTEM_KEENDNS_CODE_ASK_TEXT, None),
        tr(locale, keys::WEB_SYSTEM_KEENDNS_CODE_OBTAIN, None),
    );
    Dialog::new(
        locale,
        words,
        Resubmit::new(
            format!("/ui/r/{router}/system/keendns/transfer-code"),
            "#dialog-content",
        ),
    )
}

/// `POST /ui/r/{router}/system/keendns/transfer-code`: asks first, then obtains a transfer
/// code and shows it once.
///
/// # Errors
///
/// Answers the audited 403 without `Write` and `RevealSecrets` on the router, and what the
/// kit answers when the router is missing or refuses.
// NOT cancel-safe: dropped after the router issued the code, the caller never sees it.
pub(crate) async fn transfer_code(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(confirmed): Form<Confirmation>,
) -> Result<Response, Answer> {
    let action = CODE.open(&state, &user, &router).await?;
    if !allowed(&user, &router, &[Permission::RevealSecrets]) {
        let locale = action.locale();
        action.abandon("forbidden").await;
        return Err(forbidden(locale));
    }
    let locale = action.locale();
    if !confirmed.confirmed() {
        return Ok(confirmation(&router, locale).show());
    }
    let slot: Arc<Mutex<Option<SecretString>>> = Arc::new(Mutex::new(None));
    let shared = Arc::clone(&slot);
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/system/keendns/transfer-code"),
        "#page-outcome",
    );
    let outcome = Submission::new(action, &Params::default(), NoDialog, resubmit)
        .submit(
            |_params| Ok(()),
            async |(), _domain| {
                let issued = Arc::clone(&shared);
                Ok(Planned::described(move |changes, context| {
                    Box::pin(async move {
                        let code = transfer::issue_transfer_code(changes, context)
                            .await
                            .map_err(WorkflowError::from)?;
                        *issued.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(code.secret().clone());
                        Ok(Applied::Terminal(Vec::new()))
                    })
                }))
            },
            async |_domain| None,
        )
        .await;
    let held = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    let Some(code) = held else {
        return Ok(outcome);
    };
    let dialog = Revealed {
        shell: fragment_shell(locale),
        code: Zeroizing::new(code.expose_secret().to_owned()),
    };
    let mut response = errors::render(&dialog);
    drop(response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(NEVER_STORED),
    ));
    Ok(response)
}
