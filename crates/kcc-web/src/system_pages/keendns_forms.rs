//! The KeenDNS name changes: book a name and release it, both writes; and what every
//! KeenDNS change shares (its dialog and how it answers, its planned change).

use axum::{
    Form,
    extract::{Path, State},
    response::Response,
};
use kcc_domain::{ChangeOp, Result as DomainResult, keendns, keendns::transfer::Claim};
use kcc_i18n::keys;

use super::{
    keendns::Viewer,
    keendns_dialog::{BOOK_ACCESS, NameDialog, is_domain, is_label},
    shared::{NoDialog, unread, value},
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        read_failure::domain_problem,
        request::{Params, missing},
        respond::Answer,
        secret::write_only,
        submit::{Invalid, Planned, Submission},
    },
};

/// Booking a name, audited as `web.keendns_book`.
const BOOK: Operation = Operation::write(&keendns::DESCRIPTOR, "book_name", "web.keendns_book");

/// Releasing the name, audited as `web.keendns_drop`.
const DROP: Operation = Operation::write(&keendns::DESCRIPTOR, "drop_name", "web.keendns_drop");

/// The KeenDNS plan `operation` as the change that runs it.
///
/// # Errors
///
/// Returns the catalog's findings.
pub(crate) fn planned(operation: ChangeOp) -> DomainResult<Planned> {
    let request = keendns::change_request(&operation)?;
    Ok(Planned::of(&[operation], Change::Cli(request)))
}

/// `GET /ui/r/{router}/system/keendns/book`: the booking dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn book_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = BOOK.open(&state, &user, &router).await?;
    Ok(NameDialog::new(&router, action.locale(), false).show())
}

/// `POST /ui/r/{router}/system/keendns/book`: books a KeenDNS name.
///
/// # Errors
///
/// Answers the dialog with its error (422), and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn book(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = BOOK.open(&state, &user, &router).await?;
    let locale = action.locale();
    let name = value(&pairs, "name").unwrap_or_default().to_owned();
    let zone = value(&pairs, "domain").unwrap_or_default().to_owned();
    let access = value(&pairs, "access").unwrap_or_default().to_owned();
    let code = write_only(
        pairs
            .iter()
            .rev()
            .find(|(field, _)| field == "code")
            .map_or_default(|(_, typed)| typed.trim().to_owned()),
    );
    let dialog = NameDialog::new(&router, locale, false).filled([
        name.clone(),
        zone.clone(),
        String::new(),
        String::new(),
    ]);
    let viewer = Viewer::new(&user, &router);
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/system/keendns/book"),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &Params::default(), dialog, resubmit)
            .submit(
                |_params| {
                    if !(is_label(&name) && is_domain(&zone)) {
                        return Err(Invalid::at("name", keys::WEB_SYSTEM_KEENDNS_NAME_ERROR));
                    }
                    if code.is_some() && !access.is_empty() {
                        return Err(Invalid::at(
                            "access",
                            keys::WEB_SYSTEM_KEENDNS_BOOK_CLAIM_ERROR,
                        ));
                    }
                    if !access.is_empty() && !BOOK_ACCESS.contains(&access.as_str()) {
                        return Err(Invalid::at(
                            "access",
                            keys::WEB_SYSTEM_KEENDNS_BOOK_CLAIM_ERROR,
                        ));
                    }
                    Ok(())
                },
                async |(), ctx| {
                    let claim = match (&code, access.as_str()) {
                        (Some(secret), _) => Some(Claim::TransferCode(secret.clone())),
                        (None, "") => None,
                        (None, mode) => Some(Claim::Access {
                            access: mode.to_owned(),
                            ipv6: None,
                        }),
                    };
                    planned(match claim {
                        Some(wanted) => {
                            keendns::transfer::plan_book_with(ctx, &name, &zone, wanted)?
                        }
                        None => keendns::plan_book_name(ctx, &name, &zone)?,
                    })
                },
                async |ctx| viewer.refreshed(ctx).await,
            )
            .await,
    )
}

/// `POST /ui/r/{router}/system/keendns/drop`: releases the booked name.
///
/// # Errors
///
/// Answers 404 when no name is booked, the failure when the status cannot be read, and
/// what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn drop_name(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = DROP.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let status = match keendns::read_status(&domain).await {
        Ok(status) => status,
        Err(error) => {
            tracing::warn!(%error, "KeenDNS status could not be read");
            return Err(unread(action, &domain_problem(&error)).await);
        }
    };
    let booked = (status.booked == Some(true))
        .then(|| status.label_and_domain())
        .flatten();
    let Some((name, zone)) = booked else {
        action.abandon("not_found").await;
        return Err(missing());
    };
    let viewer = Viewer::new(&user, &router);
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/system/keendns/drop"),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &Params::default(), NoDialog, resubmit)
            .submit(
                |_params| Ok(()),
                async |(), ctx| planned(keendns::plan_drop_name(ctx, name, zone)?),
                async |ctx| viewer.refreshed(ctx).await,
            )
            .await,
    )
}
