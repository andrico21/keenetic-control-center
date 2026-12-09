//! The dynamic DNS page's Edit dialog and its submission.
//!
//! An edit changes only the options that differ and checks every value before it sends the
//! first; the service is cleared first and set last.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    dyndns::{self, plan, values::ProfileName},
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    ddns::{Entry, Viewer, read},
    ddns_actions::{Noted, named},
    ddns_forms::{Draft, parse},
    ddns_parsed::{Edit, Services},
    shared::unread,
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        read_failure::domain_problem,
        request::{Params, missing, shown_query},
        respond::Answer,
        submit::{
            Invalid, Planned, Submission,
            rejected::Rejected,
            work::{Report, Stopped},
        },
    },
    secret_pages::dialog::entry,
};

/// Editing a profile, audited as `web.ddns_edit`.
const EDIT: Operation = Operation::write(&dyndns::DESCRIPTOR, "domain", "web.ddns_edit");

/// `GET /ui/r/{router}/system/ddns/edit?name=`: the dialog of the profile the router lists.
///
/// # Errors
///
/// Answers 404 for a name the router does not list, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn edit_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let name = named(&query)?;
    let action = EDIT.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let profiles = match dyndns::read::profiles(&domain).await {
        Ok(found) => found,
        Err(error) => return Err(unread(action, &domain_problem(&error)).await),
    };
    let Some(profile) = profiles.iter().find(|found| found.name == name.as_str()) else {
        action.abandon("not_found").await;
        return Err(missing());
    };
    let services = Services::read(&domain).await;
    Ok(Draft::of(profile)
        .form((&router, action.locale()), &services, true)
        .show())
}

/// The plans of `edits` of the profile `name`, in the order they are sent.
///
/// # Errors
///
/// The planning errors of the dynamic DNS domain.
// cancel-safe: planning only reads router state; cancellation changes nothing on the router.
async fn plan_edits(
    domain: &RouterCtx,
    name: &ProfileName,
    edits: Vec<Edit>,
) -> Result<Vec<ChangeOp>, DomainError> {
    let mut planned = Vec::with_capacity(edits.len());
    for edit in edits {
        planned.push(match edit {
            Edit::Set(setting) => plan::plan_set(domain, name, &setting).await?,
            Edit::Clear(field) => plan::plan_clear(domain, name, field).await?,
        });
    }
    Ok(planned)
}

/// The sentence that says how far an edit got when the change at `index` of `total` stopped.
fn partial(locale: Locale, index: usize, total: usize) -> String {
    let mut args = fluent_bundle::FluentArgs::new();
    args.set("done", index.to_string());
    args.set("total", total.to_string());
    tr(locale, keys::WEB_DDNS_PARTIAL, Some(&args))
}

/// `POST /ui/r/{router}/system/ddns/edit`: changes the options of the profile that differ.
///
/// # Errors
///
/// Answers the dialog with its field errors (422) when a value is invalid, 404 for a profile
/// the router does not list, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn edit(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(mut form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let password = entry(&mut form);
    let params = Params::new(Vec::new(), form);
    let draft = Draft::from_params(&params);
    let action = EDIT.open(&state, &user, &router).await?;
    let locale = action.locale();
    let reading = action.context().await?;
    let services = Services::read(&reading).await;
    let viewer = Viewer::new(&user, &router, shown_query(&headers));
    let resubmit = Resubmit::new(format!("/ui/r/{router}/system/ddns/edit"), "#page-outcome");
    let dialog = draft.form((&router, locale), &services, true);
    Ok(
        Submission::new(action, &params, Noted::new(dialog), resubmit)
            .refreshing_after_failure()
            .submit_reading(
                async |_params, domain| {
                    let listed = read(domain).await.map_err(|problem| {
                        Rejected::Failed(problem.failure(locale, "unreachable"))
                    })?;
                    let found = listed
                        .iter()
                        .map(Entry::profile)
                        .find(|profile| draft.is_named(profile))
                        .ok_or_else(|| {
                            Rejected::Invalid(Invalid::at("name", keys::WEB_DDNS_ERROR_NAME))
                        })?;
                    let parsed =
                        parse::checked(&draft, password, Some(found)).map_err(Rejected::Invalid)?;
                    let name = parsed.name.clone();
                    let edits = parsed.edits(found);
                    if edits.is_empty() {
                        Err(Rejected::Invalid(Invalid::at(
                            "domain",
                            keys::WEB_DDNS_ERROR_NOTHING,
                        )))
                    } else {
                        Ok((name, edits))
                    }
                },
                async |(name, edits), domain| {
                    let operations = plan_edits(domain, &name, edits).await?;
                    let shown = operations.clone();
                    Ok(Planned::reporting(&shown, move |changes, _context| {
                        Box::pin(async move {
                            let total = operations.len();
                            let mut unsaved = false;
                            for (index, operation) in operations.iter().enumerate() {
                                match changes.apply_cli(dyndns::change_request(operation)).await {
                                    Ok(result) => unsaved = result.unsaved,
                                    Err(error) => {
                                        let note = (index > 0)
                                            .then(|| Report::Note(partial(locale, index, total)));
                                        return Err(Stopped::reporting(error, note));
                                    }
                                }
                            }
                            Ok(Applied::Done { unsaved })
                        })
                    }))
                },
                async |domain| viewer.refreshed(domain).await,
            )
            .await,
    )
}
