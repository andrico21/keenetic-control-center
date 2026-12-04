//! Step 4's submits: the choices of the shown page save as they change (204), and
//! Continue moves on once every setting whose value differs from the router's has its
//! choice.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use axum::{
    Extension, Form,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse as _, Response},
};
use fluent_bundle::FluentArgs;
use kcc_i18n::{bundle::tr, keys};
use serde_json::json;

use super::{
    access::{Migration as _, Visit},
    kinds::Step,
    plan::Classified,
    record::Record,
    review::{Panel, View},
};
use crate::{
    WebState,
    authz::CurrentUser,
    errors,
    page_kit::{
        audit::Record as Audit,
        context::{Refusal, fragment_shell},
        respond::{self, Answer},
    },
    wizard::{flow::Flow as _, screen, service::Wizards, services::Services},
};

/// `POST /ui/migrate/{id}/review`: saves the shown page's choices.
///
/// # Errors
///
/// Answers the refusal of the migration, and 409 when it is not at its review.
// NOT cancel-safe: the review decision may be written to the run record after the future is
// dropped; a refused open queues an audit entry that may be written after the drop.
pub(super) async fn save(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Extension(wizards): Extension<Arc<Wizards<Record>>>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let services = Services::of(&state, &user).map_err(Refusal::status)?;
    let mut visit = Visit::open(services, &wizards, &id)
        .await
        .map_err(Refusal::status)?;
    if visit.record().step() != Step::Review {
        return Err(StatusCode::CONFLICT.into_response().into());
    }
    let _: usize = decide(&mut visit, &form).await?;
    drop(visit);
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /ui/migrate/{id}/review/continue`: saves the shown page's choices and moves on
/// to the inputs when no conflict waits for a choice.
///
/// # Errors
///
/// Answers the refusal of the migration, and the review with the reason (422).
// NOT cancel-safe: the run record may be written, and its audit entry queued, after the future is
// dropped.
pub(super) async fn proceed(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Extension(wizards): Extension<Arc<Wizards<Record>>>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let services = Services::of(&state, &user).map_err(Refusal::status)?;
    let mut visit = Visit::open(services, &wizards, &id)
        .await
        .map_err(Refusal::status)?;
    if visit.record().step() != Step::Review {
        return Ok(screen::moved(visit.record()));
    }
    let unresolved = decide(&mut visit, &form).await?;
    let locale = user.locale();
    if unresolved > 0 {
        let mut args = FluentArgs::new();
        args.set("count", u32::try_from(unresolved).unwrap_or(u32::MAX));
        let error = tr(locale, keys::WEB_MIGRATE_REVIEW_UNRESOLVED, Some(&args));
        let view = View::default();
        let panel = Panel::new(&visit, &view).await.refusing(error);
        return Err(respond::unprocessable(&panel).into());
    }
    visit.record_mut().review_done();
    if let Err(error) = visit.save().await {
        return Err(errors::internal(&error, fragment_shell(locale)).into());
    }
    let record = visit.record();
    Audit::on_router(
        "web.migrate_review",
        record.target().unwrap_or_default(),
        id.clone(),
    )
    .with_params(json!({
        "excluded": record.excluded().len(),
        "overwrite": record.overwrite().len(),
        "included": record.included().len(),
    }))
    .append(&state, &user, "saved")
    .await;
    Ok(screen::moved(visit.record()))
}

/// Records the choices `form` sends for its shown settings and returns how many
/// conflicts still wait for a choice.
///
/// # Errors
///
/// Answers 422 when the settings cannot be classified, 500 when the record cannot be
/// written.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads, then one record write.
async fn decide(visit: &mut Visit<'_>, form: &[(String, String)]) -> Result<usize, Answer> {
    let locale = visit.services().user().locale();
    let analysis = visit
        .analysis()
        .await
        .map_err(|_problem| Answer::from(StatusCode::UNPROCESSABLE_ENTITY.into_response()))?;
    let passwords = visit
        .passwords()
        .await
        .map_err(|error| Answer::from(errors::internal(&error, fragment_shell(locale))))?;
    let classified = Classified::new(&analysis, visit.record(), &passwords)
        .map_err(|error| Answer::from(errors::internal(&error, fragment_shell(locale))))?;
    let count = classified.items().len();
    let indices = |name: &str| {
        form.iter()
            .filter(|(field, _)| field == name)
            .filter_map(|(_, value)| value.parse::<usize>().ok())
            .filter(|index| *index < count)
            .collect::<BTreeSet<_>>()
    };
    let sent = last_values(form);
    let included = indices("include");
    for index in indices("shown") {
        let control = if classified.includable(index, visit.record()) {
            Toggle::Hardware
        } else if classified
            .items()
            .get(index)
            .is_some_and(|item| item.output.is_some() || item.needed_input.is_some())
        {
            Toggle::Migrate
        } else {
            Toggle::None
        };
        let field = format!("resolve-{index}");
        let chosen = sent.get(field.as_str()).copied();
        let checked = included.contains(&index);
        match (classified.conflicts(index), chosen, control) {
            (true, Some("source"), _) => visit.record_mut().decide(index, false, true),
            (true, Some("router"), _) => visit.record_mut().decide(index, true, false),
            (true, _, _) => visit.record_mut().decide(index, false, false),
            (false, _, Toggle::Hardware) => {
                visit.record_mut().decide(index, false, false);
                visit.record_mut().include(index, checked);
            }
            (false, _, Toggle::Migrate) => visit.record_mut().decide(index, !checked, false),
            (false, _, Toggle::None) => {}
        }
    }
    visit
        .save()
        .await
        .map_err(|error| Answer::from(errors::internal(&error, fragment_shell(locale))))?;
    Ok(classified.unresolved(visit.record()))
}

/// What the Migrate box of a setting that is not a conflict decides.
#[derive(Clone, Copy)]
enum Toggle {
    /// Whether a setting left out for its hardware is migrated anyway; unchecked leaves it
    /// out as the target's answer proposed.
    Hardware,
    /// Whether a setting the plan would migrate is migrated; unchecked leaves it out.
    Migrate,
    /// Nothing: the setting has no box, and a box sent for it is ignored.
    None,
}

/// The last value sent for each field name.
fn last_values(form: &[(String, String)]) -> BTreeMap<&str, &str> {
    form.iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use core::time::Duration;
    use std::time::Instant;

    use super::last_values;

    /// W5-11: looking up one field per form entry takes linear time, and the last value
    /// sent for a name still wins.
    #[test]
    fn a_form_with_many_fields_is_read_in_linear_time() {
        const FIELDS: usize = 50_000;
        let mut form: Vec<(String, String)> = (0..FIELDS)
            .map(|index| (format!("resolve-{index}"), "router".to_owned()))
            .collect();
        form.push(("resolve-0".to_owned(), "source".to_owned()));
        let started = Instant::now();
        let sent = last_values(&form);
        let found = (0..FIELDS)
            .filter(|index| sent.contains_key(format!("resolve-{index}").as_str()))
            .count();
        assert_eq!(found, FIELDS);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{FIELDS} lookups took {:?}",
            started.elapsed()
        );
        assert_eq!(
            sent.get("resolve-0"),
            Some(&"source"),
            "the last value wins"
        );
        assert_eq!(sent.get("resolve-1"), Some(&"router"));
        assert_eq!(sent.get("absent"), None);
    }
}
