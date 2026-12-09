//! `ntce profile` commands: add (built, read back, then switched on), edit and remove.

use kcc_app::workflow::WorkflowError;
use kcc_domain::ntce::{
    self,
    profile::{ProfileEdit, ProfileKind},
    profile_add::{ProfileAddError, ProfileSpec},
};

use super::{
    args_dom_ntce::{KindChoice, ProfileCommand, ProfileEditCommand},
    change::{Gate, applied},
    dom_ntce,
    dom_wire::object,
    domains::Session,
    exit::{Failure, Outcome},
};

/// The domain's kind for the command-line choice.
const fn kind(choice: KindChoice) -> ProfileKind {
    match choice {
        KindChoice::Deny => ProfileKind::Deny,
        KindChoice::Permit => ProfileKind::Permit,
    }
}

/// The failure of a profile addition: the error that stopped it, under its exit code, and
/// what it left on the router.
fn add_failure(name: &str, error: ProfileAddError) -> Failure {
    let left = error.left();
    let failure = Failure::from(WorkflowError::from(error));
    match left {
        Some(key) => Failure::message(failure.exit(), key, &[("name", name)]),
        None => failure,
    }
}

/// The change of a profile the command asks for.
///
/// # Errors
///
/// Returns the command's failure with its exit code: a schedule that is no object name.
fn edit(change: ProfileEditCommand) -> Outcome<ProfileEdit> {
    Ok(match change {
        ProfileEditCommand::Kind { kind: chosen } => ProfileEdit::Kind(kind(chosen)),
        ProfileEditCommand::Description { text } => ProfileEdit::Description(Some(text)),
        ProfileEditCommand::ClearDescription => ProfileEdit::Description(None),
        ProfileEditCommand::Schedule { schedule } => {
            ProfileEdit::Schedule(Some(object(&schedule)?))
        }
        ProfileEditCommand::ClearSchedule => ProfileEdit::Schedule(None),
        ProfileEditCommand::AddApplication { application } => {
            ProfileEdit::AddApplication(application)
        }
        ProfileEditCommand::RemoveApplication { application } => {
            ProfileEdit::RemoveApplication(application)
        }
        ProfileEditCommand::AddGroup { group } => ProfileEdit::AddGroup(group),
        ProfileEditCommand::RemoveGroup { group } => ProfileEdit::RemoveGroup(group),
        ProfileEditCommand::Enable => ProfileEdit::Enable,
    })
}

/// Runs a `profile` command on the router of `session`.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation; a profile addition dropped between its
// changes leaves the profile it built.
pub(super) async fn profile(session: &Session<'_>, command: ProfileCommand) -> Outcome {
    let router = session.router();
    let operation = match command {
        ProfileCommand::Add {
            name,
            kind: chosen,
            description,
            schedule,
            applications,
            groups,
            enable,
        } => {
            let mut spec = ProfileSpec::new(name.clone(), kind(chosen));
            spec.description = description;
            spec.schedule = schedule.as_deref().map(object).transpose()?;
            spec.applications = applications;
            spec.groups = groups;
            spec.enabled = enable;
            let planned = ntce::filter::plan_profile_add(router, &spec).await?;
            return session
                .change(Gate::of(&planned), async |changes, context| {
                    let result = ntce::filter::apply_profile_add(changes, context, &spec)
                        .await
                        .map_err(|error| add_failure(&name, error))?;
                    Ok(applied(result.unsaved))
                })
                .await;
        }
        ProfileCommand::Edit { name, change } => {
            ntce::filter::plan_profile_edit(router, &name, &edit(change)?).await?
        }
        ProfileCommand::Remove { name } => ntce::filter::plan_profile_remove(router, &name).await?,
    };
    dom_ntce::run(session, &operation).await
}
