//! `apps` commands: file sharing and media.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    applications::{self, app::App, setting::Setting, share::ShareSpec, switch::Switch},
    configuration::SafetyNet,
};
use kcc_i18n::keys;

use super::{
    args_dom_apps::{AppsCommand, DirectoryCommand, ShareCommand},
    context::Ctx,
    domains::Session,
    exit::{Exit, Failure, Outcome},
};

/// The word `typed` as the thing it names, or the refusal that names it.
///
/// # Errors
///
/// Returns a validation failure naming the word.
fn named<T>(typed: &str, found: Option<T>) -> Outcome<T> {
    found.ok_or_else(|| Failure::message(Exit::Validation, keys::CLI_NOT_FOUND, &[("name", typed)]))
}

/// The permissions `command` needs: a read for the display, `Write` for every change, and what a
/// management change adds for the service of an application, which always is one.
fn permissions(command: &AppsCommand) -> Vec<Permission> {
    match command {
        AppsCommand::Show => vec![Permission::Read],
        AppsCommand::Service { app: _, state: _ } => {
            SafetyNet::required(Permission::Write, Risk::Management)
        }
        AppsCommand::Switch {
            switch: _,
            state: _,
            printer: _,
        }
        | AppsCommand::Set {
            setting: _,
            value: _,
        }
        | AppsCommand::Reset { setting: _ }
        | AppsCommand::Share(_)
        | AppsCommand::Directory(_) => vec![Permission::Write],
    }
}

/// Runs an `apps` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn apps(ctx: &Ctx, command: AppsCommand) -> Outcome {
    let session = Session::open_permissions(ctx, &permissions(&command)).await?;
    let router = session.router();
    let operation = match command {
        AppsCommand::Show => return session.show(&applications::read(router).await?),
        AppsCommand::Service { app, state } => {
            applications::plan_service(router, named(&app, App::from_word(&app))?, state.enabled())?
        }
        AppsCommand::Switch {
            switch,
            state,
            printer,
        } => {
            let chosen = named(&switch, Switch::from_word(&switch))?;
            applications::plan_switch(router, chosen, printer.as_deref(), state.enabled()).await?
        }
        AppsCommand::Set { setting, value } => {
            let chosen = named(&setting, Setting::from_word(&setting))?;
            applications::plan_setting(router, chosen, &value).await?
        }
        AppsCommand::Reset { setting } => {
            let chosen = named(&setting, Setting::from_word(&setting))?;
            applications::plan_reset(router, chosen).await?
        }
        AppsCommand::Share(ShareCommand::Add {
            label,
            mount,
            description,
        }) => {
            let mut spec = ShareSpec::new(label, mount);
            spec.description = description;
            applications::plan_share_add(router, &spec).await?
        }
        AppsCommand::Share(ShareCommand::Remove { label }) => {
            applications::plan_share_remove(router, &label).await?
        }
        AppsCommand::Directory(DirectoryCommand::Add { place }) => {
            applications::plan_directory_add(router, &place).await?
        }
        AppsCommand::Directory(DirectoryCommand::Remove { place }) => {
            applications::plan_directory_remove(router, &place).await?
        }
    };
    session
        .cli(&operation, applications::change_request(&operation)?)
        .await
}
