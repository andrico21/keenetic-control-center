//! `kcc rci complete`: what the router's own command completion offers after a line.

use kcc_app::{
    complete::{Completer, Completion, Refusal, Source, Target as Completing},
    permissions::Permission,
};
use kcc_i18n::keys;

use super::{
    context::{Ctx, Services},
    exit::{Detail, Exit, Failure, Outcome},
};

/// Prints the keywords that may follow `line`, each with its description, and the
/// router's syntax hint of the position.
///
/// Needs only the `Read` permission. The router is sent command words only, never an
/// argument value, and the line is not logged or audited. The router's text is redacted
/// unless the principal holds `RevealSecrets` on the router, like every router answer, and
/// a bounded number of completions is listed.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, it only reads.
pub(super) async fn run(ctx: &Ctx, services: &Services, line: &str) -> Outcome {
    Completer::check(line).map_err(refused)?;
    let target = ctx.target(services, &[Permission::Read]).await?;
    let router = target.router();
    let completed = Completer::default()
        .complete(
            Completing::new(target.id(), &router.client, &router.catalog),
            line,
        )
        .await
        .map_err(refused)?;
    let found = if ctx
        .principal()
        .authorize(&[Permission::RevealSecrets], &[target.id()])
        .is_ok()
    {
        completed
    } else {
        completed.redacted("<redacted>")
    };
    ctx.out().emit(&found.document(), &text(ctx, &found))
}

/// The failure of a line that was not completed.
fn refused(error: Refusal) -> Failure {
    let exit = match error {
        Refusal::Limited => Exit::Conflict,
        Refusal::TooLong | Refusal::Control | _ => Exit::Validation,
    };
    Failure::new(exit, Detail::Text(error.to_string()))
}

/// The human output: a marker for the catalog's answer, a line per shown keyword with its
/// description, a note when more exist, then the hint.
fn text(ctx: &Ctx, found: &Completion) -> String {
    let mut lines = Vec::new();
    if found.source == Source::Catalog {
        lines.push(ctx.out().tr(keys::CLI_COMPLETE_FROM_CATALOG, &[]));
    }
    let width = found
        .shown()
        .iter()
        .map(|item| item.keyword.chars().count())
        .max()
        .unwrap_or_default();
    for item in found.shown() {
        if item.description.is_empty() {
            lines.push(item.keyword.clone());
        } else {
            lines.push(format!("{:<width$}  {}", item.keyword, item.description));
        }
    }
    if found.more() {
        lines.push(ctx.out().tr(keys::CLI_COMPLETE_MORE, &[]));
    }
    if !found.hint.is_empty() {
        lines.push(
            ctx.out()
                .tr(keys::CLI_COMPLETE_HINT, &[("hint", found.hint.as_str())]),
        );
    }
    if found.items.is_empty() && found.hint.is_empty() {
        lines.push(ctx.out().tr(keys::CLI_COMPLETE_NONE, &[]));
    }
    lines.join("\n")
}
