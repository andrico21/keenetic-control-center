//! The channel dialog's list of what the router offers.
//!
//! The router's list is the answer of `components list-sandboxes`, a write-class action. It is
//! run as a change of the role's own, validated, leased and audited (`web.mesh_channel_list`),
//! only when the dialog is opened: no page load, and no other dialog, asks for it. A router
//! whose catalog lacks the command is not asked, and one that fails or names no channel the
//! catalog accepts is offered the catalog's own words.

use alloc::sync::Arc;
use std::sync::{Mutex, PoisonError};

use axum::response::Response;
use kcc_app::workflow::WorkflowError;
use kcc_domain::{RouterCtx, components::sandboxes};

use super::dialog::{Kind, channel_words, dialog};
use crate::{
    page_kit::{
        action::Action,
        change::Applied,
        confirm::Resubmit,
        form::Choice,
        request::Params,
        submit::{Planned, Submission},
    },
    system_pages::shared::NoDialog,
};

/// The channel dialog of `router`, offering the channels the router lists among the catalog's
/// channel words, else all of them.
// NOT cancel-safe: dropped after the router ran the command, its answer is never shown.
pub(super) async fn show(action: Action<'_>, router: &str, domain: &RouterCtx) -> Response {
    let locale = action.locale();
    let words = channel_words(domain);
    let offered = if sandboxes::known(domain) {
        ask(action, router, words.clone()).await
    } else {
        None
    };
    let shown = offered.filter(|found| !found.is_empty()).unwrap_or(words);
    let options = shown.iter().map(|word| Choice::plain(word)).collect();
    dialog(
        (router, None, locale),
        Kind::Channel,
        (options, String::new()),
    )
    .show()
}

/// The channels among `words` that the router names when asked as an audited change; none when
/// the change is refused or fails, which the kit has audited.
// NOT cancel-safe: dropped after the router ran the command, its answer is never shown.
async fn ask(action: Action<'_>, router: &str, words: Vec<String>) -> Option<Vec<String>> {
    let found: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&found);
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/mesh/value?do=channel"),
        "#dialog-content",
    );
    drop(
        Submission::new(action, &Params::default(), NoDialog, resubmit)
            .submit(
                |_params| Ok(()),
                async |(), _domain| {
                    Ok(Planned::described(move |changes, context| {
                        Box::pin(async move {
                            let offered = sandboxes::offered(changes, context, &words)
                                .await
                                .map_err(WorkflowError::from)?;
                            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(offered);
                            Ok(Applied::Terminal(Vec::new()))
                        })
                    }))
                },
                async |_domain| None,
            )
            .await,
    );
    found.lock().unwrap_or_else(PoisonError::into_inner).take()
}
