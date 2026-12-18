//! The KeenDNS remote access level.
//!
//! It changes how the router is reached from outside: a management change that needs the
//! change's own `Write` and runs inside the fail-safe timer. The access buttons ask with the
//! kit's dialog, and the server checks either way.

use axum::{
    Form,
    extract::{Path, RawQuery, State},
    response::Response,
};
use kcc_catalog::Risk;
use kcc_domain::keendns::{self, RemoteSecurityLevel};

use super::{
    keendns::Viewer,
    keendns_forms::planned,
    shared::{NoDialog, merged, value},
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        confirm::Resubmit,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::Submission,
    },
};

/// Setting the remote access level, audited as `web.keendns_access`.
const ACCESS: Operation = Operation::write(
    &keendns::DESCRIPTOR,
    "cloud_security_level",
    "web.keendns_access",
);

/// `POST /ui/r/{router}/system/keendns/access?level=public|private`: sets who may reach
/// the router's web interface through KeenDNS; asks first.
///
/// # Errors
///
/// Answers 404 for an unknown level, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn access(
    State(state): State<WebState>,
    Path(router): Path<String>,
    RawQuery(query): RawQuery,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let pairs = merged(query.as_deref(), form);
    let (word, level) = match value(&pairs, "level") {
        Some("public") => ("public", RemoteSecurityLevel::Public),
        Some("private") => ("private", RemoteSecurityLevel::Private),
        Some(_) | None => return Err(missing()),
    };
    let action = ACCESS.open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/system/keendns/access"),
            &[("level", word)],
        ),
        "#page-outcome",
    );
    let viewer = Viewer::new(&user, &router);
    Ok(
        Submission::new(action, &Params::of(pairs), NoDialog, resubmit)
            .confirming(Risk::Management)
            .submit(
                |_params| Ok(()),
                async |(), domain| planned(keendns::plan_cloud_security_level(domain, level)?),
                async |domain| viewer.refreshed(domain).await,
            )
            .await,
    )
}
