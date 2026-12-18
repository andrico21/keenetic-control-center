//! Transport setup and unauthenticated probes bound to an existing session.

use core::time::Duration;

use reqwest::{Method, Response};

use super::{Manager, send};
use crate::{RciError, RouterUrl};

/// Probes only the origin for which the session transport was constructed.
///
/// # Errors
/// Returns policy errors for a different origin, or transport and timeout failures.
// cancel-safe: the GET installs no cookie or other local state.
pub(super) async fn probe_auth(
    manager: &Manager,
    router: &RouterUrl,
) -> Result<Response, RciError> {
    if router != &manager.router {
        return Err(RciError::Policy);
    }
    let request = manager
        .client
        .get(manager.url("/auth"))
        .timeout(Duration::from_secs(10));
    send::send(request, &manager.journal.label(&Method::GET, "/auth")).await
}
