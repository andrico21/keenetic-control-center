//! Web requests the server owns once they send a write to a router, and whether a request
//! asked for the router's recovery timer.
//!
//! A management change arms the router's recovery timer, does its work, disarms the
//! timer and reports. Once the arm is sent, only the request's own end may stop it: not
//! the request budget, not a dropped connection, not the server shutting down, or the
//! router restores its saved configuration minutes later with nobody told. An ordinary
//! write the router received must likewise end and be audited.
//!
//! - `own`, the outermost layer, runs every request as a task the server owns. When
//!   the connection stops waiting, the task is aborted unless it is held.
//! - `hold` is called by every Web write right before its first change reaches the
//!   router, and by the shared safety bracket right before it arms: it holds the
//!   request, or refuses when the request has no owner or was already cancelled, and
//!   then nothing is sent.
//! - `own` also takes the confirmation's `fail_safe=on` out of a posted form, so that
//!   [`fail_safe_asked`] is true only for a request whose operator asked for the timer.
//! - `budget` answers 408 at [`REQUEST_TIMEOUT`] only for a request that is not held;
//!   a held request is answered when it ends.
//!
//! The bracket itself enters the process-wide count of open brackets
//! ([`kcc_app::brackets::Brackets`], owned by the change workflow) on every surface, so
//! `kcc serve` can wait for it before it exits.

use alloc::sync::Arc;
use core::{
    pin::pin,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};
use std::panic;

use axum::{
    body::{Body, HttpBody as _, to_bytes},
    extract::Request,
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use tokio::{task::AbortHandle, time::timeout};

use crate::REQUEST_TIMEOUT;

#[cfg(test)]
mod tests;

/// A request that holds no bracket and may still be cancelled.
const OPEN: u8 = 0;
/// A request that sent, or is about to send, a write: it runs until it ends.
const HELD: u8 = 1;
/// A request that ended or was cancelled before it armed: it may not arm any more.
const ENDED: u8 = 2;

tokio::task_local! {
    /// The claim of the request the current task serves.
    static CLAIM: Arc<Claim>;
}

/// The posted field that asks for the recovery timer.
const ASKS_FAIL_SAFE: &[u8] = b"fail_safe=on";

/// The longest form read for [`ASKS_FAIL_SAFE`]; a longer or unsized one asks for nothing.
const FORM_LIMIT: usize = 64 * 1024;

/// Whether one request holds a bracket.
#[derive(Debug)]
struct Claim {
    /// Whether its form asked for the recovery timer.
    fail_safe: AtomicBool,
    /// Whether it opened a management write, whose confirmation offers the timer.
    offers: AtomicBool,
    /// [`OPEN`], [`HELD`] or [`ENDED`].
    state: AtomicU8,
}

impl Claim {
    /// Holds the request; false once it ended or was cancelled.
    fn hold(&self) -> bool {
        match self
            .state
            .compare_exchange(OPEN, HELD, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_open) => true,
            Err(current) => current == HELD,
        }
    }

    /// Ends the request unless it holds a bracket; whether it may be cancelled.
    fn cancel(&self) -> bool {
        match self
            .state
            .compare_exchange(OPEN, ENDED, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_open) => true,
            Err(current) => current == ENDED,
        }
    }

    /// Ends the request.
    fn end(&self) {
        let _: u8 = self.state.swap(ENDED, Ordering::AcqRel);
    }
}

/// Ends the claim when the request's task ends, however it ends.
struct Ending(Arc<Claim>);

impl Drop for Ending {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// Aborts the request's task when nobody waits for it any more, unless it holds a
/// bracket.
struct Abandon {
    /// The request's claim.
    claim: Arc<Claim>,
    /// Its task.
    task: AbortHandle,
}

impl Drop for Abandon {
    fn drop(&mut self) {
        if self.claim.cancel() {
            self.task.abort();
        }
    }
}

/// Runs the request as a task the server owns.
// NOT cancel-safe: by design, dropped before the request holds a bracket, the task is
// aborted as the request would have been; dropped after, the task runs to its end.
pub(crate) async fn own(request: Request, next: Next) -> Response {
    let claim = Arc::new(Claim {
        state: AtomicU8::new(OPEN),
        fail_safe: AtomicBool::new(false),
        offers: AtomicBool::new(false),
    });
    let ending = Ending(Arc::clone(&claim));
    let task = tokio::spawn(CLAIM.scope(Arc::clone(&claim), async move {
        let _ending = ending;
        match take_opt_in(request).await {
            Ok(asked) => next.run(asked).await,
            Err(status) => status.into_response(),
        }
    }));
    let _abandon = Abandon {
        claim,
        task: task.abort_handle(),
    };
    match task.await {
        Ok(response) => response,
        Err(error) if error.is_panic() => panic::resume_unwind(error.into_panic()),
        Err(_cancelled) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// The text of `request`'s header `name`.
fn header_of(request: &Request, name: HeaderName) -> Option<&str> {
    request.headers().get(name)?.to_str().ok()
}

/// Records that a posted form asked for the recovery timer and removes the field, which
/// no form handler knows.
///
/// # Errors
///
/// Answers 400 for a body that cannot be read and 503 for a request no server owns.
// cancel-safe: it only buffers the request's own body.
async fn take_opt_in(request: Request) -> Result<Request, StatusCode> {
    let form = header_of(&request, header::CONTENT_TYPE)
        .is_some_and(|kind| kind.starts_with("application/x-www-form-urlencoded"));
    let sized = request
        .body()
        .size_hint()
        .upper()
        .is_some_and(|length| usize::try_from(length).is_ok_and(|bytes| bytes <= FORM_LIMIT));
    if !(form && sized) {
        return Ok(request);
    }
    let (mut parts, body) = request.into_parts();
    let bytes = to_bytes(body, FORM_LIMIT)
        .await
        .map_err(|_error| StatusCode::BAD_REQUEST)?;
    let mut fields = bytes.split(|&byte| byte == b'&').collect::<Vec<_>>();
    let sent = fields.len();
    fields.retain(|&field| field != ASKS_FAIL_SAFE);
    if fields.len() == sent {
        return Ok(Request::from_parts(parts, Body::from(bytes)));
    }
    CLAIM
        .try_with(|claim| claim.fail_safe.store(true, Ordering::Release))
        .map_err(|_unowned| StatusCode::SERVICE_UNAVAILABLE)?;
    let kept = fields.join(&b'&');
    if let Some(length) = parts.headers.get_mut(header::CONTENT_LENGTH) {
        *length = HeaderValue::from(kept.len());
    }
    Ok(Request::from_parts(parts, Body::from(kept)))
}

/// Whether the current request's operator asked for the router's recovery timer.
pub(crate) fn fail_safe_asked() -> bool {
    CLAIM
        .try_with(|claim| claim.fail_safe.load(Ordering::Acquire))
        .unwrap_or(false)
}

/// Records that the current request opened a management write, so that the confirmation
/// it shows offers the recovery timer.
pub(crate) fn offer_fail_safe() {
    if CLAIM
        .try_with(|claim| claim.offers.store(true, Ordering::Release))
        .is_err()
    {
        // An unowned request offers nothing, so it can ask for nothing.
        tracing::debug!("no request to offer the recovery timer on");
    }
}

/// Whether the current request's confirmation offers the recovery timer.
pub(crate) fn fail_safe_offered() -> bool {
    CLAIM
        .try_with(|claim| claim.offers.load(Ordering::Acquire))
        .unwrap_or(false)
}

/// The request budget: a request that holds no bracket is answered 408 after
/// [`REQUEST_TIMEOUT`]; one that holds a bracket is answered when it ends.
// NOT cancel-safe: see `own`.
pub(crate) async fn budget(request: Request, next: Next) -> Response {
    let mut answer = pin!(next.run(request));
    if let Ok(response) = timeout(REQUEST_TIMEOUT, answer.as_mut()).await {
        return response;
    }
    if CLAIM.try_with(|claim| claim.cancel()).unwrap_or(true) {
        return StatusCode::REQUEST_TIMEOUT.into_response();
    }
    answer.await
}

/// Holds the current request for a write, or a bracket's arm, about to reach a router.
///
/// A held request is no longer cancelled. False when the request has no owner or was
/// already cancelled; nothing may be sent then.
pub(crate) fn hold() -> bool {
    CLAIM.try_with(|claim| claim.hold()).unwrap_or(false)
}
