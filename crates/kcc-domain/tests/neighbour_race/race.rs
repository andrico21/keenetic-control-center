#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test helpers are not rendered API documentation"
)]
//! Somebody else acting on a router while a change waits for its read-back.
//!
//! The router is slow to answer, and the fake logs a request before it sleeps: a change made
//! when a request shows in the log lands before that request's effect, so the test needs no
//! sleep of its own.

use core::time::Duration;

use kcc_domain::keendns::access::apply::AccessError;
use kcc_testkit::{FaultInjection, model::Firmware};
use tokio::time::timeout;

use crate::support::{Fixture, TestResult};

/// How long a test waits for the request that lets somebody else act.
const WAIT: Duration = Duration::from_secs(20);

/// The latency of every router answer: somebody else's change lands while the request that
/// triggered it waits to be answered.
const LATENCY: Duration = Duration::from_millis(60);

/// The `nth` request of `method` to `path` that the router logs after the ones it has logged
/// already.
#[derive(Clone, Copy)]
pub(crate) struct Moment {
    /// The HTTP method.
    method: &'static str,
    /// The path.
    path: &'static str,
    /// Which of the later requests, from 1.
    nth: usize,
}

impl Moment {
    /// The `nth` request of `method` to `path`.
    pub(crate) const fn new(method: &'static str, path: &'static str, nth: usize) -> Self {
        Self { method, path, nth }
    }
}

/// The first download of the running configuration after a change was sent: the read-back of
/// its first line.
pub(crate) const FIRST_READ_BACK: Moment = Moment::new("GET", "/ci/running-config.txt", 1);

/// The download of the startup configuration that backs a change up: after the conflict check,
/// before the change is sent.
pub(crate) const BEFORE_THE_SEND: Moment = Moment::new("GET", "/ci/startup-config.txt", 1);

/// The `nth` read of `show last-change`, which every conflict check, refresh and adoption
/// makes.
pub(crate) const fn last_change(nth: usize) -> Moment {
    Moment::new("GET", "/rci/show/last-change", nth)
}

/// A router that is slow to answer and carries `faults`.
pub(crate) async fn slow_router(faults: FaultInjection) -> TestResult<Fixture> {
    Fixture::spawn_with_faults(Firmware::V5_1, faults.latency(LATENCY)).await
}

/// How many requests of `moment`'s kind the router has logged.
pub(crate) fn logged(fixture: &Fixture, moment: Moment) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.method().as_str() == moment.method && record.path() == moment.path)
        .count()
}

/// Runs `work` while somebody else makes `lines` on the router of `fixture` as its next
/// request of `moment`'s kind arrives.
pub(crate) async fn while_meddling<T>(
    fixture: &Fixture,
    moment: Moment,
    lines: &[&str],
    work: impl Future<Output = T>,
) -> TestResult<T> {
    let handle = fixture.handle();
    let awaited = logged(fixture, moment).saturating_add(moment.nth);
    let meddling = async {
        timeout(
            WAIT,
            handle.wait_for_requests(moment.method, moment.path, awaited),
        )
        .await?;
        for line in lines {
            assert!(handle.configure(line), "{line}");
        }
        TestResult::Ok(())
    };
    let (outcome, meddled) = tokio::join!(work, meddling);
    meddled?;
    Ok(outcome)
}

/// How `outcome` ended, as a word; none for a refusal before anything was sent.
pub(crate) fn ended(outcome: &Result<(), AccessError>) -> Option<&'static str> {
    Some(match outcome.as_ref().err()? {
        AccessError::Unchanged { source: _ } => "unchanged",
        AccessError::Applied { source: _ } => "applied",
        AccessError::Restored { source: _ } => "restored",
        AccessError::LeftPrivate { source: _ } => "left private",
        AccessError::NotRestored {
            source: _,
            restore: _,
        } => "not restored",
        AccessError::NotOurs { source: _ } => "not ours",
        AccessError::Unread { source: _ } => "unread",
        AccessError::Domain(_) | _ => return None,
    })
}
