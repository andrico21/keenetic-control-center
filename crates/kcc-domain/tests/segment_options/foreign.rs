//! Somebody else acting on the router while an IPv6 subnet addition waits for its answers.
//!
//! The router is slow to answer, and the fake logs a request before it sleeps: a change made
//! when a request shows in the log lands before that request's effect, and the test needs no
//! sleep of its own.

use core::time::Duration;

use kcc_app::workflow::WorkflowError;
use kcc_domain::segments::options::{
    self,
    error::OptionError,
    model::{Ipv6Mode, Ipv6Subnet, SegmentOption},
};
use kcc_testkit::{FaultInjection, model::Firmware};
use tokio::time::timeout;

use crate::{
    lines_of, removals, subnet,
    support::{Fixture, TestResult},
};

/// A subnet `Home` somebody else makes: another prefix, and bound to another segment.
pub(crate) const FOREIGN_HOME: [&str; 3] = [
    "ipv6 subnet Home",
    "ipv6 subnet Home prefix length 56",
    "ipv6 subnet Home bind Bridge1",
];

/// The foreign edits of a subnet kcc built, each with the line it leaves on the router.
pub(crate) const EDITS: [(&str, &str); 3] = [
    ("ipv6 subnet Home prefix length 56", "prefix length 56"),
    ("ipv6 subnet Home mode dhcp", "mode dhcp"),
    ("ipv6 subnet Home bind Bridge1", "bind Bridge1"),
];

/// Whether the failure an addition ended in is the workflow's conflict.
pub(crate) const fn is_conflict(source: &WorkflowError) -> bool {
    matches!(source, WorkflowError::Conflict { agent: _ })
}

/// How long a test waits for the request that lets somebody else act.
const WAIT: Duration = Duration::from_secs(20);

/// The latency of every router answer: somebody else's change lands while the request that
/// triggered it waits to be answered.
const LATENCY: Duration = Duration::from_millis(40);

/// The `nth` request of `method` to `path` that the router logs after the addition starts.
#[derive(Clone, Debug)]
pub(crate) struct Moment {
    /// The HTTP method.
    method: String,
    /// The path.
    path: String,
    /// Which of the later requests, from 1.
    nth: usize,
}

impl Moment {
    /// The `nth` request of `method` to `path`.
    pub(crate) fn new(method: &str, path: &str, nth: usize) -> Self {
        Self {
            method: method.to_owned(),
            path: path.to_owned(),
            nth,
        }
    }
}

/// The read of `show last-change`, which every conflict check, refresh and adoption makes.
pub(crate) fn last_change(nth: usize) -> Moment {
    Moment::new("GET", "/rci/show/last-change", nth)
}

/// The download of the startup configuration, which is the backup.
pub(crate) fn backup(nth: usize) -> Moment {
    Moment::new("GET", "/ci/startup-config.txt", nth)
}

/// A router that is slow to answer, has `before` configured and carries `faults`.
pub(crate) async fn slow_router(faults: FaultInjection, before: &[&str]) -> TestResult<Fixture> {
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults.latency(LATENCY)).await?;
    for line in before {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// How many requests of `moment`'s kind the router has logged.
fn logged(fixture: &Fixture, moment: &Moment) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| {
            record.method().as_str() == moment.method.as_str() && record.path() == moment.path
        })
        .count()
}

/// What an addition of `Home` ended in while somebody else acted, and what the router holds.
#[derive(Debug)]
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the test files that include this helper read what the router held"
)]
pub(crate) struct Seen {
    /// How the addition ended.
    pub(crate) outcome: Result<(), OptionError>,
    /// The lines of the router's `ipv6` configuration afterwards.
    pub(crate) left: Vec<String>,
    /// The `no` lines the router was sent.
    pub(crate) removals: Vec<String>,
    /// The `ipv6 subnet` lines the router was sent.
    pub(crate) sent: Vec<String>,
    /// Whether the router took every line somebody else made.
    pub(crate) accepted: bool,
}

/// What the router held and was sent once `outcome` ended the addition.
fn seen_after(fixture: &Fixture, outcome: Result<(), OptionError>, accepted: bool) -> Seen {
    let sent = fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .filter(|line| line.contains("ipv6 subnet"))
        .collect();
    Seen {
        outcome,
        left: lines_of(&fixture.handle().running_config_text(), &["ipv6"]),
        removals: removals(fixture),
        sent,
        accepted,
    }
}

/// Adds `Home` (slaac, prefix length 64, on `Bridge0`) with nobody else acting; the router is
/// left running for the caller to read.
pub(crate) async fn add(fixture: &Fixture) -> TestResult<Seen> {
    let mut changes = fixture.changes().await?;
    let option = SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?);
    let outcome = options::apply(&mut changes, fixture.context(), &option).await;
    drop(changes);
    Ok(seen_after(fixture, outcome.map(drop), true))
}

/// Adds `Home` (slaac, prefix length 64, on `Bridge0`) while somebody else makes `lines` on the
/// router when `moment` shows in its log; the router is left running for the caller to read.
pub(crate) async fn add_while(
    fixture: &Fixture,
    moment: &Moment,
    lines: &[&str],
) -> TestResult<Seen> {
    add_with(fixture, subnet(Ipv6Mode::Slaac)?, moment, lines).await
}

/// Adds `home` while somebody else makes `lines` on the router when `moment` shows in its log;
/// the router is left running for the caller to read.
pub(crate) async fn add_with(
    fixture: &Fixture,
    home: Ipv6Subnet,
    moment: &Moment,
    lines: &[&str],
) -> TestResult<Seen> {
    let mut changes = fixture.changes().await?;
    let handle = fixture.handle();
    let awaited = logged(fixture, moment).saturating_add(moment.nth);
    let option = SegmentOption::Ipv6Subnet(home);
    let meddling = async {
        timeout(
            WAIT,
            handle.wait_for_requests(&moment.method, &moment.path, awaited),
        )
        .await?;
        let taken: Vec<bool> = lines.iter().map(|line| handle.configure(line)).collect();
        TestResult::Ok(taken.iter().all(|line| *line))
    };
    let (outcome, taken) = tokio::join!(
        options::apply(&mut changes, fixture.context(), &option),
        meddling
    );
    drop(changes);
    Ok(seen_after(fixture, outcome.map(drop), taken?))
}

/// Adds `Home` on a slow router where each of `refused` is refused once, and somebody else
/// makes `lines` when `moment` shows in the router's log.
pub(crate) async fn meddled(refused: &[&str], moment: &Moment, lines: &[&str]) -> TestResult<Seen> {
    let faults = refused
        .iter()
        .fold(FaultInjection::default(), |faults, word| {
            faults.fail_parse_matching(*word, 1)
        });
    let fixture = slow_router(faults, &[]).await?;
    let seen = add_while(&fixture, moment, lines).await?;
    fixture.shutdown().await?;
    Ok(seen)
}

/// What an addition of `Home` asked of the router.
#[derive(Debug)]
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the test files that include this helper read what an addition did"
)]
pub(crate) struct Clean {
    /// The requests the addition made, as moments in order.
    pub(crate) moments: Vec<Moment>,
    /// The index among them of each request that carries parser lines: the changes.
    pub(crate) changes: Vec<usize>,
    /// How many requests the router had logged before the addition started.
    pub(crate) before: usize,
}

/// Runs an addition of `Home` against a router with `before` configured that `faults` make fail
/// somewhere, and lists what it asked of the router.
async fn requests_of(
    faults: FaultInjection,
    before: &[&str],
) -> TestResult<(Clean, Result<(), OptionError>)> {
    let fixture = slow_router(faults, before).await?;
    let mut changes = fixture.changes().await?;
    let first = fixture.handle().request_log().len();
    let option = SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?);
    let outcome = options::apply(&mut changes, fixture.context(), &option).await;
    drop(changes);
    let log = fixture.handle().request_log();
    fixture.shutdown().await?;
    let mut moments: Vec<Moment> = Vec::new();
    for record in log.iter().skip(first) {
        let (method, path) = (record.method().as_str(), record.path());
        let nth = moments
            .iter()
            .filter(|seen| seen.method == method && seen.path == path)
            .count()
            .saturating_add(1);
        moments.push(Moment::new(method, path, nth));
    }
    let sending = log
        .iter()
        .skip(first)
        .enumerate()
        .filter(|(_, record)| record.commands().next().is_some())
        .map(|(index, _record)| index)
        .collect();
    let clean = Clean {
        moments,
        changes: sending,
        before: first,
    };
    Ok((clean, outcome.map(drop)))
}

/// Runs a clean addition of `Home` against a router with `before` configured.
pub(crate) async fn clean_addition(before: &[&str]) -> TestResult<Clean> {
    let (clean, outcome) = requests_of(FaultInjection::default(), before).await?;
    outcome?;
    Ok(clean)
}

/// Runs an addition of `Home` against a router that refuses once the first line containing
/// `refused`: its requests end with the compensation's.
pub(crate) async fn refused_addition(refused: &str) -> TestResult<Clean> {
    let faults = FaultInjection::default().fail_parse_matching(refused, 1);
    let (clean, outcome) = requests_of(faults, &[]).await?;
    assert!(
        outcome.is_err(),
        "{refused}: the addition was refused no line"
    );
    Ok(clean)
}
