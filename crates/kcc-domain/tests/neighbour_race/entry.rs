#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test helpers are not rendered API documentation"
)]
//! The KeenDNS entry `app-1` as a router holds it, and the run of a change on it that finds the
//! moments of its requests in the router's own log.

use kcc_config::config_text::{flatten, parse};
use kcc_domain::keendns::access::{AccessMode, apply::apply_access};
use kcc_testkit::{RequestRecord, model::Firmware};

use crate::{
    race::Moment,
    support::{Fixture, TestResult},
};

/// What an entry holds: `security-level public` and `auth`.
pub(crate) type Wire = (bool, bool);

/// The four states an entry can start in.
pub(crate) const STATES: [Wire; 4] = [(false, false), (false, true), (true, false), (true, true)];

/// The three modes a change can ask for, with the state each makes.
pub(crate) const MODES: [(AccessMode, Wire); 3] = [
    (AccessMode::None, (false, false)),
    (AccessMode::Unrestricted, (true, false)),
    (AccessMode::PasswordProtected, (true, true)),
];

/// What somebody else does to the entry, as the lines they make: the first publishes it.
pub(crate) const EDITS: [&[&str]; 6] = [
    &["ip http proxy app-1 security-level public"],
    &["ip http proxy app-1 auth"],
    &["no ip http proxy app-1 auth"],
    &["ip http proxy app-1 security-level private"],
    &["no ip http proxy app-1"],
    &[
        "no ip http proxy app-1",
        "ip http proxy app-1",
        "ip http proxy app-1 security-level public",
        "ip http proxy app-1 auth",
    ],
];

/// Makes the entry `app-1` hold `wire`.
pub(crate) fn plant(fixture: &Fixture, (public, auth): Wire) {
    let mut lines = vec!["ip http proxy app-1"];
    if public {
        lines.push("ip http proxy app-1 security-level public");
    }
    if auth {
        lines.push("ip http proxy app-1 auth");
    }
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

/// What `app-1` holds on the router now; none when the router lists no such entry.
pub(crate) fn held(fixture: &Fixture) -> TestResult<Option<Wire>> {
    let ast = parse(&fixture.handle().running_config_text())?;
    let lines: Vec<String> = flatten(&ast).iter().map(ToString::to_string).collect();
    let has = |prefix: &str| lines.iter().any(|line| line.starts_with(prefix));
    Ok(has("ip http proxy app-1").then(|| {
        (
            has("ip http proxy app-1 security-level public"),
            has("ip http proxy app-1 auth"),
        )
    }))
}

/// The configuration lines kcc sent.
pub(crate) fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// What an entry holds once `lines` are made on it, found on a router of its own.
pub(crate) async fn after(from: Wire, lines: &[&str]) -> TestResult<Option<Wire>> {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    plant(&fixture, from);
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let wire = held(&fixture)?;
    fixture.shutdown().await?;
    Ok(wire)
}

/// A change that went through, as the router's request log shows it.
pub(crate) struct Reference {
    /// The log: the requests of the change begin at `begin`.
    log: Vec<RequestRecord>,
    /// Where the change's own requests begin in the log.
    begin: usize,
    /// The log positions of the requests that carry a configuration line, in order.
    carriers: Vec<usize>,
}

impl Reference {
    /// Runs the change of `app-1` from `from` to `mode` on a fast router.
    pub(crate) async fn of(from: Wire, mode: AccessMode) -> TestResult<Self> {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        plant(&fixture, from);
        let mut changes = fixture.changes().await?;
        let begin = fixture.handle().request_log().len();
        drop(apply_access(&mut changes, fixture.context(), "app-1", mode).await?);
        drop(changes);
        let log = fixture.handle().request_log();
        fixture.shutdown().await?;
        let carriers = log
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                record
                    .commands()
                    .flatten()
                    .any(|line| !line.starts_with("show "))
            })
            .map(|(index, _)| index)
            .collect();
        Ok(Self {
            log,
            begin,
            carriers,
        })
    }

    /// The log positions of the requests that carry a configuration line, in order.
    pub(crate) fn carriers(&self) -> &[usize] {
        &self.carriers
    }

    /// The line the `nth` carrier sends.
    pub(crate) fn line(&self, nth: usize) -> TestResult<String> {
        self.carriers
            .get(nth)
            .and_then(|at| self.log.get(*at))
            .and_then(|record| record.commands().flatten().next())
            .map(str::to_owned)
            .ok_or_else(|| "the change sent fewer lines".into())
    }

    /// The position of the last request to `/rci/` that is a read, before the `nth` carrier.
    pub(crate) fn last_read_before(&self, nth: usize) -> TestResult<usize> {
        let carrier = *self
            .carriers
            .get(nth)
            .ok_or("the change sent fewer lines")?;
        self.log
            .iter()
            .enumerate()
            .take(carrier)
            .skip(self.begin)
            .filter(|(_, record)| record.method().as_str() == "POST" && record.path() == "/rci/")
            .map(|(index, _)| index)
            .next_back()
            .ok_or_else(|| "the plan's read is missing".into())
    }

    /// The moments of the requests after position `after` up to and including `until`.
    pub(crate) fn moments(&self, after: usize, until: usize) -> TestResult<Vec<Moment>> {
        let known = [
            ("GET", "/rci/show/last-change"),
            ("GET", "/ci/startup-config.txt"),
            ("GET", "/ci/running-config.txt"),
            ("POST", "/rci/"),
        ];
        self.log
            .iter()
            .enumerate()
            .take(until.saturating_add(1))
            .skip(after.saturating_add(1))
            .map(|(index, record)| {
                let nth = self
                    .log
                    .iter()
                    .take(index.saturating_add(1))
                    .skip(self.begin)
                    .filter(|own| own.method() == record.method() && own.path() == record.path())
                    .count();
                let (method, path) = known
                    .into_iter()
                    .find(|(method, path)| {
                        *method == record.method().as_str() && *path == record.path()
                    })
                    .ok_or("a request this suite does not know")?;
                Ok(Moment::new(method, path, nth))
            })
            .collect()
    }
}
