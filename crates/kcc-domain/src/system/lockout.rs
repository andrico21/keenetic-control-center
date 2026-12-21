//! Brute-force lockout policies of the router's login services (KeeneticOS 5.2).
//!
//! Evidence (run-11 capture of a NC-1812 on 5.2.2): `show ip http|ssh|telnet lockout-policy`
//! answer the counters `{current-blocked, current-quarantine, total-blocked,
//! total-blocked-per-hour}` and no configuration; the FTP and VPN server reads answered
//! `not-found` there. The catalog (5.2 release notes and manual) has the set form `ip
//! <service> lockout-policy <threshold> [<duration> [<observation-window>]]` for FTP, HTTP,
//! Telnet and SSH and `vpn-server lockout-policy ...` for the VPN server, each with a `no`
//! form. The configured policy is read from the running configuration's own line, which is
//! assumed to carry the three numbers in that order (no capture has a configured policy).
//!
//! kcc always writes all three numbers, so the line it reads back is the exact line it sent:
//! a router that kept an older, longer line cannot satisfy the prefix read-back by accident.
//! A policy decides who may keep trying to sign in to management, so every change of it is a
//! management change (confirmation and the recovery timer), the return to the router's default
//! included: nothing lowers a protection silently.
//!
//! From the CLI manual the catalog is generated from (KeeneticOS 5.1 text; the 5.2 manual is
//! assumed to agree): `duration` and `observation-window` are in MINUTES, the ranges belong to
//! the service ([`Service::bounds`]), the router's default policy is 5 failed sign-ins, 15
//! minutes, 3 minutes ([`model::DEFAULT`]), `lockout-policy 0` resets the policy to that
//! default and the `no` form DISABLES brute-force detection. kcc offers the reset and never the
//! `no` form: switching the protection off is a security downgrade that no surface asks for.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_rci::RciError;
use serde::Serialize;

use super::setting::{self, invalid, without};
use crate::{ChangeOp, DomainError, Result, RouterCtx, read_show};

pub mod model;

/// The policy kcc sets.
pub type Policy = model::Policy;
/// The ranges of one service's policy numbers.
pub type Bounds = model::Bounds;
/// The counters a service reports.
pub type Stats = model::Stats;
/// The policy a configuration line holds.
pub type Configured = model::Configured;
/// One service's policy and counters.
pub type Lockout = model::Lockout;

/// A login service with a lockout policy.
///
/// The set is closed: the surfaces match it exhaustively, so a sixth service is a compile error
/// there, not a silently unhandled one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "the five login services are a closed set that every surface matches exhaustively"
)]
pub enum Service {
    /// The FTP server.
    Ftp,
    /// The web interface and the RCI.
    Http,
    /// The Telnet server.
    Telnet,
    /// The SSH server.
    Ssh,
    /// The VPN server accounts.
    VpnServer,
}

impl Service {
    /// Every service, in page order.
    pub const ALL: [Self; 5] = [
        Self::Http,
        Self::Ssh,
        Self::Telnet,
        Self::Ftp,
        Self::VpnServer,
    ];

    /// The service's word: the route segment and the CLI and MCP name.
    #[inline]
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Ftp => "ftp",
            Self::Http => "http",
            Self::Telnet => "telnet",
            Self::Ssh => "ssh",
            Self::VpnServer => "vpn-server",
        }
    }

    /// The service named by `word`, matched without regard to case as the catalog matches
    /// keywords.
    #[inline]
    #[must_use]
    pub fn from_slug(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|service| service.slug().eq_ignore_ascii_case(word))
    }

    /// The command words of the policy line, without its numbers.
    #[inline]
    #[must_use]
    pub const fn words(self) -> &'static [&'static str] {
        match self {
            Self::Ftp => &["ip", "ftp", "lockout-policy"],
            Self::Http => &["ip", "http", "lockout-policy"],
            Self::Telnet => &["ip", "telnet", "lockout-policy"],
            Self::Ssh => &["ip", "ssh", "lockout-policy"],
            Self::VpnServer => &["vpn-server", "lockout-policy"],
        }
    }

    /// The catalog command of the policy.
    #[inline]
    #[must_use]
    pub const fn catalog_path(self) -> &'static str {
        match self {
            Self::Ftp => "ip ftp lockout-policy",
            Self::Http => "ip http lockout-policy",
            Self::Telnet => "ip telnet lockout-policy",
            Self::Ssh => "ip ssh lockout-policy",
            Self::VpnServer => "vpn-server lockout-policy",
        }
    }

    /// The write operation's name in the system descriptor.
    #[inline]
    #[must_use]
    pub const fn operation(self) -> &'static str {
        match self {
            Self::Ftp => "lockout_ftp",
            Self::Http => "lockout_http",
            Self::Telnet => "lockout_telnet",
            Self::Ssh => "lockout_ssh",
            Self::VpnServer => "lockout_vpn_server",
        }
    }

    /// The service whose write operation is named `operation`.
    #[inline]
    #[must_use]
    pub fn of_operation(operation: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|service| service.operation() == operation)
    }

    /// The ranges the CLI manual gives the service's policy numbers.
    #[inline]
    #[must_use]
    pub const fn bounds(self) -> Bounds {
        Bounds::of(self)
    }

    /// The words of the service's counter read.
    const fn show_words(self) -> &'static [&'static str] {
        match self {
            Self::Ftp => &["show", "ip", "ftp", "lockout-policy"],
            Self::Http => &["show", "ip", "http", "lockout-policy"],
            Self::Telnet => &["show", "ip", "telnet", "lockout-policy"],
            Self::Ssh => &["show", "ip", "ssh", "lockout-policy"],
            Self::VpnServer => &["show", "vpn-server", "lockout-policy"],
        }
    }
}

/// The policy the configured `lines` hold for `service`.
fn configured_in(lines: &setting::Lines, service: Service) -> Option<Configured> {
    let line = setting::starting(lines, service.words()).next()?;
    let mut numbers = line
        .iter()
        .skip(service.words().len())
        .map(|word| word.parse::<u64>().ok());
    Some(Configured {
        threshold: numbers.next().flatten(),
        duration: numbers.next().flatten(),
        observation_window: numbers.next().flatten(),
    })
}

/// Reads the counters of `service`: none when the router answers `not-found` (the FTP and VPN
/// server reads did on the captured router) or the catalog lacks the read.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
async fn read_stats(router: &RouterCtx, service: Service) -> Result<Option<Stats>> {
    if router
        .catalog
        .lookup(&service.show_words().join(" "))
        .is_none()
    {
        return Ok(None);
    }
    match read_show(&router.client, service.show_words()).await {
        Ok(stats) => Ok(Some(stats)),
        Err(DomainError::Rci(RciError::NotFound)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Reads the policy and counters of every service the router's catalog has a policy for; a
/// firmware without the feature gives an empty list.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<Lockout>> {
    let mut found = Vec::new();
    let mut lines = None;
    for service in Service::ALL {
        if router.catalog.lookup(service.catalog_path()).is_none() {
            continue;
        }
        if lines.is_none() {
            lines = Some(setting::running_lines(router).await?);
        }
        found.push(Lockout {
            service,
            configured: lines
                .as_ref()
                .and_then(|configured| configured_in(configured, service)),
            stats: read_stats(router, service).await?,
        });
    }
    Ok(found)
}

/// `operation` as a management change: confirmation and the recovery timer.
fn management(operation: ChangeOp) -> ChangeOp {
    ChangeOp {
        risk: Risk::Management,
        ..operation
    }
}

/// The configured policy lines of the other services: what a change of `service` must leave.
fn others(lines: &setting::Lines, service: Service) -> Vec<Vec<String>> {
    Service::ALL
        .into_iter()
        .filter(|other| *other != service)
        .filter_map(|other| setting::starting(lines, other.words()).next().cloned())
        .collect()
}

/// Plans setting the policy of `service`, with the read-back of its own line and of every other
/// service's policy line.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when a number is outside the service's range
/// ([`Service::bounds`]; nothing is read or sent) or the catalog lacks the command or refuses
/// the line, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan(router: &RouterCtx, service: Service, policy: Policy) -> Result<ChangeOp> {
    if let Some(field) = service.bounds().refused(policy) {
        return Err(invalid(field));
    }
    let line = format!(
        "{} {} {} {}",
        service.words().join(" "),
        policy.threshold(),
        policy.duration(),
        policy.observation_window()
    );
    let operation = management(setting::plan(router, &line, Permission::Write)?);
    let lines = setting::running_lines(router).await?;
    setting::checked(operation, &others(&lines, service))
}

/// Whether `line` already holds the router's default policy: all three numbers equal.
fn is_default(line: &[String], service: Service) -> bool {
    let (threshold, duration, window) = model::DEFAULT;
    let numbers: Vec<Option<u32>> = line
        .iter()
        .skip(service.words().len())
        .map(|word| word.parse().ok())
        .collect();
    numbers.as_slice() == [Some(threshold), Some(duration), Some(window)]
}

/// Plans the return of `service` to the router's default policy.
///
/// It sends `lockout-policy 0`, which the manual defines as the reset (the `no` form would switch
/// the protection off), and leaves every other service's policy as it is. The read-back is that
/// the policy line kcc found is gone.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the service has no configured policy line or one
/// that already holds the default (nothing is sent), [`DomainError::Validation`] when the
/// catalog lacks the command, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_reset(router: &RouterCtx, service: Service) -> Result<ChangeOp> {
    let lines = setting::running_lines(router).await?;
    let line = setting::starting(&lines, service.words())
        .next()
        .filter(|line| !is_default(line, service))
        .ok_or(DomainError::ItemAbsent)?;
    let operation = management(setting::plan(
        router,
        &format!("{} 0", service.words().join(" ")),
        Permission::Write,
    )?);
    Ok(without(operation, line, &others(&lines, service)))
}
