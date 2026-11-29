//! Loopback ports the tests pick for listeners the supervisor binds later.
//!
//! Todo 24 follow-up (CI flake): a port picked by binding port 0 and dropping the listener
//! is free only until something else takes it; the kernel hands it to the next bind to
//! port 0 or to the source of a connection of another test, and the supervisor's bind of
//! that port then fails with "address in use". [`free_port`] therefore hands out ports of
//! a band just below the kernel's ephemeral range, which neither ever uses, in turn (no two
//! tests of a process share one), and only when it can be bound at that
//! moment. Another process may still bind one in between, so a start or restart on a picked
//! port that finds it in use is tried again on fresh ports, a bounded number of times
//! ([`Fixture::start`], [`restart_on_free_port`]).

use core::{
    net::SocketAddr,
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
};
use std::{fs, net::TcpListener, process};

use kcc_app::{
    mcp_settings::{ListenerKind, document::McpOverrides},
    settings::Config,
};

use super::{
    TestResult,
    fixture::{Fixture, Setup},
};
use crate::server_listeners::{Restarted, RevertReason};

/// How many times a start, or a restart onto a picked port, is tried on fresh ports.
pub(super) const PORT_ATTEMPTS: usize = 5;

/// How many ports the band below the ephemeral range spans at most.
const BAND: u16 = 4096;

/// The lowest port of the band: lower ones need privileges on some systems.
const LOWEST: u16 = 1024;

/// The first ephemeral port of macOS and Windows (IANA's dynamic range).
const DYNAMIC: u16 = 49152;

/// The picks made in this process so far.
static PICKS: AtomicUsize = AtomicUsize::new(0);

/// A loopback port none of this process's last [`BAND`] picks returned, free a moment
/// ago, outside the kernel's ephemeral range (a port the kernel picks when that range
/// leaves no band below it).
pub(super) fn free_port() -> TestResult<u16> {
    let band = band()?;
    let span = usize::from(band.end.saturating_sub(band.start));
    if span == 0 {
        return Ok(TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port());
    }
    let offset = usize::try_from(process::id())?;
    for _try in 0..span {
        let index = offset
            .wrapping_add(PICKS.fetch_add(1, Ordering::Relaxed))
            .checked_rem(span)
            .ok_or("an empty band")?;
        let port = band
            .start
            .checked_add(u16::try_from(index)?)
            .ok_or("a port past the band")?;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err(format!("every port of {band:?} is in use").into())
}

/// kcc.toml as `setup` says, on the main port and, unless `setup.metrics`, the metrics
/// port `pick` returns, then the dedicated port when `setup.dedicated`; and the metrics
/// address.
pub(super) fn config<F>(setup: &Setup, pick: &mut F) -> TestResult<(Config, SocketAddr)>
where
    F: FnMut() -> TestResult<u16>,
{
    let main = pick()?;
    let metrics = match setup.metrics {
        Some(address) => address,
        None => SocketAddr::from(([127, 0, 0, 1], pick()?)),
    };
    let dedicated = if setup.dedicated {
        format!("[mcp.dedicated]\nenabled = true\nport = {}\n", pick()?)
    } else {
        String::new()
    };
    let config = Config::from_toml_str(&format!(
        "[server]\nlisten_addr = \"127.0.0.1\"\nlisten_port = {main}\nshutdown_timeout = \"1s\"\n{}\n\n[web]\nenabled = true\n\n[metrics]\nenabled = true\nbind = \"{metrics}\"\n\n[mcp]\nhttp_enabled = true\ntoolsets = [\"core\", \"raw\"]\nallow_destructive = true\n{}\n{dedicated}{}\n",
        setup.server, setup.mcp, setup.tail
    ))?;
    config.validate()?;
    Ok((config, metrics))
}

/// Restarts `fixture` with `change(port)`, `port` picked by [`free_port`] for the dedicated
/// listener; returns what the restart returned and `port`.
pub(super) async fn restart_on_free_port<C>(
    fixture: &Fixture,
    change: C,
) -> TestResult<(Restarted, u16)>
where
    C: Fn(u16) -> McpOverrides,
{
    restart_picking(fixture, change, &mut free_port).await
}

/// As [`restart_on_free_port`], with the ports `pick` returns.
///
/// Todo 24 follow-up (CI flake): a restart reverted because the dedicated listener
/// could not bind the picked port changed nothing, so it is planned again on a fresh
/// port, at most [`PORT_ATTEMPTS`] times.
pub(super) async fn restart_picking<C, F>(
    fixture: &Fixture,
    change: C,
    pick: &mut F,
) -> TestResult<(Restarted, u16)>
where
    C: Fn(u16) -> McpOverrides,
    F: FnMut() -> TestResult<u16>,
{
    for _attempt in 0..PORT_ATTEMPTS {
        let port = pick()?;
        let restarted = fixture
            .supervisor
            .restart(fixture.plan(&change(port))?)
            .await?;
        if !matches!(
            restarted,
            Restarted::Reverted(RevertReason::Bind {
                listener: ListenerKind::Dedicated,
                reason: _,
            })
        ) {
            return Ok((restarted, port));
        }
    }
    Err(format!("each of {PORT_ATTEMPTS} restarts could not bind the port it picked").into())
}

/// The ports below the ephemeral range, at most [`BAND`] of them, none below [`LOWEST`].
fn band() -> TestResult<Range<u16>> {
    let low = ephemeral_low()?.max(LOWEST);
    Ok(low.saturating_sub(BAND).max(LOWEST)..low)
}

/// The first port of the kernel's ephemeral range.
fn ephemeral_low() -> TestResult<u16> {
    if !cfg!(target_os = "linux") {
        return Ok(DYNAMIC);
    }
    let range = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")?;
    Ok(range
        .split_whitespace()
        .next()
        .ok_or("an empty ip_local_port_range")?
        .parse()?)
}

/// `pick` returning `taken` on its `at`-th call and [`free_port`] otherwise.
fn taken_at(at: usize, taken: u16) -> impl FnMut() -> TestResult<u16> {
    let mut calls = 0_usize;
    move || {
        calls = calls.saturating_add(1);
        if calls == at { Ok(taken) } else { free_port() }
    }
}

/// Todo 24 follow-up: a main port taken between its pick and the supervisor's bind is
/// picked again, and the fixture starts on the fresh one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_main_port_taken_before_the_start_is_picked_again() -> TestResult {
    let held = TcpListener::bind(("127.0.0.1", 0))?;
    let taken = held.local_addr()?.port();

    let fixture = Fixture::start_picking(&Setup::default(), &mut taken_at(1, taken)).await?;

    assert_ne!(fixture.main()?.port(), taken);
    drop(held);
    fixture.stop().await??;
    Ok(())
}

/// Todo 24 follow-up: a dedicated port taken between its pick and the start is picked
/// again, and the dedicated listener serves on the fresh one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dedicated_port_taken_before_the_start_is_picked_again() -> TestResult {
    let held = TcpListener::bind(("127.0.0.1", 0))?;
    let taken = held.local_addr()?.port();
    let setup = Setup {
        dedicated: true,
        ..Setup::default()
    };

    let fixture = Fixture::start_picking(&setup, &mut taken_at(3, taken)).await?;

    assert_ne!(fixture.dedicated()?.port(), taken);
    drop(held);
    fixture.stop().await??;
    Ok(())
}

/// Todo 24 follow-up: a restart onto a dedicated port taken since its pick is planned
/// again on a fresh port and applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_port_taken_before_the_bind_is_picked_again() -> TestResult {
    let held = TcpListener::bind(("127.0.0.1", 0))?;
    let taken = held.local_addr()?.port();
    let fixture = Fixture::start(Setup::default()).await?;
    let enable = |port| {
        let mut change = McpOverrides::default();
        change.dedicated.enabled = Some(true);
        change.dedicated.port = Some(port);
        change
    };

    let (restarted, port) = restart_picking(&fixture, enable, &mut taken_at(1, taken)).await?;

    assert!(matches!(restarted, Restarted::Applied), "{restarted:?}");
    assert_ne!(port, taken);
    assert_eq!(fixture.dedicated()?.port(), port);
    drop(held);
    fixture.stop().await??;
    Ok(())
}
