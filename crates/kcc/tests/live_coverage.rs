//! Todo 31 (E): the whole-configuration inventory and table counts against a live router,
//! read-only.
//!
//! `#[ignore]`d; run with `cargo test -p kcc --test live_coverage -- --ignored`. It needs
//! `KCC_LIVE_URL`, `KCC_LIVE_LOGIN`, `KCC_LIVE_PASSWORD_FILE`, `KCC_LIVE_ALLOW_SERIAL` and
//! `KCC_LIVE_TARGET_CONFIG` (a kcc configuration whose `[[routers]]` entry for
//! `KCC_LIVE_URL` has `test_device = true`); a missing variable logs `live-skip:<reason>`
//! and returns `Ok(())`. The profile is checked before the router is contacted and the
//! serial before any other read. It sends only `show`, `GET` and `show rc` reads (the
//! capture tool's, without its `tools ping`, log and component exchanges), held in memory
//! only, and then kcc's own table reads. `KCC_COVERAGE_REPORT` (absolute) names a Markdown
//! file the value-free tables are appended to; failures name families, reads and counts.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

#[path = "live_coverage/capture.rs"]
mod capture;
#[path = "../../kcc-domain/tests/whole_config/count_sources.rs"]
mod count_sources;
#[path = "../../kcc-domain/tests/whole_config/counts.rs"]
mod counts;
#[path = "../../kcc-domain/tests/whole_config/inventory.rs"]
mod inventory;
#[path = "../../kcc-domain/tests/whole_config/known.rs"]
#[expect(
    dead_code,
    reason = "the shared check module; the live suite needs part of it"
)]
mod known;
#[path = "support/live_gate.rs"]
mod live_gate;
#[path = "../../kcc-domain/tests/whole_config/outcome.rs"]
#[expect(
    dead_code,
    reason = "the shared check module; the live suite needs part of it"
)]
mod outcome;
#[path = "../../kcc-domain/tests/whole_config/report.rs"]
mod report;
#[path = "../../kcc-domain/tests/whole_config/table.rs"]
mod table;

use alloc::sync::Arc;
use core::str::FromStr as _;
use std::{env, fs, path::PathBuf};

use kcc_catalog::Catalog;
use kcc_domain::RouterCtx;
use kcc_rci::{RouterUrl, capabilities::RouterInfo};
use kcc_testkit::capture::{self as reads, Request, families::families, replay::Replay};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::capture::TestResult;

/// The live contract of this suite.
struct LiveEnv {
    /// Router origin.
    url: String,
    /// Router account.
    login: String,
    /// Password file.
    password_file: PathBuf,
    /// Allowed serials.
    allowed: Vec<String>,
    /// kcc configuration holding the router's `test_device = true` profile.
    config: PathBuf,
}

/// The live contract, or the name of the first missing variable.
fn live_env() -> Result<LiveEnv, &'static str> {
    let read = |name: &'static str| {
        env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .ok_or(name)
    };
    Ok(LiveEnv {
        url: read("KCC_LIVE_URL")?,
        login: read("KCC_LIVE_LOGIN")?,
        password_file: read("KCC_LIVE_PASSWORD_FILE")?.into(),
        allowed: read("KCC_LIVE_ALLOW_SERIAL")?
            .split(',')
            .map(|serial| serial.trim().to_owned())
            .filter(|serial| !serial.is_empty())
            .collect(),
        config: read("KCC_LIVE_TARGET_CONFIG")?.into(),
    })
}

/// Whether the capture item `request` is a plain read: `show`, `GET` or `show rc`.
const fn plain_read(request: &Request) -> bool {
    matches!(
        request,
        Request::Show(_)
            | Request::Get(_)
            | Request::Root
            | Request::RunningConfig
            | Request::ShowRc(_)
    )
}

/// Todo 31 (E): the live configuration's families and table counts.
///
/// Every family of the live router's configuration is modelled or listed, and every table
/// read shows as many rows as the live configuration has items; known defects fixed
/// elsewhere are reported, not failed.
#[tokio::test]
#[ignore = "live: needs the KCC_LIVE_* contract and a test_device router"]
async fn live_whole_configuration_coverage() -> TestResult {
    drop(tracing_subscriber::fmt().with_test_writer().try_init());
    let live = match live_env() {
        Ok(live) => live,
        Err(missing) => {
            tracing::info!("live-skip:{missing}");
            return Ok(());
        }
    };
    drop(live_gate::admission(&live.config, &live.url).map_err(|error| error.to_string())?);
    let password = Zeroizing::new(fs::read_to_string(&live.password_file)?);
    let router = RouterUrl::from_str(&live.url)?;
    let connection = reads::connect(
        router.clone(),
        live.login.clone(),
        SecretString::from(password.trim().to_owned()),
        false,
    )
    .await?;
    drop(
        live_gate::allowlisted(&connection.client, &live.allowed)
            .await
            .map_err(|error| error.to_string())?,
    );
    let mut captured = Vec::new();
    for item in reads::items()
        .into_iter()
        .filter(|item| plain_read(&item.request))
    {
        let outcome = reads::fetch(&connection, &item.request).await;
        captured.push((item, outcome));
    }
    let replay = Replay::from_captured(&captured);
    let text = replay
        .running_config()
        .ok_or("the running configuration was not read")?;
    let found = families(text)?;
    let rows = inventory::table()?;
    let mut problems = inventory::problems(&found, &inventory::rc_roots(&replay), &rows);
    report::append(&inventory::summary("live", &found, &rows))?;
    let info = RouterInfo::detect(&connection.session, &router).await?;
    let context = RouterCtx::new(Arc::new(connection.client), Catalog::for_router(&info)?);
    let (counted, table_text) = counts::check(&context, &replay, "live").await;
    report::append(&table_text)?;
    problems.extend(counted);
    let other = known::unknown(problems);
    if other.is_empty() {
        Ok(())
    } else {
        Err(format!("live coverage problems:\n{}", other.join("\n")).into())
    }
}
