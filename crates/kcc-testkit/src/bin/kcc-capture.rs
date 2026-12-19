//! `kcc-capture`: captures a router's read-only resources into anonymized fixtures.
//!
//! Only anonymized output is written; raw responses stay in memory. The router serial
//! must be listed in `--allow-serial` before any other resource is read. After writing, a
//! fidelity check compares the schema of every written file with the raw answer's; on a
//! difference it deletes the output and exits with status 4. Then a self-check scans the
//! output for every identifier the anonymizer learned; on a hit it deletes the output and
//! exits with status 3. Only then does `--identifiers-out` add the learned identifiers to
//! its file.
//!
//! With `--paths-file` the tool also reads the catalog read paths the file lists (one per
//! line: `show ...`, `show rc <configuration path>`, `show sc <configuration path>`; blank
//! lines and `#` comments allowed), after the fixed list and in the same capture: the same
//! anonymizer, fidelity check, self-check and `--identifiers-out`, so a path's answer is
//! scrubbed of every identifier the fixed items taught the anonymizer. See
//! [`kcc_testkit::capture::paths`]: a path is validated with the router's own catalog and
//! refused unless it is a read, a refused list reads nothing, the paths go at most two a
//! second, and a read the router refuses is recorded as skipped.
//!
//! With `--no-config-download` the tool does not request the configuration downloads
//! (`GET /ci/running-config.txt` and `GET /ci/startup-config.txt`), which are file downloads
//! and not RCI reads: no request whose path starts with `/ci/` is sent, and the manifest lists
//! the two items as skipped with `not-requested`, a status of its own (neither an error nor a
//! refusal by the router). Everything else is captured as usual, `--paths-file` included. Use
//! the flag unless the router's owner has permitted those downloads.
//!
//! The fixed list stops at the first failure that is not the router refusing one read (a
//! rejected session, a server error, a dropped connection, a cut-off answer): one sign-out,
//! exit status 1, nothing written. An `--out` that already holds the capture is refused before
//! the first item. Directories it creates are owner-only (0700 on Unix), files 0600, and an
//! existing `--identifiers-out` file loses its group and other permissions. Credentials,
//! identities and secret shapes are redacted by name and value (see
//! [`kcc_testkit::anonymize`]); the self-check reads every written file by the same rules.
//!
//! With `--complete` the tool does not capture resources: it walks the router's command
//! tree through its own `help` completion (see [`kcc_testkit::capture::complete`]). That
//! mode runs only under the live contract of `AGENTS.md`: `KCC_LIVE_URL`,
//! `KCC_LIVE_LOGIN`, `KCC_LIVE_PASSWORD_FILE`, `KCC_LIVE_TARGET_CONFIG` (its profile must be
//! `test_device = true`) and `KCC_LIVE_ALLOW_SERIAL`; a flag of the same meaning wins over
//! its variable.
//!
//! `--auth-mode <auto|ndw2|ndw4>` pins how the tool signs in (default `auto`, the scheme the
//! router offers): `ndw2` signs in with ndw2 although the router also offers an ndw4 the tool
//! does not use on its own, as KeeneticOS 5.2.2 does; `ndw4` never falls back to ndw2.

use core::error::Error;
use std::{env, fs, io, path::PathBuf, process::ExitCode};

use clap::{Parser, ValueEnum};
use kcc_catalog::Catalog;
use kcc_rci::{
    RouterUrl,
    auth::Credentials,
    auth_options::{Mode, Options},
    capabilities::RouterInfo,
};
use kcc_testkit::{
    DEFAULT_LOGIN,
    capture::{
        CaptureError,
        complete::{self, Options as CrawlOptions, gate::Live},
        connect_options::{ConnectOptions, connect_with},
        downloads::Downloads,
        fidelity,
        fixed::read_fixed,
        identifiers_out::{append_identifiers, refused},
        output::ensure_free,
        paths::{self, PathList, error::PathsError},
        render,
        self_check::self_check,
        verify_serial,
    },
};
use secrecy::SecretString;
use tokio::runtime::Builder;
use zeroize::Zeroizing;

/// How the tool signs in.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum AuthMode {
    /// The scheme the router offers.
    #[default]
    Auto,
    /// ndw2 only.
    Ndw2,
    /// ndw4 only.
    Ndw4,
}

impl AuthMode {
    /// The sign-in policy of this mode.
    fn options(self) -> Options {
        let mut options = Options::default();
        options.mode = match self {
            Self::Auto => Mode::Auto,
            Self::Ndw2 => Mode::Ndw2,
            Self::Ndw4 => Mode::Ndw4,
        };
        options
    }
}

/// Command-line arguments.
#[derive(Debug, Parser)]
#[command(about = "Capture anonymized read-only fixtures from a Keenetic/Netcraze router")]
struct Args {
    /// Router origin, e.g. `http://192.168.1.1`.
    #[arg(long, required_unless_present = "complete")]
    url: Option<String>,
    /// Router account.
    #[arg(long)]
    login: Option<String>,
    /// File holding the password (trailing newline ignored).
    #[arg(long, required_unless_present = "complete")]
    password_file: Option<PathBuf>,
    /// Comma-separated router serials this tool may read.
    #[arg(long, value_delimiter = ',', required_unless_present = "complete")]
    allow_serial: Vec<String>,
    /// Walk the router's command tree through its `help` completion instead of capturing
    /// resources: `help` queries only, at most two requests per second, stopping at the
    /// first non-200 or unexpected answer. Needs the live contract (see the module docs).
    #[arg(long, requires_all = ["checkpoint", "tree_out"], conflicts_with_all = ["out", "identifiers_out"])]
    complete: bool,
    /// With `--complete`: the owner-only checkpoint file (an existing one is resumed). It
    /// keeps sample argument values, so keep it outside the repository.
    #[arg(long)]
    checkpoint: Option<PathBuf>,
    /// With `--complete`: where the value-free command tree is written (owner-only).
    #[arg(long)]
    tree_out: Option<PathBuf>,
    /// With `--complete`: most nodes answered in one run.
    #[arg(long, default_value_t = 6000)]
    max_nodes: usize,
    /// With `--complete`: longest line asked about, in words.
    #[arg(long, default_value_t = 14)]
    max_depth: usize,
    /// Fixture root; the capture goes to `<out>/<hw_id>-<title>/`.
    #[arg(long, default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures"))]
    out: PathBuf,
    /// Admit loopback targets (for the fake router).
    #[arg(long)]
    allow_loopback: bool,
    /// How to sign in: the scheme the router offers (`auto`), or only `ndw2` or `ndw4`.
    #[arg(long, value_enum, default_value_t)]
    auth_mode: AuthMode,
    /// A file of catalog read paths to capture after the fixed list, in the same capture:
    /// one path per line, blank lines and `#` comments allowed. Every path is validated
    /// with the router's catalog and must be a read; one that is not refuses the whole run
    /// before any item is read.
    #[arg(long, conflicts_with = "complete")]
    paths_file: Option<PathBuf>,
    /// Do not request the configuration downloads (`GET /ci/running-config.txt` and
    /// `GET /ci/startup-config.txt`): the manifest lists the two items as skipped with
    /// `not-requested` and no request whose path starts with `/ci/` is sent. Everything
    /// else is captured as usual.
    #[arg(long, conflicts_with = "complete")]
    no_config_download: bool,
    /// After a passing self-check, add every learned identifier to this file (one per
    /// line, created with mode 0600); it must be missing or a regular file with one link
    /// (not a symlink, FIFO or hard link) outside the `--out` directory.
    #[arg(long)]
    identifiers_out: Option<PathBuf>,
}

/// How the tool connects: loopback only when asked, signing in as `--auth-mode` says.
fn connect_options(args: &Args) -> ConnectOptions {
    let mut options = ConnectOptions::default();
    options.allow_loopback = args.allow_loopback;
    options.auth = args.auth_mode.options();
    options
}

/// Connects, checks the serial, captures, anonymizes and writes.
///
/// # Errors
///
/// An unreadable password file, a refused or unreachable router, or an I/O error.
// NOT cancel-safe: meant as the top-level task; a cancelled run may leave a partial fixture.
async fn capture(args: Args) -> Result<(), Box<dyn Error>> {
    let (Some(url), Some(password_file)) = (args.url.as_deref(), args.password_file.as_deref())
    else {
        return Err("--url and --password-file are required".into());
    };
    let listed = args
        .paths_file
        .as_deref()
        .map(|file| fs::read_to_string(file).map(|text| PathList::parse(&text)))
        .transpose()?
        .transpose()?;
    let raw = Zeroizing::new(fs::read_to_string(password_file)?);
    let password = SecretString::from(raw.trim_end_matches(['\r', '\n']).to_owned());
    let router = url.parse::<RouterUrl>()?;
    let login = args
        .login
        .clone()
        .unwrap_or_else(|| DEFAULT_LOGIN.to_owned());
    let connection = connect_with(
        router.clone(),
        Credentials::new(login, password),
        connect_options(&args),
    )
    .await?;
    drop(verify_serial(&connection.client, &args.allow_serial).await?);
    let info = RouterInfo::detect(&connection.session, &router).await?;
    let hw_id = info.hw_id().unwrap_or("unknown").to_owned();
    let title = info
        .version
        .title
        .as_deref()
        .unwrap_or("unknown")
        .to_owned();
    if let Some(file) = &args.identifiers_out
        && refused(file, &args.out)?
    {
        return Err(CaptureError::IdentifiersInsideCapture.into());
    }
    let admitted = match &listed {
        Some(list) => list.admit(&Catalog::for_router(&info)?)?,
        None => Vec::new(),
    };
    let downloads = if args.no_config_download {
        Downloads::Skip
    } else {
        Downloads::Fetch
    };
    ensure_free(&args.out, &hw_id, &title).map_err(CaptureError::from)?;
    let mut reading = read_fixed(&connection, downloads).await;
    if let Some((item, error)) = reading.stopped.take() {
        return Err(PathsError::Read {
            item: item.name,
            error,
        }
        .into());
    }
    let mut captured = reading.captured;
    if !admitted.is_empty() {
        captured.extend(paths::read(&connection, &admitted).await?);
    }
    let rendered = render(&captured, &hw_id, &title).with_not_requested(&reading.not_requested);
    let directory = rendered.write(&args.out).map_err(CaptureError::from)?;
    fidelity::check(&directory, &captured, &rendered)?;
    self_check(&directory, &rendered)?;
    if let Some(file) = &args.identifiers_out {
        if refused(file, &args.out)? {
            return Err(CaptureError::IdentifiersInsideCapture.into());
        }
        append_identifiers(file, &rendered.identifiers)?;
    }
    tracing::info!(
        directory = %directory.display(),
        files = rendered.files.len(),
        items = captured.len(),
        not_requested = reading.not_requested.len(),
        "anonymized capture written"
    );
    Ok(())
}

/// The value of a live-contract variable: the flag of the same meaning, else the environment.
fn lookup(args: &Args, name: &str) -> Option<String> {
    let flag = match name {
        "KCC_LIVE_URL" => args.url.clone(),
        "KCC_LIVE_LOGIN" => args.login.clone(),
        "KCC_LIVE_PASSWORD_FILE" => args
            .password_file
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned()),
        "KCC_LIVE_ALLOW_SERIAL" => {
            (!args.allow_serial.is_empty()).then(|| args.allow_serial.join(","))
        }
        _ => None,
    };
    flag.or_else(|| env::var(name).ok())
}

/// Walks the command tree of a test device through its `help` completion and writes the
/// value-free tree.
///
/// # Errors
///
/// A missing live-contract variable, a router that is not a test device or whose serial is
/// not allowed, or any [`complete::CompleteError`]; the checkpoint then keeps the progress.
// NOT cancel-safe: meant as the top-level task; a cancelled run is resumed from its checkpoint.
async fn complete_tree(args: &Args) -> Result<(), Box<dyn Error>> {
    let live = Live::from_lookup(|name| lookup(args, name))?;
    complete::gate::admit(&fs::read_to_string(&live.config)?, &live.url)?;
    let (Some(checkpoint), Some(tree)) = (args.checkpoint.as_deref(), args.tree_out.as_deref())
    else {
        return Err("--checkpoint and --tree-out are required".into());
    };
    let raw = Zeroizing::new(fs::read_to_string(&live.password_file)?);
    let password = SecretString::from(raw.trim_end_matches(['\r', '\n']).to_owned());
    let router = live.url.parse::<RouterUrl>()?;
    let connection = connect_with(
        router.clone(),
        Credentials::new(live.login, password),
        connect_options(args),
    )
    .await?;
    drop(verify_serial(&connection.client, &live.allow_serial).await?);
    let info = RouterInfo::detect(&connection.session, &router).await?;
    let model = info.hw_id().unwrap_or("unknown").to_owned();
    let firmware = info
        .version
        .title
        .as_deref()
        .unwrap_or("unknown")
        .to_owned();
    let mut options = CrawlOptions::new(checkpoint, tree, &model, &firmware);
    options.max_nodes = args.max_nodes;
    options.max_depth = args.max_depth;
    let summary = complete::crawl(&connection.client, &options).await?;
    tracing::info!(
        requests = summary.requests,
        nodes = summary.nodes,
        complete = summary.complete,
        "command tree written"
    );
    Ok(())
}

/// Captures, or walks the command tree with `--complete`.
///
/// # Errors
///
/// The failure of the mode that ran.
// NOT cancel-safe: meant as the top-level task.
async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    if args.complete {
        complete_tree(&args).await
    } else {
        capture(args).await
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt().with_writer(io::stderr).init();
    let args = Args::parse();
    let result = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(Box::<dyn Error>::from)
        .and_then(|runtime| runtime.block_on(run(args)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "kcc-capture failed");
            error
                .downcast_ref::<CaptureError>()
                .map_or(ExitCode::FAILURE, |capture| {
                    ExitCode::from(capture.exit_code())
                })
        }
    }
}

#[cfg(test)]
#[path = "kcc-capture/tests.rs"]
mod tests;
