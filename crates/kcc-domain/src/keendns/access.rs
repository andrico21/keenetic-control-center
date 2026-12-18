//! The remote-access table: the web applications of the home network published under the
//! KeenDNS name (`ip http proxy <name>`), each with its remote-access mode.
//!
//! Captured on KN-1811 5.1.10 (`show rc ip http proxy`): a map keyed by entry name of
//! `{auth, domain.ndns, security-level.public, ssl.redirect, upstream.{proto, upstream,
//! port}}`, every flag a boolean and the port text. The router's UI offers three modes of
//! remote access: none (`security-level private`), unrestricted (`security-level public`)
//! and password protected (`security-level public` with `auth`). Shown to the Internet, an
//! entry is a management change; a removal needs the same permission as the add.

use kcc_app::workflow::{CliCommand as ValidatedCli, PresencePredicate, VerificationSpec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{ChangeOp, DomainError, Result, RouterCtx, cli_token, lenient, planning::validate};

pub mod apply;
pub mod entry;
pub mod options;
mod plan;
mod read;
mod undo;
mod valid;

/// Who may reach a published web application from the Internet.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub enum AccessMode {
    /// Nobody from the Internet.
    None,
    /// Anybody.
    Unrestricted,
    /// Anybody who signs in with a router account.
    #[serde(rename = "password")]
    PasswordProtected,
}

impl AccessMode {
    /// The stable word of the mode on the CLI and in tool arguments.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Unrestricted => "unrestricted",
            Self::PasswordProtected => "password",
        }
    }

    /// The mode a stable word names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_name(word: &str) -> Option<Self> {
        [Self::None, Self::Unrestricted, Self::PasswordProtected]
            .into_iter()
            .find(|mode| mode.name().eq_ignore_ascii_case(word))
    }

    /// The two settings that make an entry have this mode.
    const fn wire(self) -> Wire {
        match self {
            Self::None => Wire {
                public: false,
                auth: false,
            },
            Self::Unrestricted => Wire {
                public: true,
                auth: false,
            },
            Self::PasswordProtected => Wire {
                public: true,
                auth: true,
            },
        }
    }
}

/// The two settings of an entry as the router keeps them: `security-level public` and
/// `auth`. A private entry keeps whatever `auth` it had, so the pair says more than the mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Wire {
    /// `security-level public`.
    public: bool,
    /// `auth`.
    auth: bool,
}

/// A published entry with the two settings that make its mode.
struct Listed {
    /// The entry.
    entry: ProxyEntry,
    /// Its settings.
    wire: Wire,
}

/// The host and port a published entry forwards to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Upstream {
    /// `http`, `https` or `connect`.
    #[serde(alias = "proto", deserialize_with = "lenient::opt_text")]
    pub protocol: Option<String>,
    /// The LAN host: an address, a MAC address or a host name.
    #[serde(alias = "upstream", deserialize_with = "lenient::opt_text")]
    pub host: Option<String>,
    /// The TCP port, as the router reports it.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub port: Option<String>,
}

/// One published web application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ProxyEntry {
    /// The entry's name: the label of its address under the KeenDNS name.
    pub name: String,
    /// Who may reach it from the Internet.
    pub mode: AccessMode,
    /// Whether it is published under the booked KeenDNS domain.
    pub ndns_domain: bool,
    /// Whether HTTP is redirected to HTTPS.
    pub ssl_redirect: bool,
    /// Where it forwards to, when the router reports it.
    pub upstream: Option<Upstream>,
}

/// Reads the published web applications; a router without any has none.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the read is named after the access table it returns, like the reads of the other domain modules"
)]
pub async fn read_access(router: &RouterCtx) -> Result<Vec<ProxyEntry>> {
    Ok(read::entries(router)
        .await?
        .into_iter()
        .map(|listed| listed.entry)
        .collect())
}

/// Plans the remote-access mode of the published entry `name`: its `security-level` and its
/// `auth` line, each read back as the exact line under that entry's own name.
///
/// The other entries' own lines are read back as they were.
///
/// The entry must be listed first, because a line for an unlisted name would publish a new
/// one. A mode that opens the entry to the Internet is a management change; closing it is
/// too, as every change of what the Internet reaches is.
///
/// The plan lists both lines, protecting one first, for a caller that reads it. Sending them
/// as one batch is not safe: a refused line does not stop the one after it. [`apply::apply_access`]
/// sends them as two changes.
///
/// # Errors
///
/// Returns an error when the name is not one safe CLI word
/// ([`DomainError::InvalidCliToken`]), when the router lists no such entry
/// ([`DomainError::ItemAbsent`]), when the catalog refuses a line
/// ([`DomainError::Validation`]) and when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the planner is named after the access mode it sets, like the planners of the other domain modules"
)]
pub async fn plan_access(router: &RouterCtx, name: &str, mode: AccessMode) -> Result<ChangeOp> {
    Ok(plan::AccessPlan::read(router, name, mode).await?.operation)
}

/// Plans removing the published entry `name` (`no ip http proxy <name>`): the entry must be
/// listed, the read-back is the entry's own path being absent, and the other entries must
/// keep their own lines.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a name that is not one plain token,
/// [`DomainError::ItemAbsent`] when the router lists no such entry, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_entry_removal(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    cli_token::validate(name)?;
    let entries = read::entries(router).await?;
    if !entries.iter().any(|listed| listed.entry.name == name) {
        return Err(DomainError::ItemAbsent);
    }
    removal(router, name, &entries)
}

/// The removal of the entry `name`: its line, the entry's own path being absent, and the
/// other `entries` keeping their lines. Listing the entry is the caller's to settle.
///
/// # Errors
///
/// As [`plan_entry_removal`], without the listing.
fn removal(router: &RouterCtx, name: &str, entries: &[Listed]) -> Result<ChangeOp> {
    let planned = super::plan_proxy_removal(router, name)?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        super::verification::specs(&planned)?,
        planned.risk,
        planned.permission,
        false,
    );
    let validated = validate(router, "ip http proxy", &json!({"name": name, "no": true}))?;
    operation.push(ValidatedCli::new(
        format!("no ip http proxy {name}"),
        validated,
    )?);
    operation
        .verify
        .extend(plan::neighbour_checks(entries, name));
    Ok(operation)
}

/// The read-back that the running configuration holds (`present`) or lacks the words of
/// `line`.
fn line_check(line: &str, present: bool) -> VerificationSpec {
    let mut spec = VerificationSpec::presence(
        Vec::new(),
        "ip http proxy".to_owned(),
        if present {
            PresencePredicate::ConfigCommand
        } else {
            PresencePredicate::ConfigCommandAbsent
        },
    );
    spec.expected = Value::Array(line.split(' ').map(|word| json!(word)).collect());
    spec
}
