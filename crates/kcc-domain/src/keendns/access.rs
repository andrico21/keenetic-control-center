//! The remote-access table: the web applications of the home network published under the
//! KeenDNS name (`ip http proxy <name>`), each with its remote-access mode.
//!
//! Captured on KN-1811 5.1.10 (`show rc ip http proxy`): a map keyed by entry name of
//! `{auth, domain.ndns, security-level.public, ssl.redirect, upstream.{proto, upstream,
//! port}}`, every flag a boolean and the port text. The router's UI offers three modes of
//! remote access: none (`security-level private`), unrestricted (`security-level public`)
//! and password protected (`security-level public` with `auth`). Shown to the Internet, an
//! entry is a management change; a removal needs the same permission as the add.

use kcc_app::{
    permissions::Permission,
    workflow::{CliCommand as ValidatedCli, PresencePredicate, VerificationSpec},
};
use kcc_catalog::{RawAuthorization, Risk};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, decode, lenient, planning::validate,
    rc_nodes,
};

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

    /// The mode a stable word names.
    #[inline]
    #[must_use]
    pub fn from_name(word: &str) -> Option<Self> {
        [Self::None, Self::Unrestricted, Self::PasswordProtected]
            .into_iter()
            .find(|mode| mode.name() == word)
    }

    /// The `security-level` keyword and whether `auth` is set, for this mode.
    const fn lines(self) -> (&'static str, bool) {
        match self {
            Self::None => ("private", false),
            Self::Unrestricted => ("public", false),
            Self::PasswordProtected => ("public", true),
        }
    }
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

/// A `security-level` or `ssl` node: one flag.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Flags {
    /// `security-level public`.
    #[serde(deserialize_with = "lenient::boolean")]
    public: bool,
    /// `domain ndns`.
    #[serde(deserialize_with = "lenient::boolean")]
    ndns: bool,
    /// `ssl redirect`.
    #[serde(deserialize_with = "lenient::boolean")]
    redirect: bool,
}

/// One entry of the router's `ip.http.proxy` map.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Raw {
    /// The entry's name.
    #[serde(deserialize_with = "lenient::opt_text")]
    name: Option<String>,
    /// `auth`.
    #[serde(deserialize_with = "lenient::boolean")]
    auth: bool,
    /// `security-level`.
    #[serde(rename = "security-level")]
    security_level: Flags,
    /// `domain`.
    domain: Flags,
    /// `ssl`.
    ssl: Flags,
    /// `upstream`.
    upstream: Option<Upstream>,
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
    let nodes = rc_nodes::read(router, &[("ip", json!({"http": {"proxy": {}}}))]).await?;
    let proxies = nodes
        .into_iter()
        .next()
        .flatten()
        .and_then(|ip| ip.pointer("/http/proxy").cloned())
        .unwrap_or_else(|| json!({}));
    let rows: Vec<Raw> = decode::value(
        router.client.log_id(),
        "show rc ip http proxy",
        &lenient::keyed_rows(&proxies, "name"),
    )?;
    Ok(rows
        .into_iter()
        .filter_map(|raw| {
            Some(ProxyEntry {
                mode: match (raw.security_level.public, raw.auth) {
                    (false, _) => AccessMode::None,
                    (true, false) => AccessMode::Unrestricted,
                    (true, true) => AccessMode::PasswordProtected,
                },
                name: raw.name?,
                ndns_domain: raw.domain.ndns,
                ssl_redirect: raw.ssl.redirect,
                upstream: raw.upstream,
            })
        })
        .collect())
}

/// Requires the router to list the entry `name`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when it does not, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn require_entry(router: &RouterCtx, name: &str) -> Result<()> {
    if read_access(router)
        .await?
        .iter()
        .any(|entry| entry.name == name)
    {
        Ok(())
    } else {
        Err(DomainError::ItemAbsent)
    }
}

/// Plans the remote-access mode of the published entry `name`: its `security-level` and its
/// `auth` line, each read back as the exact line under that entry's own name.
///
/// The entry must be listed first, because a line for an unlisted name would publish a new
/// one. A mode that opens the entry to the Internet is a management change; closing it is
/// too, as every change of what the Internet reaches is.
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
    cli_token::validate(name)?;
    require_entry(router, name).await?;
    let (level, authenticated) = mode.lines();
    let context = validate(router, "ip http proxy", &json!({"name": name}))?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        Risk::Management,
        Permission::Write,
        false,
    );
    operation.push(ValidatedCli::new(format!("ip http proxy {name}"), context)?);
    let mut verify = Vec::new();
    for (line, present) in [
        (format!("ip http proxy {name} security-level {level}"), true),
        (
            format!(
                "{}ip http proxy {name} auth",
                if authenticated { "" } else { "no " }
            ),
            authenticated,
        ),
    ] {
        let positive = line.strip_prefix("no ").unwrap_or(&line);
        let validated = router
            .catalog
            .validate_cli(&line, RawAuthorization::default())
            .map_err(|issues| DomainError::Validation { issues })?;
        verify.push(line_check(positive, present));
        operation.push(ValidatedCli::new(line, validated)?);
    }
    operation.verify = verify;
    Ok(operation)
}

/// Plans removing the published entry `name` (`no ip http proxy <name>`): the entry must be
/// listed, and the read-back is the entry's own path being absent.
///
/// # Errors
///
/// Returns the refusals of [`super::plan_proxy`], [`DomainError::ItemAbsent`] when the
/// router lists no such entry, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_entry_removal(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    cli_token::validate(name)?;
    require_entry(router, name).await?;
    super::plan_proxy(router, name, false)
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
