//! Reading the published entries with the two settings that make each one's mode.

use serde::Deserialize;
use serde_json::json;

use super::{AccessMode, Listed, ProxyEntry, Upstream, Wire};
use crate::{Result, RouterCtx, decode, lenient, rc_nodes};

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

/// Reads the published entries with the two settings that make each one's mode.
///
/// # Errors
///
/// As [`super::read_access`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn entries(router: &RouterCtx) -> Result<Vec<Listed>> {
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
            let wire = Wire {
                public: raw.security_level.public,
                auth: raw.auth,
            };
            Some(Listed {
                wire,
                entry: ProxyEntry {
                    mode: match (wire.public, wire.auth) {
                        (false, _) => AccessMode::None,
                        (true, false) => AccessMode::Unrestricted,
                        (true, true) => AccessMode::PasswordProtected,
                    },
                    name: raw.name?,
                    ndns_domain: raw.domain.ndns,
                    ssl_redirect: raw.ssl.redirect,
                    upstream: raw.upstream,
                },
            })
        })
        .collect())
}
