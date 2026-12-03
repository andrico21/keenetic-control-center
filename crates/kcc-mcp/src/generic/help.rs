//! `kcc_rci_help`: the router's own command completion as a read tool.

use kcc_app::{
    complete::{MAX_LINE_BYTES, Refusal, Target},
    permissions::Permission,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    KccMcp, McpFailure,
    support::{access::reply_for, validate::valid_host},
};

/// One command line to complete.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RciHelpInput {
    /// Router profile id.
    host: String,
    /// The command line typed so far, such as `show i`; empty for the first word, a
    /// trailing space for the next word. Only command words reach the router: the first
    /// word that is not a keyword the router lists, and everything after it, is ignored.
    prefix: String,
}

impl RciHelpInput {
    /// Router id retained for failure auditing.
    pub(crate) fn router(&self) -> &str {
        &self.host
    }
}

/// Lists what may follow `input.prefix` on the router: each keyword with its description,
/// the syntax hint of the position and where the answer came from.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, it only reads, and sends command words only.
pub(crate) async fn rci_help(server: &KccMcp, input: RciHelpInput) -> Result<Value, McpFailure> {
    valid_host(&input.host)?;
    if input.prefix.len() > MAX_LINE_BYTES || input.prefix.chars().any(char::is_control) {
        return Err(McpFailure::InvalidArguments);
    }
    let (identity, host) = server.authorize_host(Permission::Read, input.host)?;
    let router = server.router_ctx(&host).await?;
    let found = server
        .completer
        .complete(
            Target::new(host.as_str(), &router.client, &router.catalog),
            &input.prefix,
        )
        .await
        .map_err(|error| match error {
            Refusal::Limited => McpFailure::Conflict,
            Refusal::TooLong | Refusal::Control | _ => McpFailure::InvalidArguments,
        })?;
    Ok(reply_for(&identity, &host, found.document()))
}
