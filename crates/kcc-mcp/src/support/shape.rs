//! Result shaping: secret redaction, client pseudonyms, projection, and the byte budget.

use kcc_app::audit::receipt::AuditReceipt;
use kcc_config::mask::{is_secret_member, mask_json};
use serde_json::Value;

use super::{call::shows_keys, scrub::pseudonymize, truncate::Shaping};
use crate::{KccMcp, McpFailure, support::validate::valid_host};

/// Non-secret context retained from parsed tool input for failure auditing.
#[derive(Clone, Copy)]
pub(crate) struct FailureContext<'call> {
    /// The protocol tool name.
    tool: &'static str,
    /// Whether the tool never changes router state.
    read_only: bool,
    /// The router the call named, when it named one.
    router: Option<&'call str>,
    /// The projection members the call requested.
    fields: &'call [String],
    /// The pagination offset the call requested.
    cursor: Option<usize>,
}

impl<'call> FailureContext<'call> {
    /// Describes one tool call before its result is known.
    pub(crate) fn new(tool: &'static str, read_only: bool, router: Option<&'call str>) -> Self {
        Self {
            tool,
            read_only,
            router: router.filter(|value| valid_host(value).is_ok()),
            fields: &[],
            cursor: None,
        }
    }

    /// The same call, projecting its list items to `fields` and paging from `cursor`.
    pub(crate) const fn with_input(self, fields: &'call [String], cursor: Option<usize>) -> Self {
        Self {
            fields,
            cursor,
            ..self
        }
    }

    /// How this call's result is shaped, answering `request_id`.
    pub(super) const fn shaping(&self, request_id: Option<&'call str>) -> Shaping<'call> {
        Shaping::new(request_id).with_input(self.fields, self.cursor)
    }

    /// Tool registry name used as the audit action suffix.
    pub(super) const fn tool(&self) -> &'static str {
        self.tool
    }

    /// Whether router and internal failures are non-changing reads.
    pub(super) const fn read_only(&self) -> bool {
        self.read_only
    }

    /// Router id retained from the parsed input, when present.
    pub(super) const fn router(&self) -> Option<&str> {
        self.router
    }
}

/// Hard ceiling on any configured result budget.
const MAX_RESULT_BYTES_HARD: usize = 8 * 1024 * 1024;

/// `result` with `"audit_pending": true` while the change's audit entry is still queued
/// behind another process's append lock; it is written once the lock is free.
pub(crate) fn noting(mut result: Value, audit: &AuditReceipt) -> Value {
    if audit.is_pending()
        && let Value::Object(object) = &mut result
    {
        drop(object.insert("audit_pending".to_owned(), Value::Bool(true)));
    }
    result
}

/// The members that hold a WireGuard key value in the result of a read for a caller holding
/// `RevealSecrets`.
const KEY_MEMBERS: [&str; 2] = ["private-key", "preshared-key"];

/// [`mask_json`] with the marker `<redacted>`, leaving a string under a [`KEY_MEMBERS`] name.
///
/// The call this is made for returns the key values of a read that asked for them; every
/// other secret-named member is masked as always.
fn mask_but_keys(value: &mut Value) {
    mask_keys_below(value, "");
}

/// [`mask_but_keys`] of the members of `value`, an object called `parent`.
fn mask_keys_below(value: &mut Value, parent: &str) {
    match value {
        Value::Object(object) => {
            for (name, member) in object.iter_mut() {
                if KEY_MEMBERS.contains(&name.as_str()) && member.is_string() {
                    continue;
                }
                if is_secret_member(parent, name, member) {
                    *member = Value::String("<redacted>".to_owned());
                } else {
                    mask_keys_below(member, name);
                }
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| mask_keys_below(item, parent)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Redacts, pseudonymizes, projects, and budgets one result value.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
pub(crate) fn shape(
    server: &KccMcp,
    mut value: Value,
    shaping: Shaping<'_>,
) -> Result<String, McpFailure> {
    if shows_keys() {
        mask_but_keys(&mut value);
    } else {
        mask_json(&mut value, "<redacted>");
    }
    if server.privacy.redact_clients_in_mcp {
        pseudonymize(&mut value);
    }
    shaping.project(&mut value);
    let encoded = serde_json::to_string(&value).map_err(|error| {
        tracing::error!(error = ?error, "MCP result serialization failed");
        McpFailure::Internal
    })?;
    let cap = usize::try_from(server.call_gates().max_result_bytes())
        .unwrap_or(usize::MAX)
        .min(MAX_RESULT_BYTES_HARD);
    if encoded.len() <= cap {
        return Ok(encoded);
    }
    shaping.cut(&value, encoded.len(), cap)
}

#[cfg(test)]
#[expect(clippy::missing_panics_doc, reason = "test code fails by panicking")]
mod tests {
    use serde_json::json;

    use super::{FailureContext, mask_but_keys};

    /// Failure audit context must discard malformed router identifiers.
    #[test]
    fn failure_context_retains_only_valid_router_identifiers() {
        let oversized = "a".repeat(300);
        for (router, expected) in [
            (oversized.as_str(), None),
            ("../etc", None),
            ("Bad Host", None),
            ("lab-1", Some("lab-1")),
        ] {
            let context = FailureContext::new("kcc_rci_execute", false, Some(router));
            assert_eq!(context.router(), expected);
        }
    }

    /// The masking of a call that returns WireGuard keys keeps a string under `private-key`
    /// and `preshared-key` and masks every other secret-named member, at any depth.
    #[test]
    fn mask_but_keys_keeps_only_the_two_key_members() {
        let mut value = json!({
            "psk": "x",
            "private-key": "y",
            "n": {"preshared-key": "z", "token": "t"}
        });
        mask_but_keys(&mut value);
        assert_eq!(
            value,
            json!({
                "psk": "<redacted>",
                "private-key": "y",
                "n": {"preshared-key": "z", "token": "<redacted>"}
            })
        );
    }
}
