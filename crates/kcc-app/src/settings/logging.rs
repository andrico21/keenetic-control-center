//! `[observability]`: the kit's logging section and kcc's own switch for log masking.

use rmcp_server_kit::config::ObservabilityConfig;
use serde::{Deserialize, Deserializer, de::Error as _};
use serde_json::{Map, Value};

use super::{ConfigError, invalid};

/// The key that makes log lines show typed values, passwords included.
pub const REVEAL_KEY: &str = "reveal_secrets_in_logs";

/// `[observability]`: the kit's keys and `reveal_secrets_in_logs`.
///
/// kcc writes its log lines through a masking writer and never hands logging to the kit, so
/// the kit's request audit file (`audit_log_path`) is refused: its lines would bypass the
/// writer.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Observability {
    /// The kit's logging and metrics keys.
    pub kit: ObservabilityConfig,
    /// Whether log lines show typed values, passwords included, instead of `<redacted>`.
    pub reveal_secrets_in_logs: bool,
}

impl Observability {
    /// Checks what serde cannot: the kit's request audit file is not supported.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] naming `observability.audit_log_path`.
    #[inline]
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.kit.audit_log_path.is_some() {
            return Err(invalid(
                "observability.audit_log_path",
                "not supported: kcc masks secrets in every log line it writes, and the kit's request audit file cannot pass that writer; kcc's own audit log is [audit]",
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Observability {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut members = Map::<String, Value>::deserialize(deserializer)?;
        let reveal_secrets_in_logs = members
            .remove(REVEAL_KEY)
            .map(bool::deserialize)
            .transpose()
            .map_err(D::Error::custom)?
            .unwrap_or_default();
        let kit = ObservabilityConfig::deserialize(Value::Object(members))
            .map_err(|error| D::Error::custom(naming_own_key(error.to_string())))?;
        Ok(Self {
            kit,
            reveal_secrets_in_logs,
        })
    }
}

/// The kit's rejection `message`, with kcc's own key added to the keys it lists as accepted.
fn naming_own_key(message: String) -> String {
    if message.starts_with("unknown field ") && message.contains(", expected one of ") {
        format!("{message}, `{REVEAL_KEY}`")
    } else {
        message
    }
}
