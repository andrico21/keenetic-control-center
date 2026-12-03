//! Read-back of schedule writes in the configuration shape a 5.1.10 router answers in
//! `GET /rci/`: an object keyed by schedule name whose `action` rows hold their numbers as
//! text.

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use serde_json::{Map, Value};

use super::configured::NODE;
use crate::{ChangeOp, DomainError, Result, pointer};

/// The schedule `name` exists, with each requested description and action.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]).
pub(super) fn specs(operation: &ChangeOp, name: &str) -> Result<Vec<VerificationSpec>> {
    let path = || vec!["show".to_owned(), "rc".to_owned()];
    let entry = format!("/{NODE}/{}", pointer::escape(name));
    let mut specs = vec![VerificationSpec::presence(
        path(),
        entry.clone(),
        PresencePredicate::Present,
    )];
    for request in operation.requests.iter().skip(1) {
        let value = request.value();
        specs.push(match request.path.as_str() {
            "schedule action" if value.get("no") == Some(&Value::Bool(true)) => {
                VerificationSpec::lacking(path(), format!("{entry}/action"), action(value)?)
                    .keyed(["action", "min", "hour", "dow"].map(str::to_owned).to_vec())
            }
            "schedule description" => VerificationSpec::new(
                path(),
                format!("{entry}/description"),
                value
                    .get("description")
                    .cloned()
                    .ok_or(DomainError::InvalidResponse)?,
            ),
            "schedule action" => VerificationSpec::collection(
                path(),
                format!("{entry}/action"),
                action(value)?,
                true,
            ),
            _ => return Err(DomainError::InvalidResponse),
        });
    }
    Ok(specs)
}

/// The configured action row of a `schedule action` request: its kind, minute, hour and
/// days as the router's text.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a field is missing or not text or a
/// number.
fn action(request: &Value) -> Result<Value> {
    let mut row = Map::new();
    for key in ["action", "min", "hour", "dow"] {
        let text = match request.get(key) {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Number(number)) => number.to_string(),
            _ => return Err(DomainError::InvalidResponse),
        };
        drop(row.insert(key.to_owned(), Value::String(text)));
    }
    Ok(Value::Object(row))
}
