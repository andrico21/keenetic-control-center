//! The read-back of a file manager change: a directory listing.

use kcc_rci::{RciBody, RciClient, RciError, RciPath};
use serde_json::{Value, json};

use super::{VerificationSpec, WorkflowError};

/// The listing a spec of the path `["ls", <directory>]` reads; `None` for any other spec.
///
/// `ls` is a file manager command and not a `show` read, so the directory travels in the
/// request body.
///
/// # Errors
/// [`WorkflowError`] when the read fails or does not answer JSON.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only reads router state.
pub(super) async fn read(
    client: &RciClient,
    spec: &VerificationSpec,
) -> Result<Option<Value>, WorkflowError> {
    let [command, directory] = spec.path.as_slice() else {
        return Ok(None);
    };
    if command != "ls" {
        return Ok(None);
    }
    let path = RciPath::from_segments(["ls"]).map_err(|_error| RciError::Validation)?;
    let RciBody::Json(response) = client.post(&path, &json!({"directory": directory})).await?
    else {
        return Err(WorkflowError::VerificationFailed {
            field: spec.field.clone(),
        });
    };
    Ok(Some(response.value))
}
