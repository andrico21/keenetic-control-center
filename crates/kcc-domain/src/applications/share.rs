//! The folders the SMB server shares: `cifs share <label> <mount> [<description>]`.
//!
//! A share is one line, so it is added and removed whole. A label is one plain word and the place
//! is written `<volume>:/<path>`. A share is listed by the label the router prints: a removal names
//! the row it found and builds its line from the row's own label.

use kcc_catalog::Risk;
use serde::Serialize;
use serde_json::json;

use super::{
    app::App,
    mount::Mount,
    plan::{at_least, require},
    state,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    ntce::line::{around, bound, invalid, name, one},
    planning,
};

/// The longest description of a share, in bytes.
pub const DESCRIPTION_BYTES: usize = 256;

/// A share to add.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the spec is named for what it adds, like the application filter's `ProfileSpec`"
)]
pub struct ShareSpec {
    /// The name the share is reached by: one plain word of at most 64 characters.
    pub label: String,
    /// The place it shares, `<volume>:/<path>`.
    pub mount: String,
    /// What it is for, at most [`DESCRIPTION_BYTES`] bytes.
    pub description: Option<String>,
}

impl ShareSpec {
    /// A share named `label` that shares `mount`.
    #[inline]
    #[must_use]
    pub const fn new(label: String, mount: String) -> Self {
        Self {
            label,
            mount,
            description: None,
        }
    }
}

/// The lines of the SMB server: `cifs ...`.
const FAMILY: &[&str] = &["cifs"];

/// A share is named by `cifs share <label>`.
const SHARE_WORDS: usize = 3;

/// Plans adding the share `spec` describes.
///
/// While the server lets connections in without checking rights (`permissive`), the new share
/// is open to the whole network at once: a management change, confirmed and run under the
/// router's recovery timer.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a router without the SMB server and for a
/// description that is too long, [`DomainError::InvalidCliToken`] for a label or place that is
/// not one safe word, [`DomainError::ItemExists`] when a share has the label (in any letter
/// case) and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only.
pub(super) async fn add(router: &RouterCtx, spec: &ShareSpec) -> Result<ChangeOp> {
    require(router, App::Cifs)?;
    let label = name(&spec.label)?;
    let mount = Mount::parse(&spec.mount)?;
    if spec
        .description
        .as_ref()
        .is_some_and(|text| text.is_empty() || text.len() > DESCRIPTION_BYTES)
    {
        return Err(invalid("description"));
    }
    let held = state::configuration(router).await?;
    if held
        .cifs
        .shares
        .iter()
        .any(|share| share.label.eq_ignore_ascii_case(label))
    {
        return Err(DomainError::ItemExists);
    }
    let line = format!("cifs share {label} {}", mount.word());
    let planned = match &spec.description {
        None => one(router, &line)?,
        Some(text) => bound(
            router,
            "cifs share",
            &json!({"label": label, "mount": mount.word(), "description": text}),
            format!("{line} {}", cli_token::quoted_text(text)?),
        )?,
    };
    let operation = if held.cifs.permissive {
        at_least(planned, Risk::Management)
    } else {
        planned
    };
    around(router, operation, FAMILY, SHARE_WORDS).await
}

/// Plans removing the share the router lists as exactly `label`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such share,
/// [`DomainError::InvalidCliToken`] when the router's label is not one plain word (kcc cannot
/// name it in a line), [`DomainError::Validation`] for a router without the SMB server and the
/// read's errors.
// NOT cancel-safe: see [`add`].
pub(super) async fn remove(router: &RouterCtx, label: &str) -> Result<ChangeOp> {
    require(router, App::Cifs)?;
    let held = state::configuration(router).await?;
    let row = planning::only(held.cifs.shares.iter().filter(|share| share.label == label))?;
    let word = cli_token::token(&row.label)?;
    let operation = one(router, &format!("no cifs share {word}"))?;
    around(router, operation, FAMILY, SHARE_WORDS).await
}
