//! The caption template: the name the router's page header and title show.
//!
//! Evidence: `show system caption` answers `{template, value}` and `show rc system caption`
//! the configured `{template}` (both in the run-9 capture of a KN-1811 on 5.1.10). The
//! catalog's `system caption <template>` takes `default`, `hostname`, `hwid` or `product`;
//! that command has no `no` form, so the return to the default is the `default` template.

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::setting::{self, without};
use crate::{ChangeOp, DomainError, Result, RouterCtx, rc_nodes, read_show};

/// A caption template the catalog documents.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Template {
    /// The router's own default caption.
    Default,
    /// The host name.
    Hostname,
    /// The hardware identifier.
    Hwid,
    /// The product name.
    Product,
}

impl Template {
    /// Every template, in the order a picker lists them.
    pub const ALL: [Self; 4] = [Self::Default, Self::Hostname, Self::Hwid, Self::Product];

    /// The router's word for the template.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Hostname => "hostname",
            Self::Hwid => "hwid",
            Self::Product => "product",
        }
    }

    /// The template the router's `word` names.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|template| template.word() == word)
    }
}

/// What the router reports for its caption.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Caption {
    /// The configured template, when the router reports one.
    pub template: Option<String>,
    /// The caption the router shows now, when it reports it.
    pub value: Option<String>,
}

/// Reads the caption: `show system caption` where the catalog has it, else the configured
/// template of `show rc system caption`.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Caption> {
    if router.catalog.lookup("show system caption").is_some() {
        return read_show(&router.client, &["show", "system", "caption"]).await;
    }
    let node = rc_nodes::read(router, &[("system", json!({"caption": {}}))])
        .await?
        .pop()
        .flatten();
    let template = node
        .as_ref()
        .and_then(|system| system.pointer("/caption/template"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Ok(Caption {
        template,
        value: None,
    })
}

/// Plans setting the caption template.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line.
#[inline]
pub fn plan(router: &RouterCtx, template: Template) -> Result<ChangeOp> {
    let line = format!("system caption {}", template.word());
    setting::plan_checked(router, &line)
}

/// Plans the return of the caption to the router's default: the configured template no
/// longer reads back, whether the router keeps a `default` line or drops it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when no other template than the default is
/// configured (nothing is sent), and the read's or the catalog's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_reset(router: &RouterCtx) -> Result<ChangeOp> {
    let lines = setting::running_lines(router).await?;
    let configured = setting::starting(&lines, &["system", "caption"])
        .find(|line| {
            line.get(2)
                .is_some_and(|word| word != Template::Default.word())
        })
        .cloned()
        .ok_or(DomainError::ItemAbsent)?;
    let operation = plan(router, Template::Default)?;
    Ok(without(operation, &configured, &[]))
}
