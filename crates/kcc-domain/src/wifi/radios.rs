//! Radios of `show interface` with the country code of the router's configuration.
//!
//! A 5.1.10 router keeps a radio's country code only in `show rc interface`, as
//! `WifiMaster<N>.country-code.code`.

use alloc::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use super::Radio;
use crate::{Result, RouterCtx, decode, lenient, rc_nodes, read_show};

/// One interface of the `interface` configuration node, as far as radios need it.
#[derive(Deserialize)]
struct Configured {
    /// Interface name: the node's key.
    name: String,
    /// The configured country code.
    #[serde(default, rename = "country-code")]
    country: Option<Country>,
}

/// A configured `country-code`.
#[derive(Deserialize)]
struct Country {
    /// The code.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    code: Option<String>,
}

/// Reads the `interface` node of the router's configuration (`show rc interface`).
///
/// One read serves every view that needs it; `None` when the router has no such node.
///
/// # Errors
///
/// Returns [`crate::DomainError::Rci`] when the router does not answer it.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
pub async fn read_configuration(router: &RouterCtx) -> Result<Option<Value>> {
    let mut nodes = rc_nodes::read(router, &[("interface", json!({}))]).await?;
    Ok(nodes.pop().flatten())
}

/// Reads the radios of `show interface`, each with its country code from `configuration`.
///
/// `configuration` is the node [`read_configuration`] returned. A radio it gives no code
/// keeps the `country-code` that older firmware reports in `show interface`.
///
/// # Errors
///
/// Returns an error when the router request fails or a reply does not decode, the
/// configuration's country codes included ([`crate::DomainError::Rci`],
/// [`crate::DomainError::UnreadableAnswer`], [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_with(
    router: &RouterCtx,
    configuration: Option<&Value>,
) -> Result<BTreeMap<String, Radio>> {
    let mut codes = country_codes(router.client.log_id(), configuration)?;
    let values: BTreeMap<String, Value> = read_show(&router.client, &["show", "interface"]).await?;
    Ok(values
        .into_iter()
        .filter_map(|(name, value)| {
            let mut radio = serde_json::from_value::<Radio>(value).ok()?;
            if let Some(code) = codes.remove(&name) {
                radio.country_code = Some(code);
            }
            (radio.kind.as_deref() == Some("WifiMaster")).then_some((name, radio))
        })
        .collect())
}

/// The configured country code of each interface of `configuration`.
///
/// Decoded by row, so an error names `$[index]`, never an interface or a value.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] when the node does not decode.
fn country_codes(router: &str, configuration: Option<&Value>) -> Result<BTreeMap<String, String>> {
    let Some(node) = configuration else {
        return Ok(BTreeMap::new());
    };
    let rows: Vec<Configured> = decode::value(
        router,
        "show rc interface",
        &lenient::keyed_rows(node, "name"),
    )?;
    Ok(rows
        .into_iter()
        .filter_map(|row| Some((row.name, row.country?.code?)))
        .collect())
}
