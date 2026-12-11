//! The `show rc` nodes of the applications as the router prints them, and the leniency each
//! member needs.

use core::result::Result as CoreResult;

use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, Error as _, Unexpected},
};
use serde_json::Value;

use super::model::{Cifs, Printer, Share, Webdav};
use crate::{Result, RouterCtx, decode, lenient, lenient::keyed::or_rows};

/// A share row.
#[derive(Default, Deserialize)]
#[serde(default)]
struct ShareRow {
    /// The share's name.
    #[serde(deserialize_with = "lenient::text")]
    label: String,
    /// The place it shares.
    #[serde(deserialize_with = "lenient::text")]
    mount: String,
    /// What it is for.
    #[serde(deserialize_with = "lenient::opt_text")]
    description: Option<String>,
}

/// `show rc cifs`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct CifsNode {
    /// Every volume is shared.
    #[serde(deserialize_with = "lenient::boolean")]
    automount: bool,
    /// Hidden files are shown as hidden.
    #[serde(rename = "map-hidden", deserialize_with = "lenient::boolean")]
    map_hidden: bool,
    /// Rights are not checked.
    #[serde(deserialize_with = "lenient::boolean")]
    permissive: bool,
    /// The shares.
    share: Value,
}

/// `show rc ip http webdav`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct WebdavNode {
    /// `WebDAV` is served.
    #[serde(deserialize_with = "lenient::boolean")]
    enable: bool,
    /// Rights are not checked.
    #[serde(deserialize_with = "lenient::boolean")]
    permissive: bool,
    /// Who may reach it.
    #[serde(rename = "security-level", deserialize_with = "level")]
    security_level: Option<String>,
}

/// A security level as the router prints it: the object `{<level>: true}` of a KN-1811 on 5.1.10, or
/// the level as text.
///
/// # Errors
///
/// Returns a value-free `invalid_type` for any other value.
fn level<'de, D>(deserializer: D) -> CoreResult<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    match Value::deserialize(deserializer)? {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text)),
        Value::Object(members) => Ok(members
            .into_iter()
            .find_map(|(word, on)| (on == Value::Bool(true)).then_some(word))),
        Value::Bool(_) | Value::Number(_) | Value::Array(_) => Err(D::Error::invalid_type(
            Unexpected::Other("a value that is no security level"),
            &"a security level",
        )),
    }
}

/// A configured printer.
#[derive(Default, Deserialize)]
#[serde(default)]
struct PrinterRow {
    /// Its id.
    #[serde(deserialize_with = "lenient::text")]
    id: String,
    /// The router talks back to it.
    #[serde(deserialize_with = "lenient::boolean")]
    bidirectional: bool,
    /// The router polls it.
    #[serde(rename = "status-polling", deserialize_with = "lenient::boolean")]
    status_polling: bool,
}

/// A printer the router lists.
#[derive(Default, Deserialize)]
#[serde(default)]
struct ListedPrinter {
    /// Its id.
    #[serde(deserialize_with = "lenient::opt_text")]
    id: Option<String>,
    /// Its name, which is the id where the router gives no other.
    #[serde(deserialize_with = "lenient::opt_text")]
    name: Option<String>,
}

/// The node `found` decoded as `T`; an absent or `null` node is the default.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn node<T>(router: &RouterCtx, resource: &str, found: Option<&Value>) -> Result<T>
where
    T: Default + DeserializeOwned,
{
    found.filter(|value| !value.is_null()).map_or_else(
        || Ok(T::default()),
        |value| decode::value(router.client.log_id(), resource, value),
    )
}

/// The rows `value` holds, decoded as `T`, none when it is absent.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn rows<T>(
    router: &RouterCtx,
    resource: &str,
    value: &Value,
    key: &str,
) -> Result<Vec<T>>
where
    T: DeserializeOwned,
{
    if value.is_null() {
        return Ok(Vec::new());
    }
    decode::value(router.client.log_id(), resource, &or_rows(value, key))
}

/// The SMB server the node `found` of `show rc cifs` holds.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn cifs(router: &RouterCtx, found: Option<&Value>) -> Result<Cifs> {
    let node: CifsNode = node(router, "show rc cifs", found)?;
    let shares: Vec<ShareRow> = rows(router, "show rc cifs share", &node.share, "label")?;
    Ok(Cifs {
        automount: node.automount,
        map_hidden: node.map_hidden,
        permissive: node.permissive,
        shares: shares
            .into_iter()
            .map(|row| Share {
                label: row.label,
                mount: row.mount,
                description: row.description,
            })
            .collect(),
        ..Cifs::default()
    })
}

/// `WebDAV` as the node `found` of `show rc ip http webdav` holds it.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn webdav(router: &RouterCtx, found: Option<&Value>) -> Result<Webdav> {
    let node: WebdavNode = node(router, "show rc ip http webdav", found)?;
    Ok(Webdav {
        enabled: node.enable,
        permissive: node.permissive,
        security_level: node.security_level,
        ..Webdav::default()
    })
}

/// The printers the node `found` of `show rc printer` holds.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn printers(router: &RouterCtx, found: Option<&Value>) -> Result<Vec<Printer>> {
    let Some(node) = found else {
        return Ok(Vec::new());
    };
    let rows: Vec<PrinterRow> = rows(router, "show rc printer", node, "id")?;
    Ok(rows
        .into_iter()
        .map(|row| Printer {
            id: row.id,
            bidirectional: row.bidirectional,
            status_polling: row.status_polling,
        })
        .collect())
}

/// The ids of the printers `show printers` lists, in the shapes a router may print them.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn listed_printers(router: &RouterCtx, listed: &Value) -> Result<Vec<String>> {
    let shown: Vec<ListedPrinter> = rows(router, "show printers", &lenient::listed(listed), "id")?;
    Ok(shown
        .into_iter()
        .filter_map(|printer| printer.id.or(printer.name))
        .collect())
}
