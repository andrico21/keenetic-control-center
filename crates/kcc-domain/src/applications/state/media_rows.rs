//! The `show rc` nodes of the media applications (DLNA, torrent, `udpxy`) as the router prints
//! them, and the leniency each member needs.

use core::result::Result as CoreResult;

use serde::{
    Deserialize, Deserializer,
    de::{Error as _, Unexpected},
};
use serde_json::{Value, json};

use super::{
    model::{Dlna, Torrent, Udpxy},
    rows::{node, rows},
};
use crate::{Result, RouterCtx, lenient};

/// One served directory.
#[derive(Default, Deserialize)]
#[serde(default)]
struct DirectoryRow {
    /// Its place.
    #[serde(alias = "path", deserialize_with = "lenient::text")]
    directory: String,
}

/// `show rc dlna`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct DlnaNode {
    /// The port.
    #[serde(deserialize_with = "lenient::opt_number")]
    port: Option<u64>,
    /// The name it shows.
    #[serde(rename = "display-name", deserialize_with = "lenient::opt_text")]
    display_name: Option<String>,
    /// The served places.
    directory: Value,
}

/// The remote-control port of the torrent client.
#[derive(Default)]
struct RpcPort {
    /// The port.
    port: Option<u64>,
    /// Whether it is open to the Internet.
    public: bool,
}

/// `rpc-port` as a number, a text, or an object holding `port` and `public`.
///
/// # Errors
///
/// Returns a value-free `invalid_type` for any other value.
fn rpc_port<'de, D>(deserializer: D) -> CoreResult<RpcPort, D::Error>
where
    D: Deserializer<'de>,
{
    let refused =
        || D::Error::invalid_type(Unexpected::Other("a value that is no port"), &"a port");
    let number = |value: &Value| match value {
        Value::Number(found) => found.as_u64(),
        Value::String(text) => text.parse().ok(),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    };
    match Value::deserialize(deserializer)? {
        Value::Null => Ok(RpcPort::default()),
        Value::Object(members) => Ok(RpcPort {
            port: Some(members.get("port").and_then(number).ok_or_else(refused)?),
            public: members
                .get("public")
                .is_some_and(|flag| flag.as_bool() == Some(true)),
        }),
        single @ (Value::Number(_) | Value::String(_)) => Ok(RpcPort {
            port: Some(number(&single).ok_or_else(refused)?),
            public: false,
        }),
        Value::Bool(_) | Value::Array(_) => Err(refused()),
    }
}

/// `show rc torrent`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct TorrentNode {
    /// Where downloads are kept.
    #[serde(deserialize_with = "lenient::opt_text")]
    directory: Option<String>,
    /// The peer port.
    #[serde(rename = "peer-port", deserialize_with = "lenient::opt_number")]
    peer_port: Option<u64>,
    /// The remote-control port.
    #[serde(rename = "rpc-port", deserialize_with = "rpc_port")]
    rpc_port: RpcPort,
    /// How the disk is yielded.
    #[serde(rename = "io-priority", deserialize_with = "lenient::opt_text")]
    io_priority: Option<String>,
}

/// `show rc udpxy`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct UdpxyNode {
    /// The port.
    #[serde(deserialize_with = "lenient::opt_number")]
    port: Option<u64>,
    /// The interface it listens on.
    #[serde(deserialize_with = "lenient::opt_text")]
    interface: Option<String>,
}

/// A list of places printed as texts becomes rows that hold them.
fn directory_rows(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| match item {
                    Value::String(path) => json!({"directory": path}),
                    Value::Null
                    | Value::Bool(_)
                    | Value::Number(_)
                    | Value::Array(_)
                    | Value::Object(_) => item.clone(),
                })
                .collect(),
        ),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Object(_) => {
            value.clone()
        }
    }
}

/// The DLNA server the node `found` of `show rc dlna` holds.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn dlna(router: &RouterCtx, found: Option<&Value>) -> Result<Dlna> {
    let node: DlnaNode = node(router, "show rc dlna", found)?;
    let places: Vec<DirectoryRow> = rows(
        router,
        "show rc dlna directory",
        &directory_rows(&node.directory),
        "directory",
    )?;
    Ok(Dlna {
        port: node.port,
        display_name: node.display_name,
        directories: places.into_iter().map(|row| row.directory).collect(),
        ..Dlna::default()
    })
}

/// The torrent client the node `found` of `show rc torrent` holds.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn torrent(router: &RouterCtx, found: Option<&Value>) -> Result<Torrent> {
    let node: TorrentNode = node(router, "show rc torrent", found)?;
    Ok(Torrent {
        directory: node.directory,
        peer_port: node.peer_port,
        rpc_port: node.rpc_port.port,
        rpc_public: node.rpc_port.public,
        io_priority: node.io_priority,
        ..Torrent::default()
    })
}

/// `udpxy` as the node `found` of `show rc udpxy` holds it.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn udpxy(router: &RouterCtx, found: Option<&Value>) -> Result<Udpxy> {
    let node: UdpxyNode = node(router, "show rc udpxy", found)?;
    Ok(Udpxy {
        port: node.port,
        interface: node.interface,
        ..Udpxy::default()
    })
}
