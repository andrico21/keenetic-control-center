//! What the router holds of each application, as the page shows it.

use serde::Serialize;

/// A folder the SMB server shares.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Share {
    /// The name the share is reached by.
    pub label: String,
    /// The place on a volume it shares, `<volume>:/<path>`.
    pub mount: String,
    /// What the share is for.
    pub description: Option<String>,
}

/// The SMB server.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the server's flags are the router's own: available, running and three options"
)]
pub struct Cifs {
    /// Whether the router has the SMB server.
    pub available: bool,
    /// Whether the server runs.
    pub enabled: bool,
    /// Whether every connected volume is shared without a share of its own.
    pub automount: bool,
    /// Whether hidden files are shown as hidden.
    pub map_hidden: bool,
    /// Whether a connection is let in without checking the user's rights.
    pub permissive: bool,
    /// The shares.
    pub shares: Vec<Share>,
}

/// `WebDAV`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Webdav {
    /// Whether the router has `WebDAV`.
    pub available: bool,
    /// Whether it is served.
    pub enabled: bool,
    /// Whether a connection is let in without checking the user's rights.
    pub permissive: bool,
    /// Who may reach it, `public` or `private`.
    pub security_level: Option<String>,
}

/// The DLNA media server.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Dlna {
    /// Whether the router has the DLNA server.
    pub available: bool,
    /// Whether the server runs.
    pub enabled: bool,
    /// Its port.
    pub port: Option<u64>,
    /// The name it shows.
    pub display_name: Option<String>,
    /// The places it serves media from.
    pub directories: Vec<String>,
}

/// The torrent client.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Torrent {
    /// Whether the router has the torrent client.
    pub available: bool,
    /// Whether the client runs.
    pub enabled: bool,
    /// Where it keeps its downloads.
    pub directory: Option<String>,
    /// Its peer port.
    pub peer_port: Option<u64>,
    /// Its remote-control port.
    pub rpc_port: Option<u64>,
    /// Whether the remote control is open to the Internet.
    pub rpc_public: bool,
    /// How it yields the disk to others.
    pub io_priority: Option<String>,
}

/// The multicast-to-HTTP relay.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Udpxy {
    /// Whether the router has `udpxy`.
    pub available: bool,
    /// Whether it runs.
    pub enabled: bool,
    /// Its port.
    pub port: Option<u64>,
    /// The interface it listens on.
    pub interface: Option<String>,
}

/// A printer the router knows.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Printer {
    /// The printer's id as the router lists it.
    pub id: String,
    /// Whether the router talks back to it.
    pub bidirectional: bool,
    /// Whether the router polls it for its state.
    pub status_polling: bool,
}
