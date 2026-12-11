//! The `apps` commands: file sharing and media.

use clap::Subcommand;

use super::args_domains::Toggle;

/// The `apps` commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum AppsCommand {
    /// Show the SMB server and its shares, `WebDAV`, the DLNA server, the torrent client, udpxy, the
    /// printers and the users that may use file sharing.
    Show,
    /// Start or stop the service that runs an application (a management change).
    Service {
        /// The application: `cifs`, `dlna`, `torrent` or `udpxy`.
        app: String,
        /// `on` or `off`.
        state: Toggle,
    },
    /// Switch an option on or off.
    Switch {
        /// The switch: `cifs-automount`, `cifs-map-hidden`, `cifs-permissive`, `webdav-enable`,
        /// `webdav-permissive`, `printer-bidirectional` or `printer-status-polling`.
        switch: String,
        /// `on` or `off`.
        state: Toggle,
        /// The printer, as the router lists it, for a printer's switch.
        #[arg(long)]
        printer: Option<String>,
    },
    /// Set a value: `webdav-security-level`, `dlna-port`, `dlna-display-name`,
    /// `torrent-peer-port`, `torrent-rpc-port`, `torrent-directory`, `torrent-io-priority`,
    /// `udpxy-port` or `udpxy-interface`.
    Set {
        /// The setting.
        setting: String,
        /// The value; `torrent-rpc-port` takes a port and optionally the word `public`.
        value: String,
    },
    /// Return a setting to the router's default, where the router has one.
    Reset {
        /// The setting.
        setting: String,
    },
    /// The SMB server's shares.
    #[command(subcommand)]
    Share(ShareCommand),
    /// The places the DLNA server serves.
    #[command(subcommand)]
    Directory(DirectoryCommand),
}

/// The share commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum ShareCommand {
    /// Share a place.
    Add {
        /// The name the share is reached by: one plain word.
        label: String,
        /// The place on a volume, `<volume>:/<path>`.
        mount: String,
        /// What the share is for.
        #[arg(long)]
        description: Option<String>,
    },
    /// Remove a share; the router must list it.
    Remove {
        /// The share's name, as the router lists it.
        label: String,
    },
}

/// The DLNA directory commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum DirectoryCommand {
    /// Serve a place.
    Add {
        /// The place on a volume, `<volume>:/<path>`.
        place: String,
    },
    /// Stop serving a place; the router must list it.
    Remove {
        /// The place, as the router lists it.
        place: String,
    },
}
