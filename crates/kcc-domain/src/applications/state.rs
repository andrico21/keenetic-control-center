//! What the router holds of the applications: read from the `show rc` nodes of each, the
//! `service` node for which ones run, and the router's users for who may use file sharing.
//!
//! Captured on a KN-1811 5.1.10: `show rc cifs` is `{cifs: {automount, permissive}}` with a flag
//! present only while it is on, `show rc printer` is `{printer: {}}` while no printer is
//! configured and `show printers` is `{}`. Assumed, by the catalog's argument names (the router
//! keeps no share, directory or other setting) and by the captured `show rc ip http proxy`, whose
//! `security-level` is the object `{<level>: true}` (no `show rc ip http webdav` was captured):
//! `WebDAV`'s `security-level` the same, `cifs.share` as a map keyed by label of `{mount, description}`,
//! `WebDAV`'s `enable` and `permissive` flags, `dlna` as `{port, display-name, directory}`,
//! `torrent` as `{directory, peer-port, rpc-port, io-priority}`, `udpxy` as `{port, interface}`
//! and `printer` as a map keyed by id. A list may also be a list of rows or one row, a level
//! also text; any other shape fails the read with its path, never a value.

mod decode;
mod media_rows;
pub mod model;
mod rows;

use serde::Serialize;
use serde_json::{Value, json};

use self::model::{Cifs, Dlna, Printer, Torrent, Udpxy, Webdav};
use super::{app::App, setting::Setting, switch::Switch};
use crate::{DomainError, Result, RouterCtx, rc_nodes, read_show, router_users};

/// The most shares, directories, printers and users a read for display returns: a router with
/// thousands of them never stalls a page or an answer. A planner reads them all.
pub const MAX_ROWS: usize = 200;

/// Everything the page of the applications shows.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Applications {
    /// The SMB server.
    pub cifs: Cifs,
    /// `WebDAV`.
    pub webdav: Webdav,
    /// The DLNA server.
    pub dlna: Dlna,
    /// The torrent client.
    pub torrent: Torrent,
    /// `udpxy`.
    pub udpxy: Udpxy,
    /// Whether the router has printers.
    pub printers_available: bool,
    /// The printers.
    pub printers: Vec<Printer>,
    /// The names of the router users that may use file sharing (the `cifs` tag); their
    /// passwords are never read.
    pub smb_users: Vec<String>,
    /// How many shares, directories, printers and users the router has beyond the [`MAX_ROWS`]
    /// of each that a read returns.
    pub omitted: usize,
}

impl Applications {
    /// Whether the router has `app`.
    #[inline]
    #[must_use]
    pub const fn has(&self, app: App) -> bool {
        match app {
            App::Cifs => self.cifs.available,
            App::Webdav => self.webdav.available,
            App::Dlna => self.dlna.available,
            App::Torrent => self.torrent.available,
            App::Udpxy => self.udpxy.available,
        }
    }

    /// Whether `switch` is on; a printer's switch is on for the printer `printer` names.
    #[inline]
    #[must_use]
    pub fn is_on(&self, switch: Switch, printer: Option<&str>) -> bool {
        match switch {
            Switch::CifsAutomount => self.cifs.automount,
            Switch::CifsMapHidden => self.cifs.map_hidden,
            Switch::CifsPermissive => self.cifs.permissive,
            Switch::WebdavEnable => self.webdav.enabled,
            Switch::WebdavPermissive => self.webdav.permissive,
            Switch::PrinterBidirectional => self
                .printer(printer)
                .is_some_and(|found| found.bidirectional),
            Switch::PrinterStatusPolling => self
                .printer(printer)
                .is_some_and(|found| found.status_polling),
        }
    }

    /// The value the router holds for `setting`, as text; none when it holds none.
    #[inline]
    #[must_use]
    pub fn value(&self, setting: Setting) -> Option<String> {
        let number = |port: Option<u64>| port.map(|found| found.to_string());
        match setting {
            Setting::WebdavSecurityLevel => self.webdav.security_level.clone(),
            Setting::DlnaPort => number(self.dlna.port),
            Setting::DlnaDisplayName => self.dlna.display_name.clone(),
            Setting::TorrentPeerPort => number(self.torrent.peer_port),
            Setting::TorrentRpcPort => self.torrent.rpc_port.map(|found| {
                if self.torrent.rpc_public {
                    format!("{found} public")
                } else {
                    found.to_string()
                }
            }),
            Setting::TorrentDirectory => self.torrent.directory.clone(),
            Setting::TorrentIoPriority => self.torrent.io_priority.clone(),
            Setting::UdpxyPort => number(self.udpxy.port),
            Setting::UdpxyInterface => self.udpxy.interface.clone(),
        }
    }

    /// The printer the router lists as exactly `id`.
    fn printer(&self, id: Option<&str>) -> Option<&Printer> {
        self.printers
            .iter()
            .find(|found| Some(found.id.as_str()) == id)
    }
}

/// Reads the applications' configuration: what the router holds in the `show rc` nodes, not
/// the printers it merely lists and not the users.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
pub async fn configuration(router: &RouterCtx) -> Result<Applications> {
    let nodes = rc_nodes::read(
        router,
        &[
            ("service", json!({})),
            ("cifs", json!({})),
            ("ip", json!({"http": {"webdav": {}}})),
            ("dlna", json!({})),
            ("torrent", json!({})),
            ("udpxy", json!({})),
            ("printer", json!({})),
        ],
    )
    .await?;
    let [service, cifs, ip, dlna, torrent, udpxy, printer] = nodes.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    decode::applications(
        router,
        &decode::Nodes {
            service: service.as_ref(),
            cifs: cifs.as_ref(),
            webdav: ip.as_ref().and_then(|found| found.pointer("/http/webdav")),
            dlna: dlna.as_ref(),
            torrent: torrent.as_ref(),
            udpxy: udpxy.as_ref(),
            printer: printer.as_ref(),
        },
    )
}

/// Reads the configuration and the printers the router lists beside the configured ones: every
/// row, for a planner that names one.
///
/// # Errors
///
/// As [`configuration`], and the read of `show printers`.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only.
pub(super) async fn complete(router: &RouterCtx) -> Result<Applications> {
    let mut found = configuration(router).await?;
    if found.printers_available {
        let listed: Value = read_show(&router.client, &["show", "printers"]).await?;
        decode::add_listed_printers(router, &mut found, &listed)?;
    }
    Ok(found)
}

/// Cuts `rows` to [`MAX_ROWS`] and returns how many it dropped.
fn cut<T>(rows: &mut Vec<T>) -> usize {
    let dropped = rows.len().saturating_sub(MAX_ROWS);
    rows.truncate(MAX_ROWS);
    dropped
}

/// Reads the applications for the page: every application, at most [`MAX_ROWS`] shares,
/// directories, printers and users each, and the users that may use file sharing.
///
/// # Errors
///
/// As [`configuration`], and the reads of the printers the router lists and of the users.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Applications> {
    let mut found = complete(router).await?;
    if found.cifs.available {
        found.smb_users = router_users::read_users(router)
            .await?
            .into_iter()
            .filter(|user| user.tags.iter().any(|tag| tag.eq_ignore_ascii_case("cifs")))
            .filter_map(|user| user.name)
            .collect();
    }
    found.omitted = cut(&mut found.cifs.shares)
        .saturating_add(cut(&mut found.dlna.directories))
        .saturating_add(cut(&mut found.printers))
        .saturating_add(cut(&mut found.smb_users));
    Ok(found)
}
