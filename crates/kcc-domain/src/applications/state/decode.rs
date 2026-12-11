//! Decoding of the `show rc` nodes of the applications into what the page shows.

use serde_json::Value;

use super::{
    Applications, media_rows,
    model::{Cifs, Dlna, Printer, Torrent, Udpxy, Webdav},
    rows,
};
use crate::{Result, RouterCtx, applications::app::App};

/// The nodes the read asked for; a node the router does not have is `None`.
pub(super) struct Nodes<'node> {
    /// `show rc service`.
    pub service: Option<&'node Value>,
    /// `show rc cifs`.
    pub cifs: Option<&'node Value>,
    /// `show rc ip http webdav`.
    pub webdav: Option<&'node Value>,
    /// `show rc dlna`.
    pub dlna: Option<&'node Value>,
    /// `show rc torrent`.
    pub torrent: Option<&'node Value>,
    /// `show rc udpxy`.
    pub udpxy: Option<&'node Value>,
    /// `show rc printer`.
    pub printer: Option<&'node Value>,
}

/// Whether `service <name>` is on: the node of `show rc service` has it and not as `false`.
fn running(service: Option<&Value>, name: Option<&str>) -> bool {
    name.is_some_and(|word| {
        service
            .and_then(|found| found.get(word))
            .is_some_and(|state| *state != Value::Bool(false))
    })
}

/// The applications `nodes` hold.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn applications(router: &RouterCtx, nodes: &Nodes<'_>) -> Result<Applications> {
    let present = |app: App| {
        router.catalog.lookup(app.probe()).is_some() && !router.catalog.lacks(app.probe())
    };
    let on = |app: App| running(nodes.service, app.service());
    Ok(Applications {
        cifs: Cifs {
            available: present(App::Cifs),
            enabled: on(App::Cifs),
            ..rows::cifs(router, nodes.cifs)?
        },
        webdav: Webdav {
            available: present(App::Webdav),
            ..rows::webdav(router, nodes.webdav)?
        },
        dlna: Dlna {
            available: present(App::Dlna),
            enabled: on(App::Dlna),
            ..media_rows::dlna(router, nodes.dlna)?
        },
        torrent: Torrent {
            available: present(App::Torrent),
            enabled: on(App::Torrent),
            ..media_rows::torrent(router, nodes.torrent)?
        },
        udpxy: Udpxy {
            available: present(App::Udpxy),
            enabled: on(App::Udpxy),
            ..media_rows::udpxy(router, nodes.udpxy)?
        },
        printers_available: router.catalog.lookup("printer").is_some(),
        printers: rows::printers(router, nodes.printer)?,
        ..Applications::default()
    })
}

/// Adds the printers `show printers` lists and the configuration does not hold, with both
/// switches off.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
pub(super) fn add_listed_printers(
    router: &RouterCtx,
    found: &mut Applications,
    listed: &Value,
) -> Result<()> {
    for id in rows::listed_printers(router, listed)? {
        if !found.printers.iter().any(|known| known.id == id) {
            found.printers.push(Printer {
                id,
                ..Printer::default()
            });
        }
    }
    Ok(())
}
