//! Storage at `/ui/r/{router}/system/storage`: the mounted media and the USB devices,
//! with Eject and Prepare for Entware where the role may use them and the router's catalog
//! has the command.
//!
//! Both are destructive: they need `Destructive` and the router name typed into the kit's
//! confirmation. Prepare for Entware is offered for a medium the router can initialize
//! with ext4.

use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_domain::{RouterCtx, storage};
use kcc_i18n::{keys, locale::Locale};

use super::{
    shared::Visit,
    storage_actions::INITIALIZE,
    storage_media::{self, Medium},
    storage_tables,
    tabs::{Tab, TabBar},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    page::{Localize as _, Shell},
    page_kit::{
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
    },
    table::{
        rows::{Table, TableQuery},
        view::TableView,
    },
};

/// The page.
#[derive(Template)]
#[template(path = "pages/system_storage.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// Why the storage could not be read.
    problem: Option<ReadProblem>,
    /// The media.
    media: Option<TableView>,
    /// The USB devices.
    usb: TableView,
}

localized!(Page);

/// One USB device.
#[derive(Debug, Clone)]
pub(super) struct Device {
    /// Router USB id.
    id: String,
    /// Vendor and product.
    name: String,
    /// Whether it is connected.
    connected: bool,
}

impl Device {
    /// Router USB id.
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    /// Vendor and product.
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// Whether it is connected.
    pub(super) const fn connected(&self) -> bool {
        self.connected
    }
}

/// The media and USB devices of the router of `domain`.
///
/// # Errors
///
/// Returns the message to show when the router did not answer with its media.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn read(
    domain: &RouterCtx,
    locale: Locale,
) -> Result<(Vec<Medium>, Vec<Device>), ReadProblem> {
    let volumes = storage::read_media(domain).await.map_err(|error| {
        tracing::warn!(%error, "router media could not be read");
        domain_problem(&error)
    })?;
    let devices = storage::read_usb(domain).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "router USB devices could not be read");
        Vec::new()
    });
    let media = storage_media::media(volumes, locale);
    let usb = devices
        .into_iter()
        .filter_map(|device| {
            let name = [device.vendor, device.product]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            Some(Device {
                id: device.id?,
                name,
                connected: device.connected.unwrap_or(false),
            })
        })
        .collect();
    Ok((media, usb))
}

/// `GET /ui/r/{router}/system/storage`: the media, the USB devices and the maintenance
/// actions the role may run.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
    Form(query): Form<TableQuery>,
) -> Response {
    let (shell, reading) = match Visit::new(&headers, &current, &user)
        .open(&state, &router)
        .await
    {
        Ok(opened) => opened,
        Err(refusal) => return refusal.into_response(),
    };
    let mut page = Page {
        shell,
        tabs: TabBar::new(router.clone(), Tab::Storage),
        router: router.clone(),
        problem: None,
        media: None,
        usb: storage_tables::usb(&[], user.locale()),
    };
    match reading {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(storage::DESCRIPTOR.write_ops, Some(facts.catalog()));
            let allowed = (
                controls.allows("eject"),
                INITIALIZE.offered(&controls, facts.catalog()),
            );
            match read(&domain, user.locale()).await {
                Ok((media, usb)) => {
                    let base = format!("/ui/r/{router}/system/storage");
                    let table = Table::new(media, &query, base);
                    let viewer = (router.as_str(), user.locale());
                    page.media = Some(storage_tables::media(&table, allowed, viewer));
                    page.usb = storage_tables::usb(&usb, user.locale());
                }
                Err(message) => page.problem = Some(message),
            }
        }
        Err(message) => page.problem = Some(message),
    }
    errors::render(&page)
}
