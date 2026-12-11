//! What the phone station and phone lines pages show.
//!
//! Each item of a scope (the station, the DECT
//! base, a handset, the phone ports and a port, the shared SIP settings and a SIP line) as a panel of
//! its options by group, each with the changes the router's catalog and the role allow.

use askama::Template;
use kcc_domain::{
    DomainError, RouterCtx,
    nvox::{
        self,
        configured::{Configuration, Item},
        live::Live,
        rows::Row,
        scope::{Page, Scope},
    },
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::{
    op::Op,
    view::{LiveTable, Panel, Service, live_table, open, panel},
};
use crate::{
    net_pages::Tab,
    page::{Localize as _, Shell},
    page_kit::{context::fragment_shell, gate::Controls},
};

/// The region of the phone station or the phone lines page.
#[derive(Template)]
#[template(path = "partials/phone_region.html")]
pub(crate) struct Region {
    /// Locale carrier.
    shell: Shell,
    /// The service's state, on the station page.
    service: Option<Service>,
    /// The panels.
    panels: Vec<Panel>,
    /// The live tables.
    live: Vec<LiveTable>,
    /// The dialog that adds a SIP line, on the lines page when the role may.
    add_line: Option<String>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Region);
fragment!(Region);

impl Region {
    /// Reads the configuration and the live state of the router of `domain` and builds the region
    /// of `tab` for `router` in `locale`, with the changes `controls` allow. A live state that
    /// cannot be read leaves its tables out.
    ///
    /// # Errors
    ///
    /// Returns the failure to read the configuration.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        (locale, router): (Locale, &str),
        controls: &Controls,
        tab: Tab,
    ) -> Result<Self, DomainError> {
        let held = nvox::read_configuration(domain).await?;
        let live = nvox::read_live(domain)
            .await
            .inspect_err(|error| tracing::warn!(%error, "telephony state not read"))
            .unwrap_or_default();
        Ok(Self::from(
            (locale, router, tab),
            (controls, &domain.catalog),
            (&held, &live),
        ))
    }

    /// The region from what the router answered.
    fn from(
        (locale, router, tab): (Locale, &str, Tab),
        context: (&Controls, &kcc_catalog::Catalog),
        (held, live): (&Configuration, &Live),
    ) -> Self {
        let lines_page = tab == Tab::PhoneLines;
        let page = if lines_page { "lines" } else { "station" };
        let wanted = if lines_page {
            Page::Lines
        } else {
            Page::Station
        };
        let shown = (locale, router, page);
        let panels = Scope::ALL
            .into_iter()
            .filter(|scope| scope.page() == wanted)
            .flat_map(|scope| -> Vec<(Scope, Option<&Item>)> {
                if scope.is_item() {
                    held.items(scope)
                        .iter()
                        .map(|found| (scope, Some(found)))
                        .collect()
                } else {
                    vec![(scope, None)]
                }
            })
            .map(|unit| panel(shown, context, held, unit))
            .collect();
        let tables: [(MessageKey, &[Row]); 3] = [
            (keys::WEB_NVOX_LIVE_PORTS, &live.ports),
            (keys::WEB_NVOX_LIVE_LINES, &live.lines),
            (keys::WEB_NVOX_LIVE_HANDSETS, &live.handsets),
        ];
        let live_tables = tables
            .into_iter()
            .filter(|(key, _)| (*key == keys::WEB_NVOX_LIVE_HANDSETS) != lines_page)
            .filter_map(|(key, rows)| live_table(tr(locale, key, None), rows))
            .collect();
        Self {
            shell: fragment_shell(locale),
            service: (!lines_page && live.available).then(|| Service {
                state: live.state.clone().unwrap_or_default(),
                details: live.details.clone(),
            }),
            panels,
            live: live_tables,
            add_line: (lines_page && context.0.allows("line_add"))
                .then(|| open(router, Op::LineAdd, &[("page", page)])),
            oob: false,
        }
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}
