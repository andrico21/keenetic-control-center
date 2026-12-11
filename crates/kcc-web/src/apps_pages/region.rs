//! What the applications page shows: a section for each application the router has.
//!
//! A section holds the application's service, switches and settings, its shares or directories
//! and the changes the role may make; an application the router lacks says so.

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_domain::{
    DomainError, RouterCtx,
    applications::{self, app::App},
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::sections::Build;
use crate::{
    page::{Localize as _, Shell},
    page_kit::{context::fragment_shell, gate::Controls},
};

/// One control of a row: a button that opens a dialog.
pub(super) struct Link {
    /// What the button says.
    label: String,
    /// The dialog's address.
    href: String,
    /// Whether the change removes something.
    danger: bool,
}

/// One fact of a section and the changes it offers.
pub(super) struct Row {
    /// What the fact is.
    label: String,
    /// Its value, in words.
    value: String,
    /// The changes the role may make.
    links: Vec<Link>,
}

/// One application's section.
pub(super) struct Section {
    /// The application's name.
    title: String,
    /// Whether the router lacks the application.
    missing: bool,
    /// The facts.
    rows: Vec<Row>,
    /// The dialogs that add an item, when the role may.
    adds: Vec<Link>,
}

impl Link {
    /// A button that says `label` and opens the dialog at `href`.
    pub(super) const fn new(label: String, href: String, danger: bool) -> Self {
        Self {
            label,
            href,
            danger,
        }
    }
}

impl Row {
    /// The same fact under the label `prefix: label`.
    pub(super) fn labelled(mut self, prefix: &str) -> Self {
        self.label = format!("{prefix}: {}", self.label);
        self
    }

    /// A fact `label` whose value is `value`, with the changes `links` offer.
    pub(super) const fn new(label: String, value: String, links: Vec<Link>) -> Self {
        Self {
            label,
            value,
            links,
        }
    }
}

impl Section {
    /// The section `title`, which the router lacks when `missing`, with its facts.
    pub(super) const fn new(title: String, missing: bool, rows: Vec<Row>) -> Self {
        Self {
            title,
            missing,
            rows,
            adds: Vec::new(),
        }
    }

    /// Adds a fact.
    pub(super) fn push_row(&mut self, row: Row) {
        self.rows.push(row);
    }

    /// Adds a button that opens the dialog of an addition.
    pub(super) fn push_add(&mut self, link: Link) {
        self.adds.push(link);
    }
}

/// The applications region.
#[derive(Template)]
#[template(path = "partials/apps.html")]
pub(crate) struct AppsRegion {
    /// Locale carrier.
    shell: Shell,
    /// The sections.
    sections: Vec<Section>,
    /// The address of the router users page, which grants the right to use file sharing.
    users_href: String,
    /// What the router has beyond the rows shown, in words; empty when nothing is left out.
    omitted: String,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(AppsRegion);
fragment!(AppsRegion);

impl AppsRegion {
    /// Reads the applications of the router of `domain` and builds the region for `router` in
    /// `locale`, with the changes `controls` allow.
    ///
    /// # Errors
    ///
    /// Returns the failure to read the applications.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        (locale, router): (Locale, &str),
        controls: &Controls,
    ) -> Result<Self, DomainError> {
        let state = applications::read(domain).await?;
        let build = Build::new((locale, router), (controls, domain), &state);
        let simple =
            |app: App, running: bool, available: bool| build.section(app, running, available);
        let sections = vec![
            build.cifs(),
            simple(App::Webdav, state.webdav.enabled, state.webdav.available),
            build.dlna(),
            simple(App::Torrent, state.torrent.enabled, state.torrent.available),
            simple(App::Udpxy, state.udpxy.enabled, state.udpxy.available),
            build.printers(),
        ];
        Ok(Self {
            shell: fragment_shell(locale),
            sections,
            users_href: format!("/ui/r/{router}/system/users"),
            omitted: if state.omitted == 0 {
                String::new()
            } else {
                let mut args = FluentArgs::new();
                args.set("count", state.omitted);
                tr(locale, keys::WEB_APPS_OMITTED, Some(&args))
            },
            oob: false,
        })
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}
