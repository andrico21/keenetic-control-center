//! The sections of the page: for each application its service, switches, settings and items, each
//! with the changes the role may make.

use kcc_domain::{
    RouterCtx,
    applications::{self, app::App, setting::Setting, state::Applications, switch::Switch},
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::{
    labels::{setting_label, switch_label, title},
    op::Op,
    region::{Link, Row, Section},
};
use crate::page_kit::{gate::Controls, request::with_query};

/// The address of the dialog of `op` on `router`, naming its item by `pairs`.
fn open(router: &str, op: Op, pairs: &[(&str, &str)]) -> String {
    let path = format!("/ui/r/{router}/apps/{}", op.slug());
    if pairs.is_empty() {
        path
    } else {
        with_query(&path, pairs)
    }
}

/// What builds the sections of one read.
pub(super) struct Build<'read> {
    /// Locale of the words.
    locale: Locale,
    /// Router profile id.
    router: &'read str,
    /// What the role may change.
    controls: &'read Controls,
    /// The router's context, for what its catalog can do.
    domain: &'read RouterCtx,
    /// What the router holds.
    state: &'read Applications,
}

impl<'read> Build<'read> {
    /// The builder for the router `router` in `locale`, with the changes `controls` allow, over
    /// what `state` holds of the router of `domain`.
    pub(super) const fn new(
        (locale, router): (Locale, &'read str),
        (controls, domain): (&'read Controls, &'read RouterCtx),
        state: &'read Applications,
    ) -> Self {
        Self {
            locale,
            router,
            controls,
            domain,
            state,
        }
    }

    /// A button of the words `key` that opens the dialog of `op` for `pairs`.
    fn link(&self, key: MessageKey, op: Op, pairs: &[(&str, &str)], danger: bool) -> Link {
        Link::new(
            tr(self.locale, key, None),
            open(self.router, op, pairs),
            danger,
        )
    }

    /// Whether the role may make the changes of `name`, a registered write of the domain.
    fn allows(&self, name: &str) -> bool {
        self.controls.allows(name)
    }

    /// The row of the service that runs `app`.
    fn service(&self, app: App, running: bool) -> Option<Row> {
        let _service: &str = app.service()?;
        let (state, verb) = if running {
            (keys::WEB_APPS_RUNNING, keys::WEB_APPS_STOP)
        } else {
            (keys::WEB_APPS_STOPPED, keys::WEB_APPS_START)
        };
        let on = if running { "0" } else { "1" };
        Some(Row::new(
            tr(self.locale, keys::WEB_APPS_SERVICE, None),
            tr(self.locale, state, None),
            self.allows("service")
                .then(|| self.link(verb, Op::Service, &[("app", app.word()), ("on", on)], false))
                .into_iter()
                .collect(),
        ))
    }

    /// The row of the switch `switch`, for the printer `printer` when it is a printer's.
    fn switch(&self, switch: Switch, printer: Option<&str>) -> Row {
        let on = self.state.is_on(switch, printer);
        let (state, verb, next) = if on {
            (keys::COMMON_ENABLED, keys::WEB_APPS_SWITCH_OFF, "0")
        } else {
            (keys::COMMON_DISABLED, keys::WEB_APPS_SWITCH_ON, "1")
        };
        let mut pairs = vec![("switch", switch.word()), ("on", next)];
        if let Some(id) = printer {
            pairs.push(("printer", id));
        }
        Row::new(
            switch_label(self.locale, switch),
            tr(self.locale, state, None),
            self.allows("switch")
                .then(|| self.link(verb, Op::Switch, &pairs, false))
                .into_iter()
                .collect(),
        )
    }

    /// The row of the setting `setting`.
    fn setting(&self, setting: Setting) -> Row {
        let held = self.state.value(setting);
        let mut links = Vec::new();
        if self.allows("setting") {
            let pairs = [("setting", setting.word())];
            links.push(self.link(keys::WEB_APPS_CHANGE, Op::Setting, &pairs, false));
            if held.is_some() && applications::can_reset(self.domain, setting) {
                links.push(self.link(keys::WEB_APPS_RESET, Op::SettingReset, &pairs, true));
            }
        }
        Row::new(
            setting_label(self.locale, setting),
            held.unwrap_or_else(|| tr(self.locale, keys::WEB_APPS_NOT_SET, None)),
            links,
        )
    }

    /// The section of `app`: its service, its switches and its settings.
    pub(super) fn section(&self, app: App, running: bool, available: bool) -> Section {
        let mut rows = Vec::new();
        rows.extend(self.service(app, running));
        rows.extend(
            Switch::ALL
                .into_iter()
                .filter(|switch| switch.app() == Some(app))
                .map(|switch| self.switch(switch, None)),
        );
        rows.extend(
            Setting::ALL
                .into_iter()
                .filter(|setting| setting.app() == app)
                .map(|setting| self.setting(setting)),
        );
        Section::new(title(self.locale, app), !available, rows)
    }

    /// The SMB server's section, with its shares and the users that may use them.
    pub(super) fn cifs(&self) -> Section {
        let state = &self.state.cifs;
        let mut section = self.section(App::Cifs, state.enabled, state.available);
        for share in &state.shares {
            let value = share.description.as_ref().map_or_else(
                || share.mount.clone(),
                |text| format!("{} ({text})", share.mount),
            );
            section.push_row(Row::new(
                share.label.clone(),
                value,
                self.allows("share")
                    .then(|| {
                        self.link(
                            keys::WEB_OPTIONS_REMOVE,
                            Op::ShareRemove,
                            &[("label", share.label.as_str())],
                            true,
                        )
                    })
                    .into_iter()
                    .collect(),
            ));
        }
        section.push_row(Row::new(
            tr(self.locale, keys::WEB_APPS_USERS, None),
            if self.state.smb_users.is_empty() {
                tr(self.locale, keys::WEB_APPS_USERS_NONE, None)
            } else {
                self.state.smb_users.join(", ")
            },
            Vec::new(),
        ));
        if state.available && self.allows("share") {
            section.push_add(self.link(keys::WEB_APPS_SHARE_ADD, Op::ShareAdd, &[], false));
        }
        section
    }

    /// The DLNA server's section, with the places it serves.
    pub(super) fn dlna(&self) -> Section {
        let state = &self.state.dlna;
        let mut section = self.section(App::Dlna, state.enabled, state.available);
        for place in &state.directories {
            section.push_row(Row::new(
                tr(self.locale, keys::WEB_APPS_DIRECTORY, None),
                place.clone(),
                self.allows("directory")
                    .then(|| {
                        self.link(
                            keys::WEB_OPTIONS_REMOVE,
                            Op::DirectoryRemove,
                            &[("place", place.as_str())],
                            true,
                        )
                    })
                    .into_iter()
                    .collect(),
            ));
        }
        if state.available && self.allows("directory") {
            section.push_add(self.link(keys::WEB_APPS_DIRECTORY_ADD, Op::DirectoryAdd, &[], false));
        }
        section
    }

    /// The printers' section: each printer with its two switches.
    pub(super) fn printers(&self) -> Section {
        let rows = self
            .state
            .printers
            .iter()
            .flat_map(|printer| {
                [Switch::PrinterBidirectional, Switch::PrinterStatusPolling].map(|switch| {
                    self.switch(switch, Some(printer.id.as_str()))
                        .labelled(&printer.id)
                })
            })
            .collect();
        Section::new(
            tr(self.locale, keys::WEB_APPS_PRINTERS_TITLE, None),
            !self.state.printers_available,
            rows,
        )
    }
}
