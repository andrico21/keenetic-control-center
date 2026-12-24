//! What the options region shows: each option's value read from the router, with Edit and
//! Reset where the role may change it.

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_domain::{RouterCtx, system::models::SystemMode};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::{form::Current, reads::Reads, setting::Setting};
use crate::{
    page::{Localize as _, Shell},
    page_kit::{context::fragment_shell, gate::Controls, read_failure::ReadProblem},
};

/// One row of the region.
#[derive(Debug, Clone)]
pub(crate) struct Row {
    /// The element id of the label.
    id: String,
    /// The localized label.
    label: String,
    /// The localized value.
    value: String,
    /// Whether a change applies at the next restart.
    restart: bool,
    /// The Edit dialog's address, when the role may change the option.
    edit: Option<String>,
    /// The Reset confirmation's address, when the option can return to the default and
    /// the role may change it.
    reset: Option<String>,
}

/// The options region.
#[derive(Template)]
#[template(path = "partials/system_options.html")]
pub(crate) struct Region {
    /// Locale carrier.
    shell: Shell,
    /// The rows of the options that were read.
    rows: Vec<Row>,
    /// Why the other options could not be read.
    problems: Vec<ReadProblem>,
    /// Whether the region says the router must restart for the change just made.
    restart_notice: bool,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Region);
fragment!(Region);

/// The localized word of a catalog keyword the page shows, or the keyword itself.
fn word(locale: Locale, keyword: &str, known: &[(&str, MessageKey)]) -> String {
    known
        .iter()
        .find(|(candidate, _key)| *candidate == keyword)
        .map_or_else(|| keyword.to_owned(), |(_word, key)| tr(locale, *key, None))
}

/// The value text of `held`, the value of `setting`.
fn shown(held: &Current, setting: Setting, locale: Locale) -> String {
    let on = |value: bool| {
        tr(
            locale,
            if value {
                keys::WEB_SYSTEM_OPTIONS_ON
            } else {
                keys::WEB_SYSTEM_OPTIONS_OFF
            },
            None,
        )
    };
    let default = || tr(locale, keys::WEB_SYSTEM_OPTIONS_DEFAULT, None);
    match setting {
        Setting::Caption => word(
            locale,
            held.text(),
            &[
                ("default", keys::WEB_SYSTEM_OPTIONS_TEMPLATE_DEFAULT),
                ("hostname", keys::WEB_SYSTEM_OPTIONS_TEMPLATE_HOSTNAME),
                ("hwid", keys::WEB_SYSTEM_OPTIONS_TEMPLATE_HWID),
                ("product", keys::WEB_SYSTEM_OPTIONS_TEMPLATE_PRODUCT),
            ],
        ),
        Setting::Cdn => word(
            locale,
            held.text(),
            &[
                ("auto", keys::WEB_SYSTEM_OPTIONS_CDN_AUTO),
                ("disable", keys::WEB_SYSTEM_OPTIONS_CDN_DISABLE),
                ("non-local", keys::WEB_SYSTEM_OPTIONS_CDN_NON_LOCAL),
            ],
        ),
        Setting::Zram if held.on() && !held.text().is_empty() => {
            let mut args = FluentArgs::new();
            args.set("size", held.text().to_owned());
            tr(locale, keys::WEB_SYSTEM_OPTIONS_ZRAM_SIZED, Some(&args))
        }
        Setting::Zram | Setting::Hardware | Setting::Software | Setting::LockoutDisable => {
            on(held.on())
        }
        Setting::MaxEntries
        | Setting::LockoutDuration
        | Setting::LockoutThreshold
        | Setting::SweepThreshold
            if held.text().is_empty() =>
        {
            default()
        }
        Setting::MaxEntries
        | Setting::LockoutDuration
        | Setting::LockoutThreshold
        | Setting::SweepThreshold => held.text().to_owned(),
    }
}

impl Region {
    /// Reads the options of the router of `domain` and builds the region for `router` in
    /// `locale`, with Edit and Reset where `controls` allow.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        locale: Locale,
        router: &str,
        controls: &Controls,
    ) -> Self {
        let reads = Reads::read(domain).await;
        let mut rows: Vec<Row> = Setting::ALL
            .into_iter()
            .filter(|setting| domain.catalog.lookup(setting.catalog_path()).is_some())
            .filter_map(|setting| {
                let held = reads.current(setting).ok()?;
                let allowed = controls.allows(setting.write_name());
                let route = |tail: &str| {
                    format!(
                        "/ui/r/{router}/system/general/option/{}{tail}",
                        setting.slug()
                    )
                };
                Some(Row {
                    id: format!("option-{}", setting.slug()),
                    label: tr(locale, setting.label(), None),
                    value: shown(&held, setting, locale),
                    restart: setting.restart(),
                    edit: allowed.then(|| route("")),
                    reset: (allowed && setting.resettable() && Reads::configured(setting, &held))
                        .then(|| route("/reset")),
                })
            })
            .collect();
        if let Ok(Some(mode)) = reads.mode() {
            rows.push(Row {
                id: "option-mode".to_owned(),
                label: tr(locale, keys::WEB_SYSTEM_OPTIONS_MODE, None),
                value: mode_text(mode, locale),
                restart: false,
                edit: None,
                reset: None,
            });
        }
        Self {
            shell: fragment_shell(locale),
            rows,
            problems: reads.problems(),
            restart_notice: false,
            oob: false,
        }
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }

    /// The region saying the router must restart for the change just made, when `needed`.
    pub(crate) const fn with_restart_notice(mut self, needed: bool) -> Self {
        self.restart_notice = needed;
        self
    }
}

/// The operating mode in effect, with the mode selected for the next start when it differs.
fn mode_text(mode: &SystemMode, locale: Locale) -> String {
    match (mode.active.as_deref(), mode.selected.as_deref()) {
        (Some(active), Some(selected)) if active != selected => {
            let mut args = FluentArgs::new();
            args.set("active", active.to_owned());
            args.set("selected", selected.to_owned());
            tr(locale, keys::WEB_SYSTEM_OPTIONS_MODE_NEXT, Some(&args))
        }
        (Some(only), _) | (None, Some(only)) => only.to_owned(),
        (None, None) => tr(locale, keys::WEB_KIT_NOT_REPORTED, None),
    }
}
