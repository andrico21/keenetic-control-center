//! How an option's dialog is built, how a submitted form becomes a choice and how the domain
//! plans the choice and the return to the router's default.

use kcc_domain::{
    ChangeOp, Result as DomainResult, RouterCtx,
    system::{
        caption::{self, Template},
        conntrack::{self, Kind, Limit},
        performance::{self, CdnMode, Engine, ZramSize},
    },
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use super::setting::Setting;
use crate::page_kit::{
    form::{Choice, FormDialog, Input},
    request::Params,
    submit::Invalid,
};

/// Highest number a router option takes (the router's own number range).
const NUMBER_MAX: i64 = 0x7FFF_FFFF;

/// What a zRAM form asks for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Zram {
    /// Switched off.
    Off,
    /// On, with the router's default size.
    On,
    /// On, with a size.
    Sized(ZramSize),
}

/// What a submitted form of an option asks for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Chosen {
    /// A caption template.
    Template(Template),
    /// A CDN mode.
    Cdn(CdnMode),
    /// zRAM on with the router's default size, on with a size, or off.
    Zram(Zram),
    /// An engine on or off.
    Engine(Engine, bool),
    /// A conntrack limit.
    Limit(Kind, Limit),
    /// The conntrack lockout switch: `true` switches the lockout off.
    Switch(bool),
}

/// The dialog on `router`, posting to the option's own route, showing `current`.
pub(crate) fn dialog(
    setting: Setting,
    router: &str,
    locale: Locale,
    current: &Current,
) -> FormDialog {
    let post_to = format!("/ui/r/{router}/system/general/option/{}", setting.slug());
    let dialog = FormDialog::new(locale, setting.title(), post_to).refusing_in_dialog();
    let choice = |slug: &str, label: MessageKey| Choice::word(locale, slug, label);
    match setting {
        Setting::Caption => dialog.with_input(
            Input::new("value", setting.label(), current.text().to_owned())
                .select(vec![
                    choice("default", keys::WEB_SYSTEM_OPTIONS_TEMPLATE_DEFAULT),
                    choice("hostname", keys::WEB_SYSTEM_OPTIONS_TEMPLATE_HOSTNAME),
                    choice("hwid", keys::WEB_SYSTEM_OPTIONS_TEMPLATE_HWID),
                    choice("product", keys::WEB_SYSTEM_OPTIONS_TEMPLATE_PRODUCT),
                ])
                .help(keys::WEB_SYSTEM_OPTIONS_CAPTION_HELP),
        ),
        Setting::Cdn => dialog.with_input(
            Input::new("value", setting.label(), current.text().to_owned())
                .select(vec![
                    choice("auto", keys::WEB_SYSTEM_OPTIONS_CDN_AUTO),
                    choice("disable", keys::WEB_SYSTEM_OPTIONS_CDN_DISABLE),
                    choice("non-local", keys::WEB_SYSTEM_OPTIONS_CDN_NON_LOCAL),
                ])
                .help(keys::WEB_SYSTEM_OPTIONS_CDN_HELP),
        ),
        Setting::Zram => dialog
            .with_input(Input::check(
                "enabled",
                keys::WEB_SYSTEM_OPTIONS_ZRAM_ON,
                current.on(),
            ))
            .with_input(
                Input::new(
                    "size",
                    keys::WEB_SYSTEM_OPTIONS_ZRAM_SIZE,
                    current.text().to_owned(),
                )
                .number(1, NUMBER_MAX)
                .optional()
                .rule(keys::WEB_SYSTEM_OPTIONS_NUMBER_ERROR),
            ),
        Setting::Hardware | Setting::Software => dialog.with_input(Input::check(
            "enabled",
            keys::WEB_SYSTEM_OPTIONS_PPE_ON,
            current.on(),
        )),
        Setting::LockoutDisable => dialog.with_input(Input::check(
            "enabled",
            keys::WEB_SYSTEM_OPTIONS_CONNTRACK_LOCKOUT_ON,
            current.on(),
        )),
        Setting::MaxEntries
        | Setting::LockoutDuration
        | Setting::LockoutThreshold
        | Setting::SweepThreshold => dialog.with_input(
            Input::new(
                "value",
                keys::WEB_SYSTEM_OPTIONS_CONNTRACK_VALUE,
                current.text().to_owned(),
            )
            .number(1, NUMBER_MAX)
            .rule(keys::WEB_SYSTEM_OPTIONS_NUMBER_ERROR),
        ),
    }
}

/// What the submitted `params` ask for, or the findings that stop the change.
///
/// # Errors
///
/// Returns the field and rule of a value that is not one the dialog offers.
pub(crate) fn check(setting: Setting, params: &Params) -> Result<Chosen, Invalid> {
    let number = |field: &'static str| {
        params
            .text(field)
            .trim()
            .parse::<u32>()
            .ok()
            .ok_or_else(|| Invalid::at(field, keys::WEB_SYSTEM_OPTIONS_NUMBER_ERROR))
    };
    let on = params.get("enabled").is_some_and(|value| !value.is_empty());
    match setting {
        Setting::Caption => Template::from_word(params.text("value"))
            .map(Chosen::Template)
            .ok_or_else(|| Invalid::at("value", keys::WEB_NETWORK_LINK_ERROR)),
        Setting::Cdn => CdnMode::from_word(params.text("value"))
            .map(Chosen::Cdn)
            .ok_or_else(|| Invalid::at("value", keys::WEB_NETWORK_LINK_ERROR)),
        Setting::Zram if !on => Ok(Chosen::Zram(Zram::Off)),
        Setting::Zram if params.text("size").trim().is_empty() => Ok(Chosen::Zram(Zram::On)),
        Setting::Zram => {
            let size = ZramSize::new(number("size")?)
                .map_err(|_error| Invalid::at("size", keys::WEB_SYSTEM_OPTIONS_NUMBER_ERROR))?;
            Ok(Chosen::Zram(Zram::Sized(size)))
        }
        Setting::Hardware => Ok(Chosen::Engine(Engine::Hardware, on)),
        Setting::Software => Ok(Chosen::Engine(Engine::Software, on)),
        Setting::LockoutDisable => Ok(Chosen::Switch(on)),
        Setting::MaxEntries
        | Setting::LockoutDuration
        | Setting::LockoutThreshold
        | Setting::SweepThreshold => {
            let limit = Limit::new(number("value")?)
                .map_err(|_error| Invalid::at("value", keys::WEB_SYSTEM_OPTIONS_NUMBER_ERROR))?;
            let kind = setting
                .kind()
                .ok_or_else(|| Invalid::at("value", keys::WEB_NETWORK_LINK_ERROR))?;
            Ok(Chosen::Limit(kind, limit))
        }
    }
}

/// The plan returning the option to the router's default.
///
/// # Errors
///
/// Returns the domain's refusal.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
pub(crate) async fn plan_reset(setting: Setting, domain: &RouterCtx) -> DomainResult<ChangeOp> {
    match setting {
        Setting::Caption => caption::plan_reset(domain).await,
        Setting::Zram => performance::plan_zram_removal(domain).await,
        Setting::Hardware => performance::plan_engine_removal(domain, Engine::Hardware).await,
        Setting::Software => performance::plan_engine_removal(domain, Engine::Software).await,
        Setting::MaxEntries
        | Setting::LockoutDisable
        | Setting::LockoutDuration
        | Setting::LockoutThreshold
        | Setting::SweepThreshold => match setting.kind() {
            Some(kind) => conntrack::plan_reset(domain, kind).await,
            None => Err(kcc_domain::DomainError::InvalidResponse),
        },
        Setting::Cdn => performance::plan_cdn(domain, CdnMode::Auto),
    }
}

impl Chosen {
    /// The plan of the choice on the router of `domain`.
    ///
    /// # Errors
    ///
    /// Returns the domain's refusal: the catalog's findings, or an item that is not there.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, read requests; cancellation changes nothing on the router.
    pub(crate) async fn plan(self, domain: &RouterCtx) -> DomainResult<ChangeOp> {
        match self {
            Self::Template(template) => caption::plan(domain, template),
            Self::Cdn(mode) => performance::plan_cdn(domain, mode),
            Self::Zram(Zram::Off) => performance::plan_zram_removal(domain).await,
            Self::Zram(Zram::On) => performance::plan_zram(domain, None).await,
            Self::Zram(Zram::Sized(size)) => performance::plan_zram(domain, Some(size)).await,
            Self::Engine(engine, true) => performance::plan_engine(domain, engine).await,
            Self::Engine(engine, false) => performance::plan_engine_removal(domain, engine).await,
            Self::Limit(kind, limit) => conntrack::plan(domain, kind, Some(limit)).await,
            Self::Switch(true) => conntrack::plan(domain, Kind::LockoutDisable, None).await,
            Self::Switch(false) => conntrack::plan_reset(domain, Kind::LockoutDisable).await,
        }
    }
}

/// What an option holds now, for its dialog.
#[derive(Debug, Clone, Default)]
pub(crate) struct Current {
    /// The value's word or number, empty when there is none.
    text: String,
    /// Whether the option is on.
    on: bool,
}

impl Current {
    /// A value `text` (empty when there is none) of an option that is `on`.
    pub(crate) const fn new(text: String, on: bool) -> Self {
        Self { text, on }
    }

    /// The value's word or number, empty when there is none.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Whether the option is on.
    pub(crate) const fn on(&self) -> bool {
        self.on
    }
}
