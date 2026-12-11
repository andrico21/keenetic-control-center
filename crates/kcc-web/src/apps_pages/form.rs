//! How a submitted form becomes a choice and how the `applications` domain plans the choice.

use kcc_domain::{
    ChangeOp, Result as DomainResult, RouterCtx,
    applications::{self, app::App, setting::Setting, share::ShareSpec, switch::Switch},
};
use kcc_i18n::keys;

use super::op::Op;
use crate::page_kit::{request::Params, submit::Invalid};

/// What a submitted form of a change asks for.
pub(super) enum Chosen {
    /// The service of an application, started or stopped.
    Service(App, bool),
    /// A switch on or off, of the printer named when it is a printer's.
    Switch(Switch, Option<String>, bool),
    /// A setting set to a value.
    Setting(Setting, String),
    /// A setting returned to the default.
    Reset(Setting),
    /// A share added.
    ShareAdd(ShareSpec),
    /// A share removed.
    ShareRemove(String),
    /// A DLNA directory added.
    DirectoryAdd(String),
    /// A DLNA directory removed.
    DirectoryRemove(String),
}

/// What the submitted `params` of `op` ask for, or the finding that stops the change. The values
/// are only parsed here; the domain's planner refuses what is not valid before anything is sent.
///
/// # Errors
///
/// Returns the field and rule of a value that is not of the kind the field takes.
pub(super) fn check(op: Op, params: &Params) -> Result<Chosen, Invalid> {
    let text = |field: &str| params.text(field).trim().to_owned();
    let missing = |field: &'static str| Invalid::at(field, keys::WEB_APPS_FIELD_VALUE_ERROR);
    let on = params.text("on") == "1";
    let setting = || Setting::from_word(params.text("setting")).ok_or_else(|| missing("setting"));
    match op {
        Op::Service => App::from_word(params.text("app"))
            .map(|app| Chosen::Service(app, on))
            .ok_or_else(|| missing("app")),
        Op::Switch => Switch::from_word(params.text("switch"))
            .map(|switch| {
                let printer = params.text("printer");
                Chosen::Switch(
                    switch,
                    (!printer.is_empty()).then(|| printer.to_owned()),
                    on,
                )
            })
            .ok_or_else(|| missing("switch")),
        Op::Setting => {
            let mut value = text("value");
            if params.get("public").is_some_and(|flag| !flag.is_empty()) {
                value.push_str(" public");
            }
            Ok(Chosen::Setting(setting()?, value))
        }
        Op::SettingReset => Ok(Chosen::Reset(setting()?)),
        Op::ShareAdd => {
            let mut spec = ShareSpec::new(text("label"), text("mount"));
            spec.description = Some(text("description")).filter(|found| !found.is_empty());
            Ok(Chosen::ShareAdd(spec))
        }
        Op::ShareRemove => Ok(Chosen::ShareRemove(params.text("label").to_owned())),
        Op::DirectoryAdd => Ok(Chosen::DirectoryAdd(text("place"))),
        Op::DirectoryRemove => Ok(Chosen::DirectoryRemove(params.text("place").to_owned())),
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
    pub(super) async fn plan(self, domain: &RouterCtx) -> DomainResult<ChangeOp> {
        match self {
            Self::Service(app, on) => applications::plan_service(domain, app, on),
            Self::Switch(switch, printer, on) => {
                applications::plan_switch(domain, switch, printer.as_deref(), on).await
            }
            Self::Setting(setting, value) => {
                applications::plan_setting(domain, setting, &value).await
            }
            Self::Reset(setting) => applications::plan_reset(domain, setting).await,
            Self::ShareAdd(spec) => applications::plan_share_add(domain, &spec).await,
            Self::ShareRemove(label) => applications::plan_share_remove(domain, &label).await,
            Self::DirectoryAdd(place) => applications::plan_directory_add(domain, &place).await,
            Self::DirectoryRemove(place) => {
                applications::plan_directory_remove(domain, &place).await
            }
        }
    }
}
