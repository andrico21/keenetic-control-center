//! The dialogs of the segment options: each setting's inputs, showing what the typed values
//! or the router have.

use fluent_bundle::FluentArgs;
use kcc_domain::segments::options::model::Options;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

mod subnet;

use super::{
    option_fields::{NAME_CHARS, Setting},
    speed::prefill,
};
use crate::page_kit::{
    form::{Choice, FormDialog, Input},
    request::Params,
};

/// What every dialog is built from: the request's typed values and what the router has.
struct Form<'req> {
    /// The reader's language.
    locale: Locale,
    /// Where the dialog posts.
    post_to: String,
    /// The item named in the query, or the values typed.
    params: &'req Params,
    /// What the router has.
    options: &'req Options,
}

/// The dialog of `setting` for `params` (the item named in the query, or the values typed),
/// showing what the router has in `options` for the values not typed.
pub(super) fn dialog(
    setting: Setting,
    (locale, router): (Locale, &str),
    params: &Params,
    options: &Options,
) -> FormDialog {
    let form = Form {
        locale,
        post_to: format!("/ui/r/{router}/segments/options/{}", setting.slug()),
        params,
        options,
    };
    match setting {
        Setting::Mdns => form.mdns(),
        Setting::IgmpProxy => form.igmp_proxy(),
        Setting::IgmpRole => form.igmp_role(),
        Setting::PppoePass => form.pppoe_pass(),
        Setting::Ipv6Subnet => form.ipv6_subnet(),
        Setting::Speed => form.speed(),
        Setting::Filter => form.filter(),
        Setting::PppoePassRemove
        | Setting::Ipv6SubnetRemove
        | Setting::SpeedRemove
        | Setting::FilterRemove => {
            FormDialog::new(locale, keys::WEB_OPTIONS_REMOVE, form.name().to_owned())
        }
    }
}

impl<'req> Form<'req> {
    /// The item the query names.
    fn name(&self) -> &'req str {
        self.params.text("name")
    }

    /// The typed `field`, else `held`, else nothing.
    fn current(&self, field: &str, held: Option<String>) -> String {
        self.params
            .get(field)
            .map_or_else(|| held.unwrap_or_default(), str::to_owned)
    }

    /// An on/off choice `field`, `now` unless typed.
    fn toggle(&self, field: &'static str, label: MessageKey, now: bool) -> Input {
        let chosen = self
            .params
            .get(field)
            .map_or(if now { "on" } else { "off" }, |sent| sent);
        Input::new(field, label, chosen.to_owned()).select(vec![
            Choice::word(self.locale, "on", keys::COMMON_ENABLED),
            Choice::word(self.locale, "off", keys::COMMON_DISABLED),
        ])
    }

    /// The title `key` naming the item.
    fn title(&self, key: MessageKey) -> String {
        let mut args = FluentArgs::new();
        args.set("name", self.name().to_owned());
        tr(self.locale, key, Some(&args))
    }

    /// The multicast DNS relay: whether it runs and whether it is enforced.
    fn mdns(&self) -> FormDialog {
        let mdns = &self.options.mdns;
        FormDialog::new(
            self.locale,
            keys::WEB_OPTIONS_MDNS_TITLE,
            self.post_to.clone(),
        )
        .with_input(self.toggle("relay", keys::WEB_OPTIONS_RELAY, !mdns.disabled))
        .with_input(self.toggle("enforce", keys::WEB_OPTIONS_ENFORCE, mdns.enforced))
    }

    /// The IGMP proxy: fast leave and the pinned version.
    fn igmp_proxy(&self) -> FormDialog {
        let igmp = &self.options.igmp;
        let version = self
            .params
            .get("version")
            .or(igmp.force.as_deref())
            .unwrap_or("auto");
        FormDialog::new(
            self.locale,
            keys::WEB_OPTIONS_IGMP_TITLE,
            self.post_to.clone(),
        )
        .with_input(self.toggle("fast_leave", keys::WEB_OPTIONS_FAST_LEAVE, igmp.fast_leave))
        .with_input(
            Input::new(
                "version",
                keys::WEB_OPTIONS_VERSION_LABEL,
                version.to_owned(),
            )
            .select(vec![
                Choice::word(self.locale, "auto", keys::WEB_OPTIONS_VERSION_AUTO),
                Choice::plain("igmp-v1"),
                Choice::plain("igmp-v2"),
            ]),
        )
    }

    /// An interface's IGMP role, on or off.
    fn igmp_role(&self) -> FormDialog {
        let name = self.name();
        let role = self.params.get("role").unwrap_or("downstream");
        let now = self
            .options
            .igmp_roles
            .iter()
            .find(|row| row.interface == name)
            .is_some_and(|row| match role {
                "upstream" => row.upstream,
                "fork" => row.fork,
                _ => row.downstream,
            });
        let locale = self.locale;
        FormDialog::titled(
            locale,
            self.title(keys::WEB_OPTIONS_ROLE_TITLE),
            self.post_to.clone(),
        )
        .with_input(Input::hidden("name", name.to_owned()))
        .with_input(
            Input::new("role", keys::WEB_OPTIONS_ROLE_LABEL, role.to_owned()).select(vec![
                Choice::word(locale, "upstream", keys::WEB_OPTIONS_ROLE_UPSTREAM),
                Choice::word(locale, "downstream", keys::WEB_OPTIONS_ROLE_DOWNSTREAM),
                Choice::word(locale, "fork", keys::WEB_OPTIONS_ROLE_FORK),
            ]),
        )
        .with_input(self.toggle("state", keys::WEB_OPTIONS_ROLE_STATE, now))
    }

    /// The PPPoE pass-through pair.
    fn pppoe_pass(&self) -> FormDialog {
        let now = self.options.pppoe_pass.as_ref();
        FormDialog::new(
            self.locale,
            keys::WEB_OPTIONS_PPPOE_TITLE,
            self.post_to.clone(),
        )
        .with_input(
            Input::new(
                "wan",
                keys::WEB_OPTIONS_WAN,
                self.current("wan", now.and_then(|pair| pair.wan.clone())),
            )
            .max_chars(NAME_CHARS)
            .rule(keys::WEB_OPTIONS_ERROR_NAME),
        )
        .with_input(
            Input::new(
                "lan",
                keys::WEB_OPTIONS_LAN,
                self.current("lan", now.and_then(|pair| pair.lan.clone())),
            )
            .max_chars(NAME_CHARS)
            .rule(keys::WEB_OPTIONS_ERROR_NAME),
        )
    }

    /// A segment's speed limit.
    fn speed(&self) -> FormDialog {
        let name = self.name();
        let held = self
            .options
            .shapes
            .interfaces
            .iter()
            .find(|row| row.name == name)
            .and_then(|row| row.limit.as_ref());
        let values = prefill(held);
        let value = |field: &str| self.current(field, Some(values.text(field).to_owned()));
        FormDialog::titled(
            self.locale,
            self.title(keys::WEB_OPTIONS_SPEED_TITLE),
            self.post_to.clone(),
        )
        .with_input(Input::hidden("name", name.to_owned()))
        .with_input(
            Input::new("rate", keys::WEB_OPTIONS_RATE, value("rate"))
                .number(1, 100_000_000)
                .rule(keys::WEB_OPTIONS_ERROR_RATE),
        )
        .with_input(
            Input::new("upstream", keys::WEB_OPTIONS_UPSTREAM, value("upstream"))
                .number(1, 100_000_000)
                .optional()
                .rule(keys::WEB_OPTIONS_ERROR_RATE)
                .help(keys::WEB_OPTIONS_UPSTREAM_HELP),
        )
        .with_input(
            Input::new("schedule", keys::WEB_OPTIONS_SCHEDULE, value("schedule"))
                .max_chars(NAME_CHARS)
                .optional()
                .rule(keys::WEB_OPTIONS_ERROR_NAME)
                .help(keys::WEB_OPTIONS_SCHEDULE_HELP),
        )
        .refusing_at("rate")
    }

    /// A segment's content filter: a profile or a preset.
    fn filter(&self) -> FormDialog {
        let name = self.name();
        let held = self
            .options
            .filters
            .iter()
            .find(|row| row.interface == name);
        let kind = self
            .params
            .get("kind")
            .unwrap_or_else(|| held.map_or("profile", |row| row.kind.word()));
        let assigned = self.current("filter", held.map(|row| row.name.clone()));
        let locale = self.locale;
        FormDialog::titled(
            locale,
            self.title(keys::WEB_OPTIONS_FILTER_TITLE),
            self.post_to.clone(),
        )
        .with_input(Input::hidden("name", name.to_owned()))
        .with_input(
            Input::new("kind", keys::WEB_OPTIONS_FILTER_KIND, kind.to_owned()).select(vec![
                Choice::word(locale, "profile", keys::WEB_OPTIONS_FILTER_KIND_PROFILE),
                Choice::word(locale, "preset", keys::WEB_OPTIONS_FILTER_KIND_PRESET),
            ]),
        )
        .with_input(
            Input::new("filter", keys::WEB_OPTIONS_FILTER_NAME, assigned)
                .max_chars(NAME_CHARS)
                .rule(keys::WEB_OPTIONS_ERROR_NAME),
        )
        .refusing_at("filter")
    }
}
