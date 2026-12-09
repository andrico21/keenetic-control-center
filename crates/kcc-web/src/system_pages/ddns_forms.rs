//! The dialogs of the dynamic DNS page: Add profile and Edit, and the values they take.
//!
//! The dialog checks every value with the types the dynamic DNS domain owns, so the Web,
//! the CLI and MCP refuse the same values. The password is typed twice in write-only fields:
//! it never shows a value, travels only in the form body into a `SecretString` and reaches
//! the router through the domain's plan.

use kcc_domain::dyndns::models::Profile;
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};

use super::ddns_parsed::Services;
use crate::{
    page_kit::{
        form::{Choice, FormDialog, Input},
        request::Params,
    },
    secret_pages::dialog::{REPEAT, SECRET},
};

pub(super) mod parse;

/// What the service select submits to clear the service of an edited profile.
const NO_SERVICE: &str = "-";

/// The values of a dialog, as typed.
pub(super) struct Draft {
    /// The profile's name.
    name: String,
    /// The service.
    service: String,
    /// The domain name.
    domain: String,
    /// The account name.
    username: String,
    /// The update URL.
    url: String,
    /// Whether the router sends its address.
    send_address: bool,
    /// Update interval: days, hours, minutes.
    interval: [String; 3],
}

impl Draft {
    /// An empty dialog.
    pub(super) const fn opening() -> Self {
        Self {
            name: String::new(),
            service: String::new(),
            domain: String::new(),
            username: String::new(),
            url: String::new(),
            send_address: false,
            interval: [String::new(), String::new(), String::new()],
        }
    }

    /// The dialog of the profile the router lists.
    pub(super) fn of(profile: &Profile) -> Self {
        let part = |value: Option<u32>| value.filter(|n| *n > 0).map_or_default(|n| n.to_string());
        let interval = profile.update_interval;
        Self {
            name: profile.name.clone(),
            service: profile.service.clone().unwrap_or_default(),
            domain: profile.domain.clone().unwrap_or_default(),
            username: profile.username.clone().unwrap_or_default(),
            url: profile.url.clone().unwrap_or_default(),
            send_address: profile.send_address == Some(true),
            interval: [
                part(interval.map(|found| found.days)),
                part(interval.map(|found| found.hours)),
                part(interval.map(|found| found.minutes)),
            ],
        }
    }

    /// What a submission typed.
    pub(super) fn from_params(params: &Params) -> Self {
        let text = |name: &str| params.text(name).trim().to_owned();
        Self {
            name: text("name"),
            service: text("service"),
            domain: text("domain"),
            username: text("username"),
            url: text("url"),
            send_address: params
                .get("send_address")
                .is_some_and(|value| !value.is_empty()),
            interval: [text("days"), text("hours"), text("minutes")],
        }
    }

    /// Whether the dialog is the one of `profile`.
    pub(super) fn is_named(&self, profile: &Profile) -> bool {
        self.name == profile.name
    }

    /// The options of the service select and the value chosen among them.
    ///
    /// Add offers an empty option and the services kcc can set. Edit offers the profile's own
    /// service, also when kcc cannot set it (a browser submits the first option of a select
    /// that has none chosen, which would clear it), and, while the profile has one, the
    /// choice that clears it; an empty value keeps the service.
    fn service_choices(
        &self,
        locale: Locale,
        services: &Services,
        editing: bool,
    ) -> (Vec<Choice>, String) {
        let known = services
            .settable
            .iter()
            .find(|service| service.eq_ignore_ascii_case(&self.service));
        let foreign =
            editing && known.is_none() && !self.service.is_empty() && self.service != NO_SERVICE;
        let mut choices = Vec::new();
        if !editing || self.service.is_empty() {
            choices.push(Choice::plain(""));
        }
        if foreign {
            choices.push(Choice::plain(&self.service));
        }
        choices.extend(
            services
                .settable
                .iter()
                .map(|service| Choice::plain(service)),
        );
        if editing && !self.service.is_empty() {
            choices.push(Choice::word(
                locale,
                NO_SERVICE,
                keys::WEB_DDNS_SERVICE_NONE,
            ));
        }
        (choices, known.unwrap_or(&self.service).clone())
    }

    /// The dialog: Add profile, or Edit of the profile `editing`.
    pub(super) fn form(
        &self,
        (router, locale): (&str, Locale),
        services: &Services,
        editing: bool,
    ) -> FormDialog {
        let (title, post_to) = if editing {
            (
                tr_named(locale, keys::WEB_DDNS_EDIT_TITLE, &self.name),
                format!("/ui/r/{router}/system/ddns/edit"),
            )
        } else {
            (
                tr_named(locale, keys::WEB_DDNS_ADD, ""),
                format!("/ui/r/{router}/system/ddns/add"),
            )
        };
        let (choices, chosen) = self.service_choices(locale, services, editing);
        let mut dialog = FormDialog::titled(locale, title, post_to)
            .ids("ddns")
            .leading_break();
        dialog = if editing {
            dialog.with_input(Input::hidden("name", self.name.clone()))
        } else {
            dialog.with_input(
                Input::new("name", keys::WEB_DDNS_NAME, self.name.clone())
                    .help(keys::WEB_DDNS_NAME_HELP),
            )
        };
        dialog = dialog
            .with_input(
                Input::text("service", keys::WEB_DDNS_SERVICE)
                    .select(choices)
                    .value(chosen),
            )
            .with_input(
                Input::field("domain", keys::WEB_DDNS_DOMAIN, self.domain.clone()).optional(),
            )
            .with_input(
                Input::field("username", keys::WEB_DDNS_USERNAME, self.username.clone()).optional(),
            )
            .with_input(
                Input::secret(SECRET, keys::WEB_DDNS_PASSWORD).help(keys::WEB_DDNS_PASSWORD_HELP),
            )
            .with_input(Input::secret(REPEAT, keys::WEB_DDNS_PASSWORD_AGAIN))
            .with_input(
                Input::field("url", keys::WEB_DDNS_URL, self.url.clone())
                    .optional()
                    .help(keys::WEB_DDNS_URL_HELP),
            )
            .with_input(Input::check(
                "send_address",
                keys::WEB_DDNS_SEND_ADDRESS,
                self.send_address,
            ));
        for ((name, label), value) in [
            ("days", keys::WEB_DDNS_DAYS),
            ("hours", keys::WEB_DDNS_HOURS),
            ("minutes", keys::WEB_DDNS_MINUTES),
        ]
        .into_iter()
        .zip(&self.interval)
        {
            dialog = dialog.with_input(
                Input::field(name, label, value.clone())
                    .optional()
                    .number(0, 365),
            );
        }
        if !services.others.is_empty() {
            dialog = dialog.closing(tr_named(
                locale,
                keys::WEB_DDNS_OTHERS,
                &services.others.join(", "),
            ));
        }
        dialog
    }
}
