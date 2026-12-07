//! The dialogs of the dynamic DNS page: Add profile and Edit, and the values they take.
//!
//! The dialog checks every value with the types the dynamic DNS domain owns, so the Web,
//! the CLI and MCP refuse the same values. The password is typed twice in write-only fields:
//! it never shows a value, travels only in the form body into a `SecretString` and reaches
//! the router through the domain's plan.

use kcc_domain::dyndns::{
    models::Profile,
    values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
};
use kcc_i18n::{
    bundle::{MessageKey, tr_named},
    keys,
    locale::Locale,
};

use super::ddns_parsed::{Parsed, Services};
use crate::{
    page_kit::{
        form::{Choice, FormDialog, Input},
        request::Params,
        submit::Invalid,
    },
    secret_pages::dialog::{Entry, REPEAT, SECRET},
};

/// `text`, when it is not empty.
fn optional(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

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
        let mut choices: Vec<Choice> = vec![Choice::plain("")];
        choices.extend(
            services
                .settable
                .iter()
                .map(|service| Choice::plain(service)),
        );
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
                    .value(self.service.clone()),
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

    /// The values checked, as every surface checks them; `adding` also needs a service and a
    /// domain name, and a password needs an account.
    ///
    /// # Errors
    ///
    /// Each value that breaks its rule, at its field.
    pub(super) fn parse(&self, typed: Entry, adding: bool) -> Result<Parsed, Invalid> {
        let mut findings: Vec<(&'static str, MessageKey)> = Vec::new();
        let name = ProfileName::parse(&self.name);
        if name.is_none() {
            findings.push(("name", keys::WEB_DDNS_ERROR_NAME));
        }
        let domain = optional(&self.domain).map(DomainName::parse);
        if domain.as_ref().is_some_and(Option::is_none) || (adding && domain.is_none()) {
            findings.push(("domain", keys::WEB_DDNS_ERROR_DOMAIN));
        }
        let username = optional(&self.username).map(AccountName::parse);
        if username.as_ref().is_some_and(Option::is_none) {
            findings.push(("username", keys::WEB_DDNS_ERROR_USERNAME));
        }
        let url = optional(&self.url).map(UpdateUrl::parse);
        if url.as_ref().is_some_and(Option::is_none) {
            findings.push(("url", keys::WEB_DDNS_ERROR_URL));
        }
        if adding && self.service.is_empty() {
            findings.push(("service", keys::WEB_DDNS_ERROR_SERVICE));
        }
        let interval = self.interval().unwrap_or_else(|()| {
            findings.push(("days", keys::WEB_DDNS_ERROR_INTERVAL));
            None
        });
        let password = match typed {
            Entry::New(secret) => Some(secret),
            Entry::Keep => None,
            Entry::Mismatch => {
                findings.push((REPEAT, keys::WEB_SECRET_MISMATCH));
                None
            }
        };
        if password.is_some() && self.username.is_empty() {
            findings.push(("username", keys::WEB_DDNS_ERROR_ACCOUNT));
        }
        match (name, findings.is_empty()) {
            (Some(found), true) => Ok(Parsed {
                name: found,
                service: optional(&self.service).map(str::to_owned),
                domain: domain.flatten(),
                username: username.flatten(),
                url: url.flatten(),
                send_address: self.send_address,
                interval,
                password,
            }),
            _ => Err(Invalid::from(findings)),
        }
    }

    /// The interval typed: none when its three fields are empty.
    ///
    /// # Errors
    ///
    /// Parts that are not an interval of at least a minute within its ranges.
    fn interval(&self) -> Result<Option<Interval>, ()> {
        if self.interval.iter().all(String::is_empty) {
            return Ok(None);
        }
        let part = |text: &String| {
            text.parse::<u32>()
                .ok()
                .or_else(|| text.is_empty().then_some(0))
        };
        match self
            .interval
            .iter()
            .map(part)
            .collect::<Option<Vec<u32>>>()
            .as_deref()
        {
            Some(&[days, hours, minutes]) => {
                Interval::new(days, hours, minutes, 0).map(Some).ok_or(())
            }
            _ => Err(()),
        }
    }
}
