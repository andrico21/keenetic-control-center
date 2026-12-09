//! The values of a dynamic DNS dialog checked as every surface checks them.

use kcc_domain::dyndns::{
    models::Profile,
    values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{Draft, NO_SERVICE};
use crate::{
    page_kit::submit::Invalid,
    secret_pages::dialog::{Entry, REPEAT},
    system_pages::ddns_parsed::{Parsed, Wanted},
};

/// `text`, when it is not empty.
fn optional(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

/// The values of `draft` checked; `current` is the profile an Edit changes, none for an Add,
/// which also needs a service and a domain name. A password needs an account.
///
/// An Edit keeps what it does not change: an empty service, and an interval whose fields are
/// the ones the dialog showed, which are whole minutes, so an interval with seconds stays as
/// the router keeps it.
///
/// # Errors
///
/// Each value that breaks its rule, at its field.
pub(in crate::system_pages) fn checked(
    draft: &Draft,
    typed: Entry,
    current: Option<&Profile>,
) -> Result<Parsed, Invalid> {
    let adding = current.is_none();
    let mut findings: Vec<(&'static str, MessageKey)> = Vec::new();
    let name = ProfileName::parse(&draft.name);
    if name.is_none() {
        findings.push(("name", keys::WEB_DDNS_ERROR_NAME));
    }
    let domain = optional(&draft.domain).map(DomainName::parse);
    if domain.as_ref().is_some_and(Option::is_none) || (adding && domain.is_none()) {
        findings.push(("domain", keys::WEB_DDNS_ERROR_DOMAIN));
    }
    let username = optional(&draft.username).map(AccountName::parse);
    if username.as_ref().is_some_and(Option::is_none) {
        findings.push(("username", keys::WEB_DDNS_ERROR_USERNAME));
    }
    let url = optional(&draft.url).map(UpdateUrl::parse);
    if url.as_ref().is_some_and(Option::is_none) {
        findings.push(("url", keys::WEB_DDNS_ERROR_URL));
    }
    let service = match (adding, draft.service.as_str()) {
        (false, "") => Wanted::Keep,
        (false, NO_SERVICE) => Wanted::Clear,
        (true, "" | NO_SERVICE) => {
            findings.push(("service", keys::WEB_DDNS_ERROR_SERVICE));
            Wanted::Keep
        }
        (_, text) => Wanted::Set(text.to_owned()),
    };
    let interval = interval_wanted(draft, current).unwrap_or_else(|()| {
        findings.push(("days", keys::WEB_DDNS_ERROR_INTERVAL));
        Wanted::Keep
    });
    let password = match typed {
        Entry::New(secret) => Some(secret),
        Entry::Keep => None,
        Entry::Mismatch => {
            findings.push((REPEAT, keys::WEB_SECRET_MISMATCH));
            None
        }
    };
    if password.is_some() && draft.username.is_empty() {
        findings.push(("username", keys::WEB_DDNS_ERROR_ACCOUNT));
    }
    match (name, findings.is_empty()) {
        (Some(found), true) => Ok(Parsed {
            name: found,
            service,
            domain: domain.flatten(),
            username: username.flatten(),
            url: url.flatten(),
            send_address: draft.send_address,
            interval,
            password,
        }),
        _ => Err(Invalid::from(findings)),
    }
}

/// What the interval typed in `draft` asks of the profile `current`.
///
/// It keeps the interval when its fields are as the dialog showed them (or empty for a
/// profile with none), clears it when they are empty, and else sets it.
///
/// # Errors
///
/// Parts that are not an interval of at least a minute within its ranges.
fn interval_wanted(draft: &Draft, current: Option<&Profile>) -> Result<Wanted<Interval>, ()> {
    if current.is_some_and(|profile| Draft::of(profile).interval == draft.interval) {
        return Ok(Wanted::Keep);
    }
    if draft.interval.iter().all(String::is_empty) {
        return Ok(if current.is_some() {
            Wanted::Clear
        } else {
            Wanted::Keep
        });
    }
    let part = |text: &String| {
        text.parse::<u32>()
            .ok()
            .or_else(|| text.is_empty().then_some(0))
    };
    match draft
        .interval
        .iter()
        .map(part)
        .collect::<Option<Vec<u32>>>()
        .as_deref()
    {
        Some(&[days, hours, minutes]) => Interval::new(days, hours, minutes, 0)
            .map(Wanted::Set)
            .ok_or(()),
        _ => Err(()),
    }
}
