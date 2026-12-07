//! The typed values of the segment options page that more than one setting checks: a router
//! name, an on or off choice, the kind of content filter and an IPv6 subnet.

use kcc_domain::{
    dns::configured::FilterKind,
    segments::options::model::{IgmpRole, IgmpVersion, Ipv6Mode, Ipv6Subnet},
};
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_rci::ObjectName;

use super::option_fields::NAME_CHARS;
use crate::page_kit::{request::Params, submit::Invalid};

/// `text` as one router object name, trimmed, when it is 1 to 64 characters of one.
pub(super) fn object(text: &str) -> Option<ObjectName> {
    let value = text.trim();
    (value.chars().count() <= NAME_CHARS)
        .then(|| value.parse().ok())
        .flatten()
}

/// The choice `field` posts as `on` or `off`, in any letter case, or the finding at its field:
/// a word that is neither is refused, never taken for off.
///
/// # Errors
///
/// Returns the finding for a word that is neither.
pub(super) fn toggle(params: &Params, field: &'static str) -> Result<bool, Invalid> {
    match params.text(field).to_ascii_lowercase().as_str() {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(Invalid::at(field, keys::WEB_ROUTING_ERROR_CHOICE)),
    }
}

/// The IGMP version the request names (`auto` leaves the router to negotiate), or the finding
/// at its field for any other word.
///
/// # Errors
///
/// Returns the finding for a word that is no version.
pub(super) fn version(params: &Params) -> Result<Option<IgmpVersion>, Invalid> {
    match params.text("version").to_ascii_lowercase().as_str() {
        "auto" => Ok(None),
        "igmp-v1" => Ok(Some(IgmpVersion::V1)),
        "igmp-v2" => Ok(Some(IgmpVersion::V2)),
        _ => Err(Invalid::at("version", keys::WEB_ROUTING_ERROR_CHOICE)),
    }
}

/// The IGMP role the request names, or the finding at its field for any other word.
///
/// # Errors
///
/// Returns the finding for a word that is no role.
pub(super) fn role(params: &Params) -> Result<IgmpRole, Invalid> {
    match params.text("role").to_ascii_lowercase().as_str() {
        "upstream" => Ok(IgmpRole::Upstream),
        "downstream" => Ok(IgmpRole::Downstream),
        "fork" => Ok(IgmpRole::Fork),
        _ => Err(Invalid::at("role", keys::WEB_ROUTING_ERROR_CHOICE)),
    }
}

/// The kind of content filter the request names: `profile` or `preset`.
pub(super) fn filter_kind(params: &Params) -> Option<FilterKind> {
    FilterKind::from_word(params.text("kind"))
}

/// The kind of content filter the request names, or the finding at its field: a kind that is
/// neither `profile` nor `preset` is refused, never taken for a profile.
///
/// # Errors
///
/// Returns the finding for a `kind` that names neither.
pub(super) fn required_kind(params: &Params) -> Result<FilterKind, Invalid> {
    filter_kind(params).ok_or_else(|| Invalid::at("kind", keys::WEB_ROUTING_ERROR_CHOICE))
}

/// The typed IPv6 subnet, or each finding at its field.
///
/// # Errors
///
/// Returns the findings for a name or bind that is not a router name, and a number or prefix
/// length out of range.
pub(super) fn ipv6_subnet(params: &Params) -> Result<Ipv6Subnet, Invalid> {
    let mut findings = Vec::new();
    let name = object(params.text("name"));
    let bind = object(params.text("bind"));
    if name.is_none() {
        findings.push(("name", keys::WEB_OPTIONS_ERROR_NAME));
    }
    if bind.is_none() {
        findings.push(("bind", keys::WEB_OPTIONS_ERROR_NAME));
    }
    let optional =
        |field: &'static str, bound: (u32, u32), rule: MessageKey, found: &mut Vec<_>| {
            let text = params.text(field).trim();
            if text.is_empty() {
                return None;
            }
            let parsed = text
                .parse::<u32>()
                .ok()
                .filter(|number| (bound.0..=bound.1).contains(number));
            if parsed.is_none() {
                found.push((field, rule));
            }
            parsed
        };
    let prefix = optional(
        "prefix_length",
        (1, 128),
        keys::WEB_OPTIONS_ERROR_PREFIX,
        &mut findings,
    );
    let delegate = optional(
        "delegate",
        (0, 0xFFFF),
        keys::WEB_OPTIONS_ERROR_NUMBER,
        &mut findings,
    );
    let number = optional(
        "number",
        (0, 0xFFFF),
        keys::WEB_OPTIONS_ERROR_NUMBER,
        &mut findings,
    );
    let mode = match params.text("mode").trim().to_ascii_lowercase().as_str() {
        "" => None,
        "slaac" => Some(Ipv6Mode::Slaac),
        "dhcp" => Some(Ipv6Mode::Dhcp),
        _ => {
            findings.push(("mode", keys::WEB_ROUTING_ERROR_CHOICE));
            None
        }
    };
    let (Some(subnet_name), Some(subnet_bind)) = (name, bind) else {
        return Err(Invalid::from(findings));
    };
    if !findings.is_empty() {
        return Err(Invalid::from(findings));
    }
    let mut subnet = Ipv6Subnet::new(subnet_name, subnet_bind);
    subnet.mode = mode;
    subnet.prefix_length = prefix.and_then(|length| u8::try_from(length).ok());
    subnet.delegate = delegate.and_then(|found| u16::try_from(found).ok());
    subnet.number = number.and_then(|found| u16::try_from(found).ok());
    Ok(subnet)
}
