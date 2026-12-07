//! The CLI lines of validated DNS requests, in the catalog's word order.

use alloc::{format, vec};

use kcc_catalog::ValidatedRequest;
use serde_json::Value;

use crate::{DomainError, Result, cli_token, request_words::negated};

/// The CLI line of one validated DNS proxy request.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] for a path this module does not render, and
/// the refusals of the path's own renderer.
pub(super) fn validated(validated: &ValidatedRequest) -> Result<String> {
    let value = validated.value();
    match validated.path.as_str() {
        "dns-proxy tls upstream" => upstream(value, "dns-proxy tls upstream", tls_tail),
        "dns-proxy https upstream" => upstream(value, "dns-proxy https upstream", https_tail),
        "dns-proxy filter engine" => line_1(&validated.path, value, "engine"),
        "dns-proxy filter profile" => line_1(&validated.path, value, "name"),
        "object-group fqdn" => Ok(negated(value, line_1(&validated.path, value, "name")?)),
        "dns-proxy filter profile description" => Ok(format!(
            "dns-proxy filter profile {} description {}",
            required_text(value, "name")?,
            description(value)?
        )),
        "dns-proxy filter assign host preset" => host_assignment(&validated.path, value, "preset"),
        "dns-proxy filter assign host profile" => {
            host_assignment(&validated.path, value, "profile")
        }
        "dns-proxy filter assign interface preset"
        | "dns-proxy filter assign interface profile"
            if value.get("no").and_then(Value::as_bool) == Some(true) =>
        {
            Ok(negated(value, line_1(&validated.path, value, "interface")?))
        }
        "dns-proxy filter assign interface preset" => {
            line_2(&validated.path, value, "interface", "preset")
        }
        "dns-proxy filter assign interface profile" => {
            line_2(&validated.path, value, "interface", "profile")
        }
        "dns-proxy intercept enable" | "dns-proxy rebind-protect" => {
            Ok(negated(value, validated.path.clone()))
        }
        "dns-proxy max-ttl" => optional_line(&validated.path, value, "max-ttl"),
        "dns-proxy route object-group" => route(value),
        "ip name-server" => name_server(value),
        "ip host" => Ok(negated(
            value,
            line_2(&validated.path, value, "domain", "address")?,
        )),
        "nextdns assign" => nextdns(value),
        _ => Err(DomainError::InvalidResponse),
    }
}

/// `dns-proxy filter assign host <kind> <host> <name>`, or its removal, which names the
/// client only.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a field is missing or not one CLI word.
fn host_assignment(path: &str, value: &Value, kind: &str) -> Result<String> {
    if value.get("no").and_then(Value::as_bool) == Some(true) {
        return Ok(negated(value, line_1(path, value, "host")?));
    }
    line_2(path, value, "host", kind)
}

/// An encrypted upstream line: `path` and the key argument, then the arguments `tail`
/// adds; a removal (`no`) names the key arguments only.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a required field is missing or is not one
/// bare CLI word.
fn upstream(
    value: &Value,
    path: &str,
    tail: fn(&mut Vec<String>, &Value, bool) -> Result<()>,
) -> Result<String> {
    let removal = value.get("no").and_then(Value::as_bool) == Some(true);
    let mut parts = vec![path.to_owned()];
    tail(&mut parts, value, removal)?;
    Ok(negated(value, parts.join(" ")))
}

/// `dns-proxy tls upstream <address> [<port>] [sni <fqdn>] [spki <hash>] [on <interface>]
/// [domain <domain>]`; a removal keeps `<address> [<port>]`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a field is missing or not one CLI word.
fn tls_tail(parts: &mut Vec<String>, value: &Value, removal: bool) -> Result<()> {
    parts.push(required_text(value, "address")?);
    push_optional(parts, value, "port", None)?;
    if !removal {
        push_optional(parts, value, "fqdn", Some("sni"))?;
        push_optional(parts, value, "hash", Some("spki"))?;
        push_optional(parts, value, "interface", Some("on"))?;
        push_optional(parts, value, "domain", Some("domain"))?;
    }
    Ok(())
}

/// `dns-proxy https upstream <url> [<format>] [sni <hash>] [on <interface>] [domain
/// <domain>]`; a removal keeps `<url>`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a field is missing or not one CLI word.
fn https_tail(parts: &mut Vec<String>, value: &Value, removal: bool) -> Result<()> {
    parts.push(required_text(value, "url")?);
    if !removal {
        push_optional(parts, value, "format", None)?;
        push_optional(parts, value, "hash", Some("sni"))?;
        push_optional(parts, value, "interface", Some("on"))?;
        push_optional(parts, value, "domain", Some("domain"))?;
    }
    Ok(())
}

/// `ip name-server <address> [<domain> [on <interface>]]`, or its `no` form; an empty
/// domain (the router's own rows on an interface) is the word `""`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a field is missing or not one CLI word.
fn name_server(value: &Value) -> Result<String> {
    let mut parts = vec![
        "ip name-server".to_owned(),
        required_text(value, "address")?,
    ];
    let domain = value.get("domain").filter(|item| !item.is_null());
    let interface = value.get("interface").filter(|item| !item.is_null());
    if domain.is_some() || interface.is_some() {
        parts.push(match domain.and_then(Value::as_str) {
            Some("") | None => "\"\"".to_owned(),
            Some(text) => cli_token::token(text)?.to_owned(),
        });
    }
    push_optional(&mut parts, value, "interface", Some("on"))?;
    Ok(negated(value, parts.join(" ")))
}

/// The `dns-proxy route` line of `value`, or its `no` form.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a required field is missing or is not one
/// bare CLI word.
fn route(value: &Value) -> Result<String> {
    let mut parts = vec![
        "dns-proxy route object-group".to_owned(),
        required_text(value, "group")?,
    ];
    push_optional(&mut parts, value, "gateway", None)?;
    push_optional(&mut parts, value, "interface", None)?;
    Ok(negated(value, parts.join(" ")))
}

/// The `nextdns` line of `value`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a required field is missing or is not one
/// bare CLI word.
fn nextdns(value: &Value) -> Result<String> {
    let token = required_text(value, "token")?;
    Ok(if value.get("host").is_some() {
        format!("nextdns assign {} {token}", required_text(value, "host")?)
    } else {
        format!(
            "nextdns assign interface {} {token}",
            required_text(value, "iface")?
        )
    })
}

/// `path` followed by the required field `first` of `value`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the field is missing or is not one bare
/// CLI word.
fn line_1(path: &str, value: &Value, first: &str) -> Result<String> {
    Ok(format!("{path} {}", required_text(value, first)?))
}

/// `path` followed by the required fields `first` and `second` of `value`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a field is missing or is not one bare CLI
/// word.
fn line_2(path: &str, value: &Value, first: &str, second: &str) -> Result<String> {
    Ok(format!(
        "{path} {} {}",
        required_text(value, first)?,
        required_text(value, second)?
    ))
}

/// The free-text `description` field as one quoted CLI word.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when a reply or a plan does not have the
/// expected shape ([`DomainError::InvalidResponse`]).
fn description(value: &Value) -> Result<String> {
    cli_token::quoted_text(
        value
            .get("description")
            .and_then(Value::as_str)
            .ok_or(DomainError::InvalidResponse)?,
    )
}

/// `path` with the field `field` of `value`, or `no <path>` when `value` removes it.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the field is missing or is not one bare
/// CLI word.
fn optional_line(path: &str, value: &Value, field: &str) -> Result<String> {
    if value.get("no").and_then(Value::as_bool) == Some(true) {
        Ok(format!("no {path}"))
    } else {
        line_1(path, value, field)
    }
}

/// Appends the field `key` of `value`, after `prefix` when given, when the field is set.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the field is not one bare CLI word.
fn push_optional(
    parts: &mut Vec<String>,
    value: &Value,
    key: &str,
    prefix: Option<&str>,
) -> Result<()> {
    let Some(item) = value.get(key).filter(|item| !item.is_null()) else {
        return Ok(());
    };
    if let Some(keyword) = prefix {
        parts.push(keyword.to_owned());
    }
    parts.push(value_text(item)?);
    Ok(())
}

/// The `key` field as one bare CLI token.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]).
pub(super) fn required_text(value: &Value, key: &str) -> Result<String> {
    value_text(
        value
            .get(key)
            .filter(|item| !item.is_null())
            .ok_or(DomainError::InvalidResponse)?,
    )
}

/// A scalar as one bare CLI token; text that would split into more words is refused.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
fn value_text(value: &Value) -> Result<String> {
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), ToOwned::to_owned);
    cli_token::validate(&text)?;
    Ok(text)
}
