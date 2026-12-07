//! The options of a dynamic DNS profile and the one CLI line that sets or clears each.
//!
//! A line names its profile in full (`dyndns profile <name> domain <value>`), so a profile
//! needs no line of its own to exist: its first option creates it. Every line is validated
//! by the catalog before it is built, and read back from the running configuration, which
//! keeps a profile as a context: the exact line under the exact profile name.

use alloc::{format, vec};

use kcc_app::workflow::{CliCommand as ValidatedCli, VerificationSpec};
use secrecy::SecretString;
use serde_json::{Value, json};

use super::values::{AccountName, DomainName, Interval, ProfileName, UpdateUrl};
use crate::{
    DomainError, Result, RouterCtx, cli_token::quoted_text, planning::validate,
    verification::config_spec,
};

/// An option of a profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Field {
    /// The service the profile updates (`type`).
    Service,
    /// The domain name.
    Domain,
    /// The account name.
    Username,
    /// The password.
    Password,
    /// The update URL of a custom service.
    Url,
    /// Whether the router sends its address in the update request.
    SendAddress,
    /// How often the profile updates.
    UpdateInterval,
}

impl Field {
    /// Every option, in the order a profile is built.
    pub const ALL: [Self; 7] = [
        Self::Url,
        Self::Username,
        Self::Password,
        Self::UpdateInterval,
        Self::Domain,
        Self::SendAddress,
        Self::Service,
    ];

    /// The catalog command of the option.
    #[inline]
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Service => "dyndns profile type",
            Self::Domain => "dyndns profile domain",
            Self::Username => "dyndns profile username",
            Self::Password => "dyndns profile password",
            Self::Url => "dyndns profile url",
            Self::SendAddress => "dyndns profile send-address",
            Self::UpdateInterval => "dyndns profile update-interval",
        }
    }

    /// The option's keyword in the profile's context.
    #[inline]
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Service => "type",
            Self::Domain => "domain",
            Self::Username => "username",
            Self::Password => "password",
            Self::Url => "url",
            Self::SendAddress => "send-address",
            Self::UpdateInterval => "update-interval",
        }
    }
}

/// A value an option is set to.
#[derive(Debug)]
#[non_exhaustive]
pub enum Setting {
    /// The service, by the word of the router's catalog (matched in any letter case).
    Service(String),
    /// The domain name.
    Domain(DomainName),
    /// The account name.
    Username(AccountName),
    /// The password, held only in protected storage.
    Password(SecretString),
    /// The update URL.
    Url(UpdateUrl),
    /// The router sends its address in the update request.
    SendAddress,
    /// The update interval.
    UpdateInterval(Interval),
}

impl Setting {
    /// Whether the value is free text, which a line quotes, rather than a keyword or number.
    const fn is_text(&self) -> bool {
        matches!(self, Self::Domain(_) | Self::Username(_) | Self::Url(_))
    }

    /// The option the value is for.
    #[inline]
    #[must_use]
    pub const fn field(&self) -> Field {
        match self {
            Self::Service(_) => Field::Service,
            Self::Domain(_) => Field::Domain,
            Self::Username(_) => Field::Username,
            Self::Password(_) => Field::Password,
            Self::Url(_) => Field::Url,
            Self::SendAddress => Field::SendAddress,
            Self::UpdateInterval(_) => Field::UpdateInterval,
        }
    }
}

/// One line of a profile and what must be true of the running configuration after it.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "a line is private to the profile plans and the addition; they read it beside it"
)]
pub(super) struct Line {
    /// The command to send.
    pub(super) command: ValidatedCli,
    /// The read-back of the line, from the running configuration.
    pub(super) verify: Vec<VerificationSpec>,
}

/// The words of the profile `name` and of the option `keyword` under it.
fn words(name: &ProfileName, keyword: &str, tail: &[String]) -> Vec<Value> {
    ["dyndns", "profile", name.as_str(), keyword]
        .into_iter()
        .map(|word| json!(word))
        .chain(tail.iter().map(|word| json!(word)))
        .collect()
}

/// A read-back of the running configuration: the words present, or absent. A failure names
/// the profile and the option, never a value.
pub(super) fn config(expected: Vec<Value>, present: bool) -> VerificationSpec {
    config_spec(expected, 4, present)
}

/// The service `text` names, spelled as the router's catalog spells it.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog knows no such service.
pub(super) fn service(router: &RouterCtx, text: &str) -> Result<String> {
    let spelled = text.to_ascii_lowercase();
    drop(validate(
        router,
        Field::Service.path(),
        &json!({"type": spelled}),
    )?);
    Ok(spelled)
}

/// The line that clears the option `field` of the profile `name`, with its read-back.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line.
pub(super) fn clear_line(router: &RouterCtx, name: &ProfileName, field: Field) -> Result<Line> {
    let command = ValidatedCli::new(
        format!("no dyndns profile {name} {}", field.keyword()),
        validate(router, field.path(), &json!({"no": true}))?,
    )?;
    let verify = vec![config(words(name, field.keyword(), &[]), false)];
    Ok(Line { command, verify })
}

/// The line that sets an option of the profile `name` to `setting`, with its read-back.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line and
/// [`DomainError::InvalidCliToken`] when a value cannot be one CLI word.
pub(super) fn set_line(router: &RouterCtx, name: &ProfileName, setting: &Setting) -> Result<Line> {
    if let Setting::Password(secret) = setting {
        return password(router, name, secret);
    }
    let (body, tail) = body_and_tail(router, setting)?;
    let keyword = setting.field().keyword();
    let text = if setting.is_text() {
        tail.iter()
            .map(|word| quoted_text(word))
            .collect::<Result<Vec<_>>>()?
            .join(" ")
    } else {
        tail.join(" ")
    };
    let line = format!("dyndns profile {name} {keyword} {text}")
        .trim_end()
        .to_owned();
    let command = ValidatedCli::new(line, validate(router, setting.field().path(), &body)?)?;
    let verify = vec![config(words(name, keyword, &tail), true)];
    Ok(Line { command, verify })
}

/// The request body of `setting` and the words that follow its keyword.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a service the catalog does not know.
fn body_and_tail(router: &RouterCtx, setting: &Setting) -> Result<(Value, Vec<String>)> {
    Ok(match setting {
        Setting::Service(text) => {
            let spelled = service(router, text)?;
            (json!({"type": spelled}), vec![spelled])
        }
        Setting::Domain(domain) => (
            json!({"domain": domain.as_str()}),
            vec![domain.as_str().to_owned()],
        ),
        Setting::Username(user) => (
            json!({"username": user.as_str()}),
            vec![user.as_str().to_owned()],
        ),
        Setting::Url(url) => (json!({"url": url.as_str()}), vec![url.as_str().to_owned()]),
        Setting::SendAddress => (json!({}), Vec::new()),
        Setting::UpdateInterval(interval) => (
            json!({
                "days": interval.days,
                "hours": interval.hours,
                "minutes": interval.minutes,
                "seconds": interval.seconds,
            }),
            interval.words().to_vec(),
        ),
        Setting::Password(_) => return Err(DomainError::InvalidResponse),
    })
}

/// The line that sets the password of the profile `name`, the password held only in
/// protected storage and read back as stored and different from the one before.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a password that is empty, over 256 bytes or holds
/// a control character, and [`DomainError::InvalidCliToken`] when it cannot be one CLI word.
fn password(router: &RouterCtx, name: &ProfileName, secret: &SecretString) -> Result<Line> {
    let request = router
        .catalog
        .validate_secret(
            Field::Password.path(),
            "password",
            SecretString::from(secrecy::ExposeSecret::expose_secret(secret).to_owned()),
        )
        .map_err(|issues| DomainError::Validation { issues })?;
    let command = ValidatedCli::from_template(
        request,
        &format!("dyndns profile {name} password {{/password}}"),
    )
    .map_err(|_error| DomainError::InvalidCliToken)?;
    let verify = vec![VerificationSpec::replaced(format!(
        "dyndns profile {name} password"
    ))];
    Ok(Line { command, verify })
}
