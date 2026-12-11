//! The planner of a setting: its value checked once for the Web, the CLI and MCP, the line the
//! catalog validates, the risk of what the value opens and the read-back beside it.

use kcc_catalog::Risk;
use serde_json::{Map, Value};

use super::{
    mount::Mount,
    plan::{at_least, require},
    setting::{Kind, Setting, TEXT_BYTES},
    state,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    interfaces::listed,
    ntce::line::{around, bound, invalid, one},
};

/// A setting's value as the planner has checked it.
struct Checked {
    /// The words the line carries after the setting's own.
    words: Vec<String>,
    /// The value itself, for a line that carries free text.
    text: Option<String>,
    /// Whether the value opens the application to more of the network.
    exposes: bool,
}

/// The port `text` is, 1 to 65535, written in digits only.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for anything else.
fn port(text: &str) -> Result<u16> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match text.parse::<u16>() {
        Ok(found) if digits && found != 0 => Ok(found),
        Ok(_) | Err(_) => Err(invalid("value")),
    }
}

/// The value `typed` as the setting `setting` takes it.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a value of the wrong shape or one the router does not
/// accept, [`DomainError::InvalidCliToken`] for a place that is not one safe word,
/// [`DomainError::ItemAbsent`] for an interface the router does not list and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request.
async fn checked(router: &RouterCtx, setting: Setting, typed: &str) -> Result<Checked> {
    let plain = |words: Vec<String>, exposes: bool| Checked {
        words,
        text: None,
        exposes,
    };
    match setting.kind() {
        Kind::Port => Ok(plain(vec![port(typed)?.to_string()], false)),
        Kind::PortPublic => {
            let mut parts = typed.split_whitespace();
            let number = port(parts.next().unwrap_or_default())?;
            let public = match parts.next() {
                None => false,
                Some(word) if word.eq_ignore_ascii_case("public") => true,
                Some(_) => return Err(invalid("value")),
            };
            if parts.next().is_some() {
                return Err(invalid("value"));
            }
            let mut words = vec![number.to_string()];
            if public {
                words.push("public".to_owned());
            }
            Ok(plain(words, public))
        }
        Kind::Word(allowed) => {
            let word = allowed
                .iter()
                .find(|known| known.eq_ignore_ascii_case(typed))
                .ok_or_else(|| invalid("value"))?;
            Ok(plain(vec![(*word).to_owned()], false))
        }
        Kind::Text => {
            if typed.is_empty() || typed.len() > TEXT_BYTES {
                return Err(invalid("value"));
            }
            Ok(Checked {
                words: vec![cli_token::quoted_text(typed)?],
                text: Some(typed.to_owned()),
                exposes: false,
            })
        }
        Kind::Interface => {
            let row = listed::read(router).await?.row(typed)?;
            Ok(plain(vec![row.id.to_string()], true))
        }
        Kind::Mount => Ok(plain(vec![Mount::parse(typed)?.word().to_owned()], false)),
    }
}

/// The lines of the setting's family and how many leading words of its line name it.
fn scope(setting: Setting) -> (&'static [&'static str], usize) {
    let words = setting.words();
    (
        words.split_last().map_or(words, |(_last, family)| family),
        words.len(),
    )
}

/// Plans setting `setting` to the value `typed`.
///
/// A value that opens the application to more of the network (an interface to listen on, a remote
/// control open to the Internet) is a management change: confirmed and run under the router's
/// recovery timer. The catalog classes every `ip http` line, `WebDAV`'s level included, as one.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for an application the router lacks and for a value the
/// setting does not take, [`DomainError::ItemAbsent`] for an interface the router does not list,
/// [`DomainError::InvalidCliToken`] for a place that is not one safe word, and the read's errors.
// NOT cancel-safe: see [`checked`].
pub(super) async fn plan(router: &RouterCtx, setting: Setting, typed: &str) -> Result<ChangeOp> {
    require(router, setting.app())?;
    let value = checked(router, setting, typed).await?;
    let path = setting.words().join(" ");
    let line = format!("{path} {}", value.words.join(" "));
    let planned = match &value.text {
        Some(text) => {
            let argument = setting.words().last().copied().unwrap_or_default();
            let body = Value::Object(Map::from_iter([(
                argument.to_owned(),
                Value::String(text.clone()),
            )]));
            bound(router, &path, &body, line)?
        }
        None => one(router, &line)?,
    };
    let operation = if value.exposes {
        at_least(planned, Risk::Management)
    } else {
        planned
    };
    let (family, identity) = scope(setting);
    around(router, operation, family, identity).await
}

/// Whether the router's catalog has a `no` form that returns `setting` to the router's default:
/// the answer is the planner's own, so a control is offered only for a change that can be planned.
pub(super) fn can_reset(router: &RouterCtx, setting: Setting) -> bool {
    one(router, &format!("no {}", setting.words().join(" "))).is_ok()
}

/// Plans returning `setting` to the router's default: its `no` form.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router holds no value for it,
/// [`DomainError::Validation`] for an application the router lacks and for a setting the catalog
/// has no `no` form of, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn reset(router: &RouterCtx, setting: Setting) -> Result<ChangeOp> {
    require(router, setting.app())?;
    let held = state::configuration(router).await?;
    let _held: String = held.value(setting).ok_or(DomainError::ItemAbsent)?;
    let operation = one(router, &format!("no {}", setting.words().join(" ")))?;
    let (family, identity) = scope(setting);
    around(router, operation, family, identity).await
}
