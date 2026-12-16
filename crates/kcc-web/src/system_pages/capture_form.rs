//! The capture rule's dialog and how a submitted form becomes a rule.
//!
//! The fields are text here and the monitor domain validates every one of them, so the Web,
//! the CLI and the MCP tool refuse the same values.

use kcc_catalog::ValidationIssue;
use kcc_domain::{
    DomainError,
    monitor::spec::{Direction, RawRule, RuleSpec},
};
use kcc_i18n::{keys, locale::Locale};

use crate::page_kit::{
    form::{Choice, FormDialog, Input},
    request::Params,
    submit::Invalid,
};

/// Whether a checkbox of `params` is set.
fn on(params: &Params, name: &str) -> bool {
    params.get(name).is_some_and(|value| !value.is_empty())
}

/// The rule dialog on `router`, naming `interface` to start with.
pub(super) fn dialog(router: &str, locale: Locale, interface: &str) -> FormDialog {
    let number = |name: &'static str, label| {
        Input::new(name, label, String::new())
            .optional()
            .max_chars(8)
            .rule(keys::WEB_CAPTURE_FIELD_ERROR)
    };
    FormDialog::new(
        locale,
        keys::WEB_CAPTURE_SET_TITLE,
        format!("/ui/r/{router}/system/capture/rule"),
    )
    .refusing_in_dialog()
    .intro(keys::WEB_CAPTURE_SET_TEXT)
    .with_input(
        Input::new("name", keys::WEB_CAPTURE_INTERFACE, interface.to_owned())
            .max_chars(64)
            .help(keys::WEB_CAPTURE_INTERFACE_HELP),
    )
    .with_input(
        Input::new("direction", keys::WEB_CAPTURE_DIRECTION, String::new())
            .optional()
            .select(
                Direction::ALL
                    .into_iter()
                    .map(|found| Choice::plain(found.word()))
                    .collect(),
            ),
    )
    .with_input(number("buffer_kb", keys::WEB_CAPTURE_BUFFER))
    .with_input(number("capture_kb", keys::WEB_CAPTURE_SIZE))
    .with_input(number("timeout_ms", keys::WEB_CAPTURE_TIMEOUT).help(keys::WEB_CAPTURE_BOUND_HELP))
    .with_input(number("frame_bytes", keys::WEB_CAPTURE_FRAME))
    .with_input(
        Input::new("filter", keys::WEB_CAPTURE_FILTER, String::new())
            .optional()
            .max_chars(200)
            .mono(),
    )
    .with_input(Input::check(
        "promiscuous",
        keys::WEB_CAPTURE_PROMISCUOUS,
        false,
    ))
    .with_input(Input::check(
        "monitor_mode",
        keys::WEB_CAPTURE_MONITOR_MODE,
        false,
    ))
}

/// The text of `name` when it is not empty.
fn given<'params>(params: &'params Params, name: &str) -> Option<&'params str> {
    Some(params.text(name).trim()).filter(|text| !text.is_empty())
}

/// The rule the submitted `params` ask for.
///
/// # Errors
///
/// Returns the finding of a rule the domain refuses: a field outside its bound, or no field
/// at all.
pub(super) fn check(params: &Params) -> Result<RuleSpec, Invalid> {
    RuleSpec::parse(&RawRule {
        direction: given(params, "direction"),
        buffer_kb: given(params, "buffer_kb"),
        capture_kb: given(params, "capture_kb"),
        timeout_ms: given(params, "timeout_ms"),
        frame_bytes: given(params, "frame_bytes"),
        filter: given(params, "filter"),
        promiscuous: on(params, "promiscuous"),
        monitor_mode: on(params, "monitor_mode"),
    })
    .map_err(|refusal| Invalid::at(field_of(&refusal), keys::WEB_CAPTURE_FIELD_ERROR))
}

/// The dialog field the domain's refusal names; a rule that sets nothing is shown at the
/// duration, the first bound a capture needs.
fn field_of(refusal: &DomainError) -> &'static str {
    let DomainError::Validation { issues } = refusal else {
        return "timeout_ms";
    };
    let named = issues.iter().find_map(|issue| {
        if let ValidationIssue::InvalidValue { field } = issue {
            Some(field.as_str())
        } else {
            None
        }
    });
    named.map_or("timeout_ms", |field| match field {
        "buffer-size" => "buffer_kb",
        "capture-size" => "capture_kb",
        "max-frame-size" => "frame_bytes",
        "direction" => "direction",
        "filter" => "filter",
        _ => "timeout_ms",
    })
}
