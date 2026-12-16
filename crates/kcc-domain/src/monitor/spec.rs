//! The validated lines of a capture rule.
//!
//! Every field is parsed here, once, before any request: the Web, the CLI and the MCP tools
//! hand over the text they were given and get the same refusals. A capture is never
//! unbounded: a rule that is started must carry a duration or a size (see
//! [`crate::monitor::plan::plan_start`]), and every bound below is the most a rule may ask for. The
//! storage directory is not a field: the catalog cannot build `output-directory` (its
//! synopsis lists the argument twice), and the directory is device-bound.

use serde::Serialize;

use crate::{Result, system::setting::invalid};

/// The most a capture may write, in kilobytes (1 GiB).
pub const MAX_CAPTURE_KB: u32 = 0x10_0000;

/// The largest capture buffer, in kilobytes (64 MiB).
pub const MAX_BUFFER_KB: u32 = 0x1_0000;

/// The longest capture, in milliseconds (one hour).
pub const MAX_TIMEOUT_MS: u32 = 3_600_000;

/// The frame sizes a rule may keep, in bytes.
const FRAME_BYTES: (u32, u32) = (64, 0xFFFF);

/// The longest packet filter, in bytes.
const MAX_FILTER_BYTES: usize = 200;

/// The direction of the captured frames. The words are the ones the router's command takes;
/// no capture of the router lists them, so they are assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Direction {
    /// Frames the interface receives.
    In,
    /// Frames the interface sends.
    Out,
    /// Both.
    Both,
}

impl Direction {
    /// Every direction, in the order a picker lists them.
    pub const ALL: [Self; 3] = [Self::Both, Self::In, Self::Out];

    /// The router's word.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
            Self::Both => "both",
        }
    }

    /// The direction the router's `word` names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|direction| direction.word().eq_ignore_ascii_case(word))
    }
}

/// A whole number of `text` within `bounds`, or the refusal of `field`.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] naming `field` for text that is not a number of
/// the range.
fn within(text: &str, bounds: (u32, u32), field: &str) -> Result<u32> {
    text.trim()
        .parse::<u32>()
        .ok()
        .filter(|number| (bounds.0..=bounds.1).contains(number))
        .ok_or_else(|| invalid(field))
}

/// The text a rule's text field takes: ASCII printable characters of `allowed` only.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] naming `field` for blank, overlong text or a
/// character `allowed` refuses.
fn printable(text: &str, longest: usize, allowed: fn(char) -> bool, field: &str) -> Result<String> {
    if text.trim().is_empty() || text.len() > longest || !text.chars().all(allowed) {
        return Err(invalid(field));
    }
    Ok(text.to_owned())
}

/// A capture rule's fields, validated.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the type is the vocabulary the Web, CLI and MCP front ends use"
)]
pub struct RuleSpec {
    /// The direction of the captured frames.
    direction: Option<Direction>,
    /// The capture buffer, in kilobytes.
    buffer_kb: Option<u32>,
    /// The most data one capture writes, in kilobytes.
    capture_kb: Option<u32>,
    /// How long one capture runs, in milliseconds.
    timeout_ms: Option<u32>,
    /// The largest frame kept, in bytes.
    frame_bytes: Option<u32>,
    /// The packet filter program.
    filter: Option<String>,
    /// Whether to listen in promiscuous mode.
    promiscuous: bool,
    /// Whether to listen in monitor mode.
    monitor_mode: bool,
}

/// The text of a rule's fields as a surface received it; [`RuleSpec::parse`] validates it.
#[derive(Clone, Copy, Debug, Default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a bag of the text a surface was given: callers build it with the update syntax"
)]
pub struct RawRule<'text> {
    /// `in`, `out` or `both`.
    pub direction: Option<&'text str>,
    /// The buffer in kilobytes.
    pub buffer_kb: Option<&'text str>,
    /// The size bound in kilobytes.
    pub capture_kb: Option<&'text str>,
    /// The duration bound in milliseconds.
    pub timeout_ms: Option<&'text str>,
    /// The largest frame in bytes.
    pub frame_bytes: Option<&'text str>,
    /// The packet filter program.
    pub filter: Option<&'text str>,
    /// Promiscuous mode on.
    pub promiscuous: bool,
    /// Monitor mode on.
    pub monitor_mode: bool,
}

impl RuleSpec {
    /// Validates the fields of `raw`; a field that is `None` stays as the router has it.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::Validation`] naming the field that is out of its bound (a size
    /// over its maximum, a duration over an hour, an unknown direction, a filter
    /// with a character a router line cannot carry safely) or when no field is given.
    #[inline]
    pub fn parse(raw: &RawRule<'_>) -> Result<Self> {
        let spec = Self {
            direction: raw
                .direction
                .map(|word| Direction::from_word(word).ok_or_else(|| invalid("direction")))
                .transpose()?,
            buffer_kb: raw
                .buffer_kb
                .map(|text| within(text, (1, MAX_BUFFER_KB), "buffer-size"))
                .transpose()?,
            capture_kb: raw
                .capture_kb
                .map(|text| within(text, (1, MAX_CAPTURE_KB), "capture-size"))
                .transpose()?,
            timeout_ms: raw
                .timeout_ms
                .map(|text| within(text, (1, MAX_TIMEOUT_MS), "timeout"))
                .transpose()?,
            frame_bytes: raw
                .frame_bytes
                .map(|text| within(text, FRAME_BYTES, "max-frame-size"))
                .transpose()?,
            filter: raw
                .filter
                .map(|text| {
                    printable(
                        text,
                        MAX_FILTER_BYTES,
                        |character| {
                            character.is_ascii_alphanumeric()
                                || " .:_/()!<>=&|^%*+-[]".contains(character)
                        },
                        "filter",
                    )
                })
                .transpose()?,
            promiscuous: raw.promiscuous,
            monitor_mode: raw.monitor_mode,
        };
        if spec.is_empty() {
            return Err(invalid("rule"));
        }
        Ok(spec)
    }

    /// Whether the rule sets nothing.
    const fn is_empty(&self) -> bool {
        self.direction.is_none()
            && self.buffer_kb.is_none()
            && self.capture_kb.is_none()
            && self.timeout_ms.is_none()
            && self.frame_bytes.is_none()
            && self.filter.is_none()
            && !self.promiscuous
            && !self.monitor_mode
    }

    /// The packet filter program, which is sent as a quoted word of its own request.
    pub(super) fn filter(&self) -> Option<&str> {
        self.filter.as_deref()
    }

    /// The rule's single-word CLI lines below `base` (`monitor capture interface <name>`), in
    /// the order the router prints them; the filter is not one of them.
    pub(super) fn lines(&self, base: &str) -> Vec<String> {
        let numbers = [
            ("buffer-size", self.buffer_kb),
            ("capture-size", self.capture_kb),
            ("max-frame-size", self.frame_bytes),
            ("timeout", self.timeout_ms),
        ];
        let mut lines: Vec<String> = numbers
            .into_iter()
            .filter_map(|(field, number)| number.map(|value| format!("{base} {field} {value}")))
            .collect();
        if let Some(direction) = self.direction {
            lines.push(format!("{base} direction {}", direction.word()));
        }
        for (field, on) in [
            ("promisc-mode", self.promiscuous),
            ("rfmon-mode", self.monitor_mode),
        ] {
            if on {
                lines.push(format!("{base} {field}"));
            }
        }
        lines
    }
}
