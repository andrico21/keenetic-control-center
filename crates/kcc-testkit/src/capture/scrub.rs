//! One raw answer anonymized into the text of its file.

use super::{Item, Raw, RawBody, Request};
use crate::{
    anonymize::{AnonymizeError, Anonymizer},
    saved_config,
};

/// Anonymizes one raw body, returning the file extension and content.
///
/// # Errors
///
/// The anonymizer's error; nothing is produced for that body.
pub(super) fn anonymize(
    anonymizer: &mut Anonymizer,
    item: &Item,
    raw: &RawBody,
) -> Result<(&'static str, String), AnonymizeError> {
    match &raw.0 {
        Raw::Json(value) => {
            let scrubbed = match &item.request {
                Request::Show("show/schedule") => anonymizer.schedules(value)?,
                request if request.lists_wlans() => anonymizer.wlans(value)?,
                Request::Show("show/components/status" | "show/components/pending")
                | Request::Continued("components/list" | "components/preview", _, _) => {
                    anonymizer.components(value)?
                }
                Request::Show(_)
                | Request::Get(_)
                | Request::Root
                | Request::RunningConfig
                | Request::StartupConfig
                | Request::ShowRc(_)
                | Request::ShowLog
                | Request::Continued(..)
                | Request::InterfaceStat(_)
                | Request::Path(_) => anonymizer.json(value)?,
            };
            let mut text = serde_json::to_string_pretty(&scrubbed)
                .unwrap_or_else(|_error| scrubbed.to_string());
            text.push('\n');
            Ok(("json", text))
        }
        Raw::Text(text) => Ok(("txt", anonymizer.text(text)?)),
        Raw::Config(text) => {
            let config = anonymizer.config(text)?;
            if item.request == Request::StartupConfig {
                return Ok(("txt", saved_config::reseal(&config)?));
            }
            Ok(("txt", config))
        }
    }
}
