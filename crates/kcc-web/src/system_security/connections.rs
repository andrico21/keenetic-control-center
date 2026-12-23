//! The connection limits panel of the security page.
//!
//! It shows the state of the router's protection against connection floods
//! (`ip conntrack lockout`) and the connections it counts. The settings themselves are
//! changed with the other system options on the general page.

use kcc_domain::{RouterCtx, system::conntrack};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

/// The panel, localized.
#[derive(Debug, Clone, Default)]
pub(crate) struct Connections {
    /// Each label with its value, in page order; none when the read failed.
    rows: Vec<(String, String)>,
    /// The page that changes the settings.
    settings: String,
}

impl Connections {
    /// Each label with its value; empty when the router did not answer, which the panel says.
    pub(crate) fn rows(&self) -> &[(String, String)] {
        &self.rows
    }

    /// The address of the page that changes the settings.
    pub(crate) fn settings(&self) -> &str {
        &self.settings
    }

    /// Reads the panel of the router of `domain`, none for a router that reports no state.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(domain: &RouterCtx, locale: Locale, router: &str) -> Option<Self> {
        let settings = format!("/ui/r/{router}/system/general");
        let state = match conntrack::read(domain).await {
            Ok(found) => found.lockout?,
            Err(_) => {
                return Some(Self {
                    settings,
                    ..Self::default()
                });
            }
        };
        let say = |key: MessageKey| tr(locale, key, None);
        let flag = |value: Option<bool>, on: MessageKey, off: MessageKey| {
            say(value.map_or(keys::WEB_KIT_NOT_REPORTED, |set| if set { on } else { off }))
        };
        let number = |value: Option<u64>| {
            value.map_or_else(
                || say(keys::WEB_KIT_NOT_REPORTED),
                |count| count.to_string(),
            )
        };
        let usage = state.usage.unwrap_or_default();
        let mut rows = vec![
            (
                say(keys::WEB_SYSTEM_SECURITY_PROTECTION),
                flag(
                    state.enabled,
                    keys::WEB_SYSTEM_SECURITY_PROTECTION_ON,
                    keys::WEB_SYSTEM_SECURITY_PROTECTION_OFF,
                ),
            ),
            (
                say(keys::WEB_SYSTEM_SECURITY_STATE),
                flag(
                    state.active,
                    keys::WEB_SYSTEM_SECURITY_STATE_ACTIVE,
                    keys::WEB_SYSTEM_SECURITY_STATE_INACTIVE,
                ),
            ),
        ];
        if state.active == Some(true) {
            rows.push((
                say(keys::WEB_SYSTEM_SECURITY_TIME_LEFT),
                number(state.time_left),
            ));
        }
        rows.extend(
            [
                (keys::WEB_SYSTEM_SECURITY_PUBLIC, usage.public),
                (keys::WEB_SYSTEM_SECURITY_PRIVATE, usage.private),
                (keys::WEB_SYSTEM_SECURITY_TOTAL, usage.total),
                (keys::WEB_SYSTEM_SECURITY_TABLE_SIZE, state.max_size),
            ]
            .map(|(key, value)| (say(key), number(value))),
        );
        Some(Self { rows, settings })
    }
}
