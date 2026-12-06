//! The IPv6 subnet dialog: the subnet named in the query with what the router has for it.

use kcc_i18n::keys;

use super::{Form, NAME_CHARS};
use crate::page_kit::form::{Choice, FormDialog, Input};

impl Form<'_> {
    /// The IPv6 subnet named in the query, with what the router has for it.
    pub(super) fn ipv6_subnet(&self) -> FormDialog {
        let name = self.name();
        let held = self
            .options
            .ipv6_subnets
            .iter()
            .find(|row| row.name == name);
        let number = |value: Option<u64>| value.map(|found| found.to_string());
        let mode = self.current("mode", held.and_then(|row| row.mode.clone()));
        let locale = self.locale;
        FormDialog::new(locale, keys::WEB_OPTIONS_SUBNET_TITLE, self.post_to.clone())
            .with_input(
                Input::new("name", keys::WEB_OPTIONS_SUBNET_NAME, name.to_owned())
                    .max_chars(NAME_CHARS)
                    .rule(keys::WEB_OPTIONS_ERROR_NAME),
            )
            .with_input(
                Input::new(
                    "bind",
                    keys::WEB_OPTIONS_LAN,
                    self.current("bind", held.and_then(|row| row.bind.clone())),
                )
                .max_chars(NAME_CHARS)
                .rule(keys::WEB_OPTIONS_ERROR_NAME),
            )
            .with_input(
                Input::new("mode", keys::WEB_OPTIONS_COL_MODE, mode).select(vec![
                    Choice::word(locale, "", keys::WEB_OPTIONS_MODE_AUTO),
                    Choice::word(locale, "slaac", keys::WEB_OPTIONS_MODE_SLAAC),
                    Choice::word(locale, "dhcp", keys::WEB_OPTIONS_MODE_DHCP),
                ]),
            )
            .with_input(
                Input::new(
                    "prefix_length",
                    keys::WEB_OPTIONS_PREFIX_LENGTH,
                    self.current(
                        "prefix_length",
                        held.and_then(|row| number(row.prefix.length)),
                    ),
                )
                .number(1, 128)
                .optional()
                .rule(keys::WEB_OPTIONS_ERROR_PREFIX),
            )
            .with_input(
                Input::new(
                    "delegate",
                    keys::WEB_OPTIONS_DELEGATE,
                    self.current("delegate", held.and_then(|row| number(row.prefix.delegate))),
                )
                .number(0, 0xFFFF)
                .optional()
                .rule(keys::WEB_OPTIONS_ERROR_NUMBER),
            )
            .with_input(
                Input::new(
                    "number",
                    keys::WEB_OPTIONS_NUMBER,
                    self.current(
                        "number",
                        held.and_then(|row| row.number.clone())
                            .filter(|text| text.parse::<u16>().is_ok()),
                    ),
                )
                .number(0, 0xFFFF)
                .optional()
                .rule(keys::WEB_OPTIONS_ERROR_NUMBER),
            )
            .refusing_at("name")
    }
}
