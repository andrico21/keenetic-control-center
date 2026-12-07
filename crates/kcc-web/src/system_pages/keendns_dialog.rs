//! The dialog of the KeenDNS page (booking a name or adding a proxy entry), the checks of the
//! names it takes and how it answers a value that failed its check.

use core::iter::once;

use axum::response::{IntoResponse as _, Response};
use fluent_bundle::FluentArgs;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::shared::refused;
use crate::page_kit::{
    confirm::FAIL_SAFE_MINUTES,
    form::{Choice, FormDialog, Input, Problem},
    outcome::Failure,
    respond::Answer,
    submit::{self, Invalid},
};

/// The access modes a booking names: the router's `ndns book-name` keywords.
pub(super) const BOOK_ACCESS: [&str; 3] = ["auto", "cloud", "direct"];

/// The protocols a proxy entry offers.
pub(crate) const PROTOCOLS: [&str; 2] = ["http", "https"];

/// Longest DNS label accepted.
const LABEL_BYTES: usize = 63;

/// A dialog of the KeenDNS page: booking a name or adding a proxy entry. Its problem shows
/// under the fields.
pub(crate) struct NameDialog(FormDialog);

impl NameDialog {
    /// The dialog in `locale`; `proxy` for a proxy entry.
    pub(crate) fn new(router: &str, locale: Locale, proxy: bool) -> Self {
        let field = |name, label| Input::field(name, label, String::new());
        let dialog = if proxy {
            let mut args = FluentArgs::new();
            args.set("minutes", FAIL_SAFE_MINUTES.to_string());
            let protocols = PROTOCOLS
                .iter()
                .map(|protocol| Choice::plain(protocol))
                .collect();
            FormDialog::new(
                locale,
                keys::WEB_SYSTEM_KEENDNS_PROXY_ADD,
                format!("/ui/r/{router}/system/keendns/proxy"),
            )
            .ids("proxy")
            .with_input(Input::hidden("confirm", "yes".to_owned()))
            .with_input(
                field("name", keys::WEB_SYSTEM_KEENDNS_PROXY_NAME)
                    .help(keys::WEB_SYSTEM_KEENDNS_PROXY_NAME_HELP),
            )
            .with_input(
                Input::text("protocol", keys::WEB_SYSTEM_KEENDNS_PROXY_PROTOCOL).select(protocols),
            )
            .with_input(field("host", keys::WEB_SYSTEM_KEENDNS_PROXY_HOST))
            .with_input(field("port", keys::WEB_SYSTEM_KEENDNS_PROXY_PORT))
            .closing(tr(locale, keys::WEB_SYSTEM_KEENDNS_FAIL_SAFE, Some(&args)))
        } else {
            FormDialog::new(
                locale,
                keys::WEB_SYSTEM_KEENDNS_BOOK,
                format!("/ui/r/{router}/system/keendns/book"),
            )
            .ids("keendns")
            .submit(keys::WEB_SYSTEM_KEENDNS_BOOK)
            .with_input(field("name", keys::WEB_SYSTEM_KEENDNS_LABEL).id("keendns-label"))
            .with_input(
                field("domain", keys::WEB_SYSTEM_KEENDNS_DOMAIN)
                    .help(keys::WEB_SYSTEM_KEENDNS_DOMAIN_HELP),
            )
            .with_input(
                Input::text("access", keys::WEB_SYSTEM_KEENDNS_BOOK_ACCESS)
                    .select(
                        once(Choice::plain(""))
                            .chain(BOOK_ACCESS.iter().map(|word| Choice::plain(word)))
                            .collect(),
                    )
                    .help(keys::WEB_SYSTEM_KEENDNS_BOOK_ACCESS_HELP),
            )
            .with_input(
                Input::secret("code", keys::WEB_SYSTEM_KEENDNS_BOOK_CODE)
                    .help(keys::WEB_SYSTEM_KEENDNS_BOOK_CODE_HELP),
            )
        };
        Self(dialog.leading_break().problem_at(Problem::Below))
    }

    /// Fills the fields with `values`: name, domain or protocol, host, port.
    pub(crate) fn filled(self, [name, second, host, port]: [String; 4]) -> Self {
        Self(
            self.0
                .with_value("name", name)
                .with_value("domain", second.clone())
                .with_value("protocol", second)
                .with_value("host", host)
                .with_value("port", port),
        )
    }

    /// The dialog, the answer to its `GET`.
    pub(crate) fn show(&self) -> Response {
        self.0.show()
    }

    /// The dialog again with `message`, as 422 in the shared dialog.
    pub(crate) fn refused(self, message: String) -> Answer {
        self.0.problem(message).invalid().into()
    }
}

/// Whether `value` is one DNS label: Latin letters, digits and inner hyphens.
pub(crate) fn is_label(value: &str) -> bool {
    (1..=LABEL_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

/// Whether `value` is a DNS name of dot-separated labels.
pub(super) fn is_domain(value: &str) -> bool {
    value.len() <= 253 && value.split('.').all(is_label)
}

/// The KeenDNS dialog answers values that failed their check in itself; a change the
/// domain could not plan is shown refused in the page's outcome region.
impl submit::Form for NameDialog {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        let message = invalid
            .into_findings()
            .into_iter()
            .map(|(_field, rule)| tr(locale, rule, None))
            .collect::<Vec<_>>()
            .join(" ");
        self.refused(message).into_response()
    }

    fn answer_refused(self, failure: Failure, locale: Locale) -> Response {
        refused(&failure, locale)
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::{is_domain, is_label};

    #[test]
    fn names_are_dns_labels_and_domains() {
        assert!(is_label("office-1"), "label");
        assert!(
            !is_label("-office") && !is_label("off ice") && !is_label(""),
            "bad labels"
        );
        assert!(is_domain("keenetic.pro"), "domain");
        assert!(
            !is_domain("keenetic..pro") && !is_domain(".pro"),
            "bad domains"
        );
    }
}
