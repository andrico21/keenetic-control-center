//! The dialogs of the VRRP tracking changes: Add tracking object and Attach.

use fluent_bundle::FluentArgs;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use crate::page_kit::{
    form::{Choice, FormDialog, Input},
    request::{Params, with_query},
};

/// The post address of the tracking action `action`, with `pairs`.
pub(super) fn post_to(router: &str, action: &str, pairs: &[(&str, &str)]) -> String {
    with_query(&format!("/ui/r/{router}/routing/tracking/{action}"), pairs)
}

/// The Add tracking object dialog on `router` with `values`, offering `interfaces`.
pub(super) fn add_form(
    locale: Locale,
    router: &str,
    values: &Params,
    interfaces: &[String],
) -> FormDialog {
    let title = tr(locale, keys::WEB_TRACKING_ADD_TITLE, None);
    let kinds = ["ip-routing", "list-boolean"]
        .into_iter()
        .map(Choice::plain)
        .collect();
    let chosen = if values.text("kind").is_empty() {
        "ip-routing".to_owned()
    } else {
        values.text("kind").to_owned()
    };
    FormDialog::network(locale, title, post_to(router, "new", &[]))
        .submit(keys::WEB_TRACKING_ADD)
        .with_input(Input::new("kind", keys::WEB_TRACKING_FIELD_KIND, chosen).radio(kinds))
        .with_input(
            Input::new(
                "id",
                keys::WEB_TRACKING_FIELD_ID,
                values.text("id").to_owned(),
            )
            .max_chars(64)
            .rule(keys::WEB_TRACKING_ERROR_ID),
        )
        .with_input(
            Input::new(
                "interface",
                keys::WEB_ROUTING_FIELD_INTERFACE,
                values.text("interface").to_owned(),
            )
            .select(interfaces.iter().map(|name| Choice::plain(name)).collect())
            .shown_for("ip-routing"),
        )
        .with_input(
            Input::new(
                "composition",
                keys::WEB_TRACKING_FIELD_COMPOSITION,
                values.text("composition").to_owned(),
            )
            .max_chars(64)
            .shown_for("list-boolean")
            .rule(keys::WEB_ROUTING_ERROR_WORD),
        )
}

/// The Attach dialog of the object `id` on `router` with `values`, offering `interfaces`.
pub(super) fn attach_form(
    locale: Locale,
    (router, id): (&str, &str),
    values: &Params,
    interfaces: &[String],
) -> FormDialog {
    let mut args = FluentArgs::new();
    args.set("name", id.to_owned());
    let title = tr(locale, keys::WEB_TRACKING_ATTACH_TITLE, Some(&args));
    let number = |name: &'static str, label| {
        Input::new(name, label, values.text(name).to_owned())
            .number(1, 255)
            .rule(keys::WEB_ROUTING_ERROR_NUMBER)
    };
    FormDialog::network(locale, title, post_to(router, "attach", &[("id", id)]))
        .submit(keys::WEB_TRACKING_ATTACH)
        .intro(keys::WEB_TRACKING_ATTACH_TEXT)
        .with_input(
            Input::new(
                "interface",
                keys::WEB_ROUTING_FIELD_INTERFACE,
                values.text("interface").to_owned(),
            )
            .select(interfaces.iter().map(|name| Choice::plain(name)).collect()),
        )
        .with_input(number("group", keys::WEB_TRACKING_FIELD_GROUP))
        .with_input(number("decrement", keys::WEB_TRACKING_FIELD_DECREMENT))
}
