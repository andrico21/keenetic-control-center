//! How the dialogs of the page are built: the form of each change that asks for values, posting to
//! its own route with the item it names in the query, and the words of each confirmation.

use fluent_bundle::FluentArgs;
use kcc_domain::applications::{
    app::App,
    setting::{Kind, Setting},
    switch::Switch,
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::{
    labels::{setting_key, setting_label, switch_label},
    op::Op,
};
use crate::page_kit::{
    confirm::Words,
    form::{Choice, FormDialog, Input},
    request::{Params, with_query},
};

/// The largest port a field takes.
const PORT_MAX: i64 = 0xFFFF;

/// The longest label, value or place typed, in characters.
const NAME_CHARS: usize = 64;

/// The longest place or description typed, in characters.
const LONG_CHARS: usize = 256;

/// The address a dialog of `op` posts to: its own route, with the setting it names carried along.
fn post_to(op: Op, router: &str, params: &Params) -> String {
    let path = format!("/ui/r/{router}/apps/{}", op.slug());
    match params.text("setting") {
        "" => path,
        setting => with_query(&path, &[("setting", setting)]),
    }
}

/// The value of `setting`.
fn value(form: FormDialog, setting: Setting, kept: &Params) -> FormDialog {
    let label = setting_key(setting);
    let typed = kept.text("value").to_owned();
    let input = match setting.kind() {
        Kind::Port | Kind::PortPublic => Input::new("value", label, typed)
            .number(1, PORT_MAX)
            .rule(keys::WEB_APPS_FIELD_PORT_ERROR),
        Kind::Word(words) => Input::new("value", label, typed)
            .select(words.iter().map(|word| Choice::plain(word)).collect()),
        Kind::Text | Kind::Interface => Input::new("value", label, typed)
            .max_chars(NAME_CHARS)
            .rule(keys::WEB_APPS_FIELD_VALUE_ERROR),
        Kind::Mount => Input::new("value", label, typed)
            .max_chars(LONG_CHARS)
            .rule(keys::WEB_APPS_FIELD_VALUE_ERROR)
            .help(keys::WEB_APPS_FIELD_PLACE_HELP),
        _ => Input::new("value", label, typed).max_chars(LONG_CHARS),
    };
    let with_value = form.with_input(input);
    if setting.kind() == Kind::PortPublic {
        with_value.with_input(
            Input::check(
                "public",
                keys::WEB_APPS_FIELD_PUBLIC,
                !kept.text("public").is_empty(),
            )
            .help(keys::WEB_APPS_FIELD_PUBLIC_HELP),
        )
    } else {
        with_value
    }
}

/// The dialog of the form change `op` on `router`.
pub(super) fn build(op: Op, router: &str, locale: Locale, params: &Params) -> FormDialog {
    let new = |title: MessageKey| FormDialog::new(locale, title, post_to(op, router, params));
    let kept = |name: &str| params.text(name).to_owned();
    match op {
        Op::Setting => {
            let form = new(keys::WEB_APPS_DIALOG_SETTING_TITLE);
            match Setting::from_word(params.text("setting")) {
                Some(setting) => value(form, setting, params),
                None => form,
            }
        }
        Op::ShareAdd => new(keys::WEB_APPS_DIALOG_SHARE_ADD_TITLE)
            .with_input(
                Input::new("label", keys::WEB_APPS_FIELD_LABEL, kept("label"))
                    .max_chars(NAME_CHARS)
                    .rule(keys::WEB_APPS_FIELD_LABEL_ERROR),
            )
            .with_input(
                Input::new("mount", keys::WEB_APPS_FIELD_MOUNT, kept("mount"))
                    .max_chars(LONG_CHARS)
                    .rule(keys::WEB_APPS_FIELD_VALUE_ERROR)
                    .help(keys::WEB_APPS_FIELD_PLACE_HELP),
            )
            .with_input(
                Input::new(
                    "description",
                    keys::WEB_APPS_FIELD_DESCRIPTION,
                    kept("description"),
                )
                .max_chars(LONG_CHARS)
                .optional(),
            ),
        Op::DirectoryAdd => new(keys::WEB_APPS_DIALOG_DIRECTORY_ADD_TITLE).with_input(
            Input::new("place", keys::WEB_APPS_FIELD_MOUNT, kept("place"))
                .max_chars(LONG_CHARS)
                .rule(keys::WEB_APPS_FIELD_VALUE_ERROR)
                .help(keys::WEB_APPS_FIELD_PLACE_HELP),
        ),
        Op::Service | Op::Switch | Op::SettingReset | Op::ShareRemove | Op::DirectoryRemove => {
            new(keys::WEB_APPS_DIALOG_SETTING_TITLE)
        }
    }
    .refusing_in_dialog()
}

/// The words of the confirmation of `op`, for the item `params` name.
pub(super) fn words(op: Op, locale: Locale, params: &Params) -> Option<Words> {
    let named = |key: MessageKey, name: &str| {
        let mut args = FluentArgs::new();
        args.set("name", name.to_owned());
        tr(locale, key, Some(&args))
    };
    let confirm = tr(locale, keys::WEB_KIT_CONFIRM, None);
    let remove = tr(locale, keys::WEB_OPTIONS_REMOVE, None);
    let on = params.text("on") == "1";
    let required = |name: &str| (!params.text(name).is_empty()).then(|| params.text(name));
    Some(match op {
        Op::Service => {
            let app = App::from_word(required("app")?)?;
            Words::new(
                named(
                    if on {
                        keys::WEB_APPS_DIALOG_SERVICE_ON_TITLE
                    } else {
                        keys::WEB_APPS_DIALOG_SERVICE_OFF_TITLE
                    },
                    app.word(),
                ),
                tr(locale, keys::WEB_APPS_DIALOG_SERVICE_TEXT, None),
                confirm,
            )
        }
        Op::Switch => {
            let switch = Switch::from_word(required("switch")?)?;
            Words::new(
                named(
                    if on {
                        keys::WEB_APPS_DIALOG_SWITCH_ON_TITLE
                    } else {
                        keys::WEB_APPS_DIALOG_SWITCH_OFF_TITLE
                    },
                    &switch_label(locale, switch),
                ),
                tr(locale, keys::WEB_APPS_DIALOG_SWITCH_TEXT, None),
                confirm,
            )
        }
        Op::SettingReset => {
            let setting = Setting::from_word(required("setting")?)?;
            Words::new(
                named(
                    keys::WEB_APPS_DIALOG_RESET_TITLE,
                    &setting_label(locale, setting),
                ),
                tr(locale, keys::WEB_APPS_DIALOG_RESET_TEXT, None),
                remove,
            )
        }
        Op::ShareRemove => Words::new(
            named(keys::WEB_APPS_DIALOG_SHARE_REMOVE_TITLE, required("label")?),
            tr(locale, keys::WEB_APPS_DIALOG_SHARE_REMOVE_TEXT, None),
            remove,
        ),
        Op::DirectoryRemove => Words::new(
            named(
                keys::WEB_APPS_DIALOG_DIRECTORY_REMOVE_TITLE,
                required("place")?,
            ),
            tr(locale, keys::WEB_APPS_DIALOG_DIRECTORY_REMOVE_TEXT, None),
            remove,
        ),
        Op::Setting | Op::ShareAdd | Op::DirectoryAdd => return None,
    })
}
