//! How the dialogs of the page are built: the form of each change that asks for values, posting
//! to its own route with the item it names in the query.

use kcc_domain::{RouterCtx, ntce::keyword};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use super::{form::NAME_CHARS, op::Op};
use crate::page_kit::{
    form::{Choice, FormDialog, Input},
    request::{Params, with_query},
};

/// The profiles and keyword groups a select offers.
#[derive(Default)]
pub(super) struct Choices {
    /// The profiles the router lists.
    profiles: Vec<String>,
    /// The keyword groups the router lists.
    groups: Vec<String>,
}

impl Choices {
    /// The profiles and groups of the router of `domain`; none when they cannot be read.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(super) async fn read(domain: &RouterCtx) -> Self {
        keyword::read_configuration(domain)
            .await
            .map_or_default(|held| Self {
                profiles: held.profiles.into_iter().map(|row| row.name).collect(),
                groups: held.groups.into_iter().map(|row| row.name).collect(),
            })
    }
}

/// What a builder needs to give a field its typed or current value.
struct Fields<'call> {
    /// Locale of the labels.
    locale: Locale,
    /// What the form was filled with.
    params: &'call Params,
}

impl Fields<'_> {
    /// The typed value of `name`.
    fn kept(&self, name: &str) -> String {
        self.params.text(name).to_owned()
    }

    /// The word choice `slug` labelled `label`.
    fn choice(&self, slug: &str, label: MessageKey) -> Choice {
        Choice::word(self.locale, slug, label)
    }

    /// A text input of at most [`NAME_CHARS`] characters with the rule `rule`.
    fn name(&self, name: &'static str, label: MessageKey, rule: MessageKey) -> Input {
        Input::new(name, label, self.kept(name))
            .max_chars(NAME_CHARS)
            .rule(rule)
    }

    /// A select of the names `listed`.
    fn listed(&self, name: &'static str, label: MessageKey, listed: &[String]) -> Input {
        Input::new(name, label, self.kept(name))
            .select(listed.iter().map(|word| Choice::plain(word)).collect())
    }
}

/// The address a dialog of `op` posts to: its own route, with the profile the request names
/// carried along.
fn post_to(op: Op, router: &str, params: &Params) -> String {
    let path = format!("/ui/r/{router}/filter/keywords/{}", op.slug());
    if op == Op::Add || params.text("name").is_empty() {
        path
    } else {
        with_query(&path, &[("name", params.text("name"))])
    }
}

/// A new profile: its name, description, keyword group, schedule and whether to switch it on.
fn add(form: FormDialog, fields: &Fields<'_>, choices: &Choices) -> FormDialog {
    form.with_input(fields.name(
        "name",
        keys::WEB_NTCE_FIELD_NAME,
        keys::WEB_NTCE_FIELD_NAME_ERROR,
    ))
    .with_input(
        Input::new(
            "description",
            keys::WEB_NTCE_FIELD_DESCRIPTION,
            fields.kept("description"),
        )
        .optional(),
    )
    .with_input(
        fields
            .listed(
                "object_group",
                keys::WEB_KEYWORD_FIELD_GROUP,
                &choices.groups,
            )
            .optional()
            .rule(keys::WEB_KEYWORD_FIELD_GROUP_ERROR),
    )
    .with_input(
        fields
            .name(
                "schedule",
                keys::WEB_NTCE_FIELD_SCHEDULE,
                keys::WEB_NTCE_FIELD_NAME_ERROR,
            )
            .optional(),
    )
    .with_input(Input::check(
        "enable",
        keys::WEB_KEYWORD_FIELD_ENABLE,
        !fields.kept("enable").is_empty(),
    ))
}

/// One change of a profile: which, and the value it takes.
fn edit(form: FormDialog, fields: &Fields<'_>) -> FormDialog {
    form.with_input(
        Input::new("change", keys::WEB_NTCE_FIELD_CHANGE, fields.kept("change")).select(vec![
            fields.choice("description", keys::WEB_KEYWORD_CHANGE_DESCRIPTION),
            fields.choice(
                "clear-description",
                keys::WEB_KEYWORD_CHANGE_CLEAR_DESCRIPTION,
            ),
            fields.choice("object-group", keys::WEB_KEYWORD_CHANGE_GROUP),
            fields.choice("clear-object-group", keys::WEB_KEYWORD_CHANGE_CLEAR_GROUP),
            fields.choice("schedule", keys::WEB_KEYWORD_CHANGE_SCHEDULE),
            fields.choice("clear-schedule", keys::WEB_KEYWORD_CHANGE_CLEAR_SCHEDULE),
            fields.choice("enable", keys::WEB_KEYWORD_CHANGE_ENABLE),
            fields.choice("disable", keys::WEB_KEYWORD_CHANGE_DISABLE),
        ]),
    )
    .with_input(
        Input::new("value", keys::WEB_NTCE_FIELD_VALUE, fields.kept("value"))
            .optional()
            .help(keys::WEB_KEYWORD_FIELD_VALUE_HELP),
    )
}

/// The dialog of `op` on `router`, posting to its own route with the item `params` name.
pub(super) fn build(
    op: Op,
    router: &str,
    locale: Locale,
    params: &Params,
    choices: &Choices,
) -> FormDialog {
    let fields = Fields { locale, params };
    let new = |title: MessageKey| FormDialog::new(locale, title, post_to(op, router, params));
    let profile = || fields.listed("profile", keys::WEB_NTCE_FIELD_PROFILE, &choices.profiles);
    match op {
        Op::Add => add(new(keys::WEB_KEYWORD_DIALOG_ADD_TITLE), &fields, choices),
        Op::Edit => edit(new(keys::WEB_KEYWORD_DIALOG_EDIT_TITLE), &fields),
        Op::AssignHost => new(keys::WEB_NTCE_DIALOG_ASSIGN_HOST_TITLE)
            .with_input(
                Input::new("mac", keys::WEB_CLIENTS_SPEED_MAC, fields.kept("mac"))
                    .rule(keys::WEB_CLIENTS_SPEED_MAC_ERROR),
            )
            .with_input(profile()),
        Op::AssignInterface => new(keys::WEB_NTCE_DIALOG_ASSIGN_INTERFACE_TITLE)
            .with_input(fields.name(
                "interface",
                keys::WEB_NTCE_FIELD_INTERFACE,
                keys::WEB_NTCE_FIELD_INTERFACE_ERROR,
            ))
            .with_input(profile()),
        Op::Remove | Op::AssignHostRemove | Op::AssignInterfaceRemove => {
            new(keys::WEB_KEYWORD_DIALOG_REMOVE_TITLE)
        }
    }
    .refusing_in_dialog()
}
