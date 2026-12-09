//! How the dialogs of the two pages are built: the form of each change that asks for values,
//! posting to its own route with the item it names in the query.

use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use super::{form::Choices, op::Op};
use crate::page_kit::{
    form::{Choice, FormDialog, Input},
    request::{Params, with_query},
};

/// Longest name, schedule or interface typed, in characters.
const NAME_CHARS: usize = 64;

/// The largest number a field takes: the domain's `u32`, which every front end parses.
const NUMBER_MAX: i64 = 0xFFFF_FFFF;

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
}

/// The address a dialog of `op` posts to: its own route, with the category or profile the
/// request names carried along.
fn post_to(op: Op, router: &str, params: &Params) -> String {
    let path = format!("/ui/r/{router}/ntce/{}", op.slug());
    let named: Vec<(&str, &str)> = ["category", "name"]
        .into_iter()
        .filter(|name| op != Op::ProfileAdd && !params.text(name).is_empty())
        .map(|name| (name, params.text(name)))
        .collect();
    if named.is_empty() {
        path
    } else {
        with_query(&path, &named)
    }
}

/// The priority of a category.
fn priority(form: FormDialog, fields: &Fields<'_>) -> FormDialog {
    form.with_input(
        Input::new(
            "priority",
            keys::WEB_NTCE_FIELD_PRIORITY,
            fields.kept("priority"),
        )
        .number(1, NUMBER_MAX)
        .rule(keys::WEB_NTCE_FIELD_PRIORITY_ERROR)
        .help(keys::WEB_NTCE_FIELD_PRIORITY_HELP),
    )
}

/// An upstream limit: the interface, the direction and a rate or the router's own choice.
fn upstream(form: FormDialog, fields: &Fields<'_>) -> FormDialog {
    form.with_input(fields.name(
        "interface",
        keys::WEB_NTCE_FIELD_INTERFACE,
        keys::WEB_NTCE_FIELD_INTERFACE_ERROR,
    ))
    .with_input(
        Input::new(
            "direction",
            keys::WEB_NTCE_FIELD_DIRECTION,
            fields.kept("direction"),
        )
        .select(vec![
            fields.choice("input", keys::WEB_NTCE_COL_INPUT),
            fields.choice("output", keys::WEB_NTCE_COL_OUTPUT),
        ]),
    )
    .with_input(
        Input::new("rate", keys::WEB_NTCE_FIELD_RATE, fields.kept("rate"))
            .number(1, NUMBER_MAX)
            .optional()
            .rule(keys::WEB_NTCE_FIELD_RATE_ERROR)
            .help(keys::WEB_NTCE_FIELD_RATE_HELP),
    )
    .with_input(Input::check(
        "auto",
        keys::WEB_NTCE_FIELD_AUTO,
        !fields.kept("auto").is_empty(),
    ))
}

/// A new profile: its name, kind, description, schedule, rules and whether to switch it on.
fn profile_add(form: FormDialog, fields: &Fields<'_>) -> FormDialog {
    form.with_input(fields.name(
        "name",
        keys::WEB_NTCE_FIELD_NAME,
        keys::WEB_NTCE_FIELD_NAME_ERROR,
    ))
    .with_input(
        Input::new("kind", keys::WEB_NTCE_FIELD_KIND, fields.kept("kind")).select(vec![
            fields.choice("deny", keys::WEB_NTCE_KIND_DENY),
            fields.choice("permit", keys::WEB_NTCE_KIND_PERMIT),
        ]),
    )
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
            .name(
                "schedule",
                keys::WEB_NTCE_FIELD_SCHEDULE,
                keys::WEB_NTCE_FIELD_NAME_ERROR,
            )
            .optional(),
    )
    .with_input(
        Input::new(
            "applications",
            keys::WEB_NTCE_FIELD_APPLICATIONS,
            fields.kept("applications"),
        )
        .optional()
        .help(keys::WEB_NTCE_FIELD_RULES_HELP),
    )
    .with_input(
        Input::new("groups", keys::WEB_NTCE_FIELD_GROUPS, fields.kept("groups"))
            .optional()
            .help(keys::WEB_NTCE_FIELD_RULES_HELP),
    )
    .with_input(
        Input::check(
            "enable",
            keys::WEB_NTCE_FIELD_ENABLE,
            !fields.kept("enable").is_empty(),
        )
        .help(keys::WEB_NTCE_FIELD_ENABLE_HELP),
    )
}

/// One change of a profile: which, and the value it takes.
fn profile_edit(form: FormDialog, fields: &Fields<'_>) -> FormDialog {
    form.with_input(
        Input::new("change", keys::WEB_NTCE_FIELD_CHANGE, fields.kept("change")).select(vec![
            fields.choice("kind", keys::WEB_NTCE_CHANGE_KIND),
            fields.choice("description", keys::WEB_NTCE_CHANGE_DESCRIPTION),
            fields.choice("clear-description", keys::WEB_NTCE_CHANGE_CLEAR_DESCRIPTION),
            fields.choice("schedule", keys::WEB_NTCE_CHANGE_SCHEDULE),
            fields.choice("clear-schedule", keys::WEB_NTCE_CHANGE_CLEAR_SCHEDULE),
            fields.choice("add-application", keys::WEB_NTCE_CHANGE_ADD_APPLICATION),
            fields.choice(
                "remove-application",
                keys::WEB_NTCE_CHANGE_REMOVE_APPLICATION,
            ),
            fields.choice("add-group", keys::WEB_NTCE_CHANGE_ADD_GROUP),
            fields.choice("remove-group", keys::WEB_NTCE_CHANGE_REMOVE_GROUP),
            fields.choice("enable", keys::WEB_NTCE_CHANGE_ENABLE),
        ]),
    )
    .with_input(
        Input::new("value", keys::WEB_NTCE_FIELD_VALUE, fields.kept("value"))
            .optional()
            .help(keys::WEB_NTCE_FIELD_VALUE_HELP),
    )
}

/// The profile of an assignment, chosen among the profiles the router lists.
fn profile_choice(fields: &Fields<'_>, choices: &Choices) -> Input {
    Input::new(
        "profile",
        keys::WEB_NTCE_FIELD_PROFILE,
        fields.kept("profile"),
    )
    .select(
        choices
            .profiles()
            .iter()
            .map(|name| Choice::plain(name))
            .collect(),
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
    match op {
        Op::Priority => priority(new(keys::WEB_NTCE_DIALOG_PRIORITY_TITLE), &fields),
        Op::Upstream => upstream(new(keys::WEB_NTCE_DIALOG_UPSTREAM_TITLE), &fields),
        Op::ProfileAdd => profile_add(new(keys::WEB_NTCE_DIALOG_PROFILE_ADD_TITLE), &fields),
        Op::ProfileEdit => profile_edit(new(keys::WEB_NTCE_DIALOG_PROFILE_EDIT_TITLE), &fields),
        Op::AssignHost => new(keys::WEB_NTCE_DIALOG_ASSIGN_HOST_TITLE)
            .with_input(
                Input::new("mac", keys::WEB_CLIENTS_SPEED_MAC, fields.kept("mac"))
                    .rule(keys::WEB_CLIENTS_SPEED_MAC_ERROR),
            )
            .with_input(profile_choice(&fields, choices)),
        Op::AssignInterface => new(keys::WEB_NTCE_DIALOG_ASSIGN_INTERFACE_TITLE)
            .with_input(fields.name(
                "interface",
                keys::WEB_NTCE_FIELD_INTERFACE,
                keys::WEB_NTCE_FIELD_INTERFACE_ERROR,
            ))
            .with_input(profile_choice(&fields, choices)),
        Op::Qos
        | Op::PriorityReset
        | Op::Flag
        | Op::UpstreamRemove
        | Op::ProfileRemove
        | Op::AssignHostRemove
        | Op::AssignInterfaceRemove => new(keys::WEB_NTCE_DIALOG_PRIORITY_TITLE),
    }
    .refusing_in_dialog()
}
