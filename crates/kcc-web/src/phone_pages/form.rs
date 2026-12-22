//! How the dialogs of the telephony pages are built, how a submitted form becomes a choice and how
//! the `nvox` domain plans the choice.
//!
//! An option's dialog has one field for each argument that takes a value, named `v1`, `v2` and so
//! on in the order of the option's table row: a number field with the option's bounds, a text
//! field with its length, or a select of the catalog's keywords. A credential is a write-only pair
//! of fields. The values are only parsed here; the domain planner refuses what is not valid before
//! anything is sent.

use kcc_catalog::Catalog;
use kcc_domain::{
    ChangeOp, Result as DomainResult, RouterCtx,
    nvox::{
        self,
        arg::Arg,
        call_filter::{EntryChange, FilterList},
        setting::Change,
        sip_add::LineSpec,
        spec::{Spec, find},
    },
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};
use secrecy::SecretString;

use super::{filter_form, op::Op};
use crate::{
    page_kit::{
        form::{Choice, FormDialog, Input},
        request::{Params, with_query},
        submit::Invalid,
    },
    secret_pages::dialog::{REPEAT, SECRET},
};

/// The labels of the value fields, in order.
const VALUE_LABELS: [MessageKey; 3] = [
    keys::WEB_NVOX_FIELD_VALUE_1,
    keys::WEB_NVOX_FIELD_VALUE_2,
    keys::WEB_NVOX_FIELD_VALUE_3,
];

/// The names of the value fields, in order.
const VALUE_FIELDS: [&str; 3] = ["v1", "v2", "v3"];

/// What a submitted form of a change asks for.
pub(super) enum Chosen {
    /// An option set, switched or returned to its default.
    Option {
        /// The option's key.
        key: String,
        /// The item it belongs to.
        item: Option<String>,
        /// What to do with it.
        change: Change,
    },
    /// The change of one number of a list of a SIP line's call filter: the line, the list, the change.
    Filter(String, FilterList, EntryChange),
    /// The removal of a SIP line.
    LineRemove(String),
    /// The clear of the call history.
    HistoryClear,
}

/// The option the request names, when it is one of the table.
pub(super) fn option(params: &Params) -> Option<&'static Spec> {
    find(params.text("key"))
}

/// Whether the dialog of `op` asks for values: an option that takes some, a line, a number.
pub(super) fn is_form(op: Op, params: &Params) -> bool {
    match op {
        Op::Set => option(params).is_some_and(|spec| !spec.is_switch()),
        Op::LineAdd | Op::FilterAdd | Op::FilterEdit => true,
        Op::Reset | Op::LineRemove | Op::HistoryClear | Op::FilterRemove => false,
    }
}

/// The address a dialog of `op` posts to: its own route, with the option, item and page the
/// request names carried along.
fn post_to(op: Op, router: &str, params: &Params) -> String {
    let named: Vec<(&str, &str)> = ["key", "item", "page", "number"]
        .into_iter()
        .filter(|name| !params.text(name).is_empty())
        .map(|name| (name, params.text(name)))
        .collect();
    with_query(&format!("/ui/r/{router}/nvox/{}", op.slug()), &named)
}

/// The text field `name` labelled `label`, holding what was typed.
pub(super) fn field(name: &'static str, label: MessageKey, params: &Params) -> Input {
    Input::new(name, label, params.text(name).to_owned())
}

/// The input of the argument `arg` of an option, as the field `name` labelled `label`.
fn value_input(
    arg: &Arg,
    (name, label): (&'static str, MessageKey),
    (params, spec, catalog): (&Params, &Spec, &Catalog),
) -> Input {
    let typed = field(name, label, params).rule(keys::WEB_NVOX_FIELD_VALUE_ERROR);
    match arg {
        Arg::Number { name: _, min, max } => typed.number(i64::from(*min), i64::from(*max)),
        Arg::Token { name: _, max } | Arg::Text { name: _, max } => typed.max_chars(*max),
        Arg::Word { name: _ } => typed.select(
            spec.choices(catalog)
                .iter()
                .map(|word| Choice::plain(word))
                .collect(),
        ),
        Arg::Secret { name: _ } | Arg::Literal(_) | _ => typed,
    }
}

/// The dialog of `op` on `router`, posting to its own route with what `params` name.
pub(super) fn build(
    op: Op,
    (router, locale): (&str, Locale),
    params: &Params,
    catalog: &Catalog,
) -> FormDialog {
    let new = |title: MessageKey| FormDialog::new(locale, title, post_to(op, router, params));
    match op {
        Op::LineAdd => line_add(new(keys::WEB_NVOX_DIALOG_LINE_ADD_TITLE), params, catalog),
        Op::FilterAdd | Op::FilterEdit => filter_form::dialog(new, op, params),
        Op::Set | Op::Reset | Op::LineRemove | Op::HistoryClear | Op::FilterRemove => {
            let mut dialog = new(keys::WEB_NVOX_DIALOG_SET_TITLE);
            if let Some(spec) = option(params) {
                let values = spec
                    .values()
                    .zip(VALUE_FIELDS.into_iter().zip(VALUE_LABELS));
                for (arg, named) in values {
                    dialog = match arg {
                        Arg::Secret { name: _ } => dialog
                            .with_input(Input::secret(SECRET, keys::WEB_NVOX_FIELD_SECRET))
                            .with_input(Input::secret(REPEAT, keys::WEB_NVOX_FIELD_SECRET_AGAIN)),
                        Arg::Number {
                            name: _,
                            min: _,
                            max: _,
                        }
                        | Arg::Token { name: _, max: _ }
                        | Arg::Text { name: _, max: _ }
                        | Arg::Word { name: _ }
                        | Arg::Literal(_)
                        | _ => dialog.with_input(value_input(arg, named, (params, spec, catalog))),
                    };
                }
            }
            dialog.refusing_in_dialog()
        }
    }
}

/// The dialog that adds a SIP line.
fn line_add(form: FormDialog, params: &Params, catalog: &Catalog) -> FormDialog {
    let transports = find("sip.transport").map_or_default(|spec| spec.choices(catalog));
    form.with_input(
        field("id", keys::WEB_NVOX_FIELD_ID, params)
            .max_chars(32)
            .rule(keys::WEB_NVOX_FIELD_ID_ERROR),
    )
    .with_input(
        field("login", keys::WEB_NVOX_FIELD_LOGIN, params)
            .max_chars(128)
            .rule(keys::WEB_NVOX_FIELD_VALUE_ERROR),
    )
    .with_input(Input::secret(SECRET, keys::WEB_NVOX_FIELD_PASSWORD))
    .with_input(Input::secret(REPEAT, keys::WEB_NVOX_FIELD_PASSWORD_AGAIN))
    .with_input(
        field("domain", keys::WEB_NVOX_FIELD_DOMAIN, params)
            .max_chars(253)
            .rule(keys::WEB_NVOX_FIELD_VALUE_ERROR),
    )
    .with_input(
        field("name", keys::WEB_NVOX_FIELD_NAME, params)
            .max_chars(64)
            .optional(),
    )
    .with_input(
        field("proxy", keys::WEB_NVOX_FIELD_PROXY, params)
            .max_chars(253)
            .optional(),
    )
    .with_input(
        field("transport", keys::WEB_NVOX_FIELD_TRANSPORT, params)
            .optional()
            .select(transports.iter().map(|word| Choice::plain(word)).collect()),
    )
    .with_input(
        Input::check(
            "enable",
            keys::WEB_NVOX_FIELD_ENABLE,
            !params.text("enable").is_empty(),
        )
        .help(keys::WEB_NVOX_FIELD_ENABLE_HELP),
    )
    .refusing_in_dialog()
}

/// What the submitted `params` of `op` ask for, with the credential `secret` of the form, or the
/// finding that stops the change.
///
/// # Errors
///
/// Returns the field and rule of a value that is not of the kind the field takes.
pub(super) fn check(
    op: Op,
    params: &Params,
    secret: Option<SecretString>,
) -> Result<Chosen, Invalid> {
    let key = params.text("key").to_owned();
    let item = (!params.text("item").is_empty()).then(|| params.text("item").to_owned());
    match op {
        Op::Reset => Ok(Chosen::Option {
            key,
            item,
            change: Change::Reset,
        }),
        Op::Set => {
            let spec = option(params)
                .ok_or_else(|| Invalid::at("v1", keys::WEB_NVOX_FIELD_VALUE_ERROR))?;
            let change = if spec.is_secret() {
                Change::SetSecret(
                    secret.ok_or_else(|| Invalid::at(SECRET, keys::WEB_NVOX_FIELD_VALUE_ERROR))?,
                )
            } else {
                Change::Set(
                    spec.values()
                        .zip(VALUE_FIELDS)
                        .map(|(_arg, name)| params.text(name).trim().to_owned())
                        .collect(),
                )
            };
            Ok(Chosen::Option { key, item, change })
        }
        Op::LineRemove => Ok(Chosen::LineRemove(params.text("item").to_owned())),
        Op::HistoryClear => Ok(Chosen::HistoryClear),
        Op::FilterAdd | Op::FilterEdit | Op::FilterRemove => filter_form::check(op, params),
        Op::LineAdd => Err(Invalid::at("id", keys::WEB_NVOX_FIELD_ID_ERROR)),
    }
}

/// The line the submitted `params` of the Add dialog describe, with the password of the form.
///
/// # Errors
///
/// Returns the field and rule of a value that is missing or is not what the field takes.
pub(super) fn line_spec(
    params: &Params,
    secret: Option<SecretString>,
) -> Result<LineSpec, Invalid> {
    let required = |name: &'static str| {
        let typed = params.text(name).trim();
        (!typed.is_empty())
            .then(|| typed.to_owned())
            .ok_or_else(|| Invalid::at(name, keys::WEB_NVOX_FIELD_VALUE_ERROR))
    };
    let optional = |name: &str| {
        let typed = params.text(name).trim();
        (!typed.is_empty()).then(|| typed.to_owned())
    };
    let mut line = LineSpec::new(
        required("id")?,
        required("login")?,
        secret.ok_or_else(|| Invalid::at(SECRET, keys::WEB_NVOX_FIELD_VALUE_ERROR))?,
        required("domain")?,
    );
    line.name = optional("name");
    line.proxy = optional("proxy");
    line.transport = optional("transport");
    line.enabled = !params.text("enable").is_empty();
    Ok(line)
}

impl Chosen {
    /// The plan of the choice on the router of `domain`.
    ///
    /// # Errors
    ///
    /// Returns the domain's refusal: the catalog's findings, or an item that is not there.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, read requests; cancellation changes nothing on the router.
    pub(super) async fn plan(self, domain: &RouterCtx) -> DomainResult<ChangeOp> {
        match self {
            Self::Option { key, item, change } => {
                nvox::plan_option(domain, &key, item.as_deref(), &change).await
            }
            Self::Filter(line, list, change) => {
                nvox::plan_filter_entry(domain, &line, list, &change).await
            }
            Self::LineRemove(id) => nvox::plan_line_remove(domain, &id).await,
            Self::HistoryClear => nvox::plan_history_clear(domain),
        }
    }
}
