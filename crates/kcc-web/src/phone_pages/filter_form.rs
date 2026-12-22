//! The dialogs of an incoming call filter's numbers, and how a submitted form becomes the change of
//! one number.

use kcc_domain::nvox::call_filter::{EntryChange, FilterList, MAX_NUMBER, Number};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{
    form::{Chosen, field},
    op::Op,
};
use crate::page_kit::{form::FormDialog, request::Params, submit::Invalid};

/// The list of an incoming call filter the request names.
pub(super) fn list(params: &Params) -> Option<FilterList> {
    FilterList::from_word(params.text("key"))
}

/// The dialog `form` of the addition or the edit of a number: one field for the number.
pub(super) fn dialog(
    new: impl FnOnce(MessageKey) -> FormDialog,
    op: Op,
    params: &Params,
) -> FormDialog {
    let title = if op == Op::FilterAdd {
        keys::WEB_NVOX_DIALOG_FILTER_ADD_TITLE
    } else {
        keys::WEB_NVOX_DIALOG_FILTER_EDIT_TITLE
    };
    new(title)
        .with_input(
            field("value", keys::WEB_NVOX_FIELD_NUMBER, params)
                .max_chars(MAX_NUMBER)
                .rule(keys::WEB_NVOX_FIELD_NUMBER_ERROR),
        )
        .refusing_in_dialog()
}

/// The change of one number of a list the submitted `params` of `op` ask for.
///
/// # Errors
///
/// Returns the field and rule of a number outside the grammar or a list the request does not name.
pub(super) fn check(op: Op, params: &Params) -> Result<Chosen, Invalid> {
    let invalid = || Invalid::at("value", keys::WEB_NVOX_FIELD_NUMBER_ERROR);
    let parse = |text: &str| Number::parse(text.trim()).map_err(|_refused| invalid());
    let current = || parse(params.text("number"));
    let typed = || parse(params.text("value"));
    let change = match op {
        Op::FilterAdd => EntryChange::Add(typed()?),
        Op::FilterRemove => EntryChange::Remove(current()?),
        Op::FilterEdit => EntryChange::Replace {
            from: current()?,
            to: typed()?,
        },
        Op::Set | Op::Reset | Op::LineAdd | Op::LineRemove | Op::HistoryClear => {
            return Err(invalid());
        }
    };
    Ok(Chosen::Filter(
        params.text("item").to_owned(),
        list(params).ok_or_else(invalid)?,
        change,
    ))
}
