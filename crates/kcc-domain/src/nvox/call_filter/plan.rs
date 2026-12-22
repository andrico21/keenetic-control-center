//! Planning the change of one entry of a list: the new text of the whole option, as the one line
//! the option's own planner builds and reads back.

use super::{EntryChange, FilterList, Number, SEPARATOR, entries};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    nvox::{configured, line, scope::Scope, setting},
};

/// The numbers of the list after `change`, in the router's order.
///
/// # Errors
///
/// Returns [`DomainError::ItemExists`] for a number the list holds (an addition, or the new number
/// of an edit) and [`DomainError::ItemAbsent`] for one it does not (a removal, or the old number of
/// an edit).
fn changed(held: &[String], change: &EntryChange) -> Result<Vec<String>> {
    let has = |number: &Number| held.iter().any(|entry| entry == number.as_str());
    let mut next = held.to_vec();
    match change {
        EntryChange::Add(number) if has(number) => return Err(DomainError::ItemExists),
        EntryChange::Add(number) => next.push(number.as_str().to_owned()),
        EntryChange::Remove(number) if !has(number) => return Err(DomainError::ItemAbsent),
        EntryChange::Remove(number) => next.retain(|entry| entry != number.as_str()),
        EntryChange::Replace { from, to: _ } if !has(from) => return Err(DomainError::ItemAbsent),
        EntryChange::Replace { from, to } if has(to) || from == to => {
            return Err(DomainError::ItemExists);
        }
        EntryChange::Replace { from, to } => {
            for entry in &mut next {
                if entry == from.as_str() {
                    to.as_str().clone_into(entry);
                }
            }
        }
    }
    Ok(next)
}

/// Plans `change` of the list `list` of the SIP line the router lists as `line`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for a line the router does not list with that exact
/// spelling and for a number the list does not hold, [`DomainError::ItemExists`] for a number it
/// holds, [`DomainError::Validation`] for a list that would outgrow the option, a list the router
/// sets to a text kcc cannot keep, or a command the router's catalog lacks, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
pub(in crate::nvox) async fn plan(
    router: &RouterCtx,
    line: &str,
    list: FilterList,
    change: &EntryChange,
) -> Result<ChangeOp> {
    let configuration = configured::read(router).await?;
    let item = configuration
        .item(Scope::Sip, line)
        .ok_or(DomainError::ItemAbsent)?;
    if item.unread.iter().any(|key| key == list.key()) {
        // The list is set to a text kcc cannot keep: replacing the whole text would drop it.
        return Err(line::invalid("list"));
    }
    let next = changed(&entries(item, list), change)?;
    let written = if next.is_empty() {
        setting::Change::Reset
    } else {
        setting::Change::Set(vec![next.join(&SEPARATOR.to_string())])
    };
    setting::plan(router, list.key(), Some(&item.id), &written).await
}
