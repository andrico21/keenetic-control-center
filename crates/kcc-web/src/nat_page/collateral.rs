//! The refusal of a forward removal that the router could widen, before anything is sent.

use kcc_domain::{
    DomainError, RouterCtx,
    nat::{
        change,
        model::{ConfiguredRule, PortForward},
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use crate::{
    page_kit::{outcome::Failure, read_failure::domain_problem, submit::rejected::Rejected},
    routing_page::reply::unread,
};

/// Checks that the removal of `rule` names exactly one of the forwards `known`, the rows the
/// router lists.
///
/// A rule another forward extends is refused as a failure that says to remove the longer
/// forward first, a rule the router does not list is answered 404, as the page does for a
/// rule it does not show.
///
/// # Errors
///
/// Returns why the removal cannot be sent, in the user's words.
pub(super) fn check(
    domain: &RouterCtx,
    known: &[ConfiguredRule],
    rule: &PortForward,
    locale: Locale,
) -> Result<(), Rejected> {
    let operation = change::plan_remove_forward(domain, rule)
        .map_err(|error| unread(locale, &domain_problem(&error)))?;
    match change::check_forward_removal(&operation, known) {
        Ok(()) => Ok(()),
        Err(DomainError::NatEntryAbsent) => Err(Rejected::Missing),
        Err(DomainError::ItemAmbiguous) => Err(Failure::new(
            tr(locale, keys::WEB_NAT_REMOVE_LONGER_FIRST, None),
            "ambiguous",
        )
        .into()),
        Err(error) => Err(unread(locale, &domain_problem(&error)).into()),
    }
}
