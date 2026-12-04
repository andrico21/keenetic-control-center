//! Final executable-output validation after all migration mappings.

use kcc_catalog::{Catalog, CommandSource, Risk, ValidatedRequest};
use secrecy::ExposeSecret as _;

use crate::{
    apply::command,
    rules::{ClassifiedItem, Disposition, reason::Reason},
};

/// The rule id of a line the planner itself holds back: a command only the router's own
/// command tree has, classed above a write.
const ROUTER_ONLY_ABOVE_WRITE: &str = "router-only-above-write";

/// Applies the same builder as preflight to every replayable classification output.
pub(super) fn retain_supported(items: &mut [ClassifiedItem], catalog: &Catalog) {
    for item in items {
        retain_supported_item(item, catalog);
    }
}

/// Marks one replayable output the target cannot build as unsupported.
///
/// An output it builds is held back for the operator when its command is only in the
/// router's own command tree and classed above a write.
pub(super) fn retain_supported_item(item: &mut ClassifiedItem, catalog: &Catalog) {
    if !matches!(item.disposition, Disposition::Copy | Disposition::Remap) {
        return;
    }
    let built = item
        .output
        .as_ref()
        .map(|output| command::build(catalog, output.expose_secret()));
    if let Some(Ok(command)) = built {
        if item.reason != Reason::OperatorIncluded {
            hold_router_only(item, catalog, command.validated());
        }
    } else {
        item.disposition = Disposition::Unsupported;
        "catalog-unsupported".clone_into(&mut item.rule_id);
        item.reason = Reason::UnsupportedCommand;
        item.after = None;
        item.output = None;
    }
}

/// Turns a copy of a router-only command above a write into a line the operator decides.
///
/// No manual documents such a command and no rule has judged it, so replaying it unseen
/// could start a capture, change a login method or cut access.
fn hold_router_only(item: &mut ClassifiedItem, catalog: &Catalog, request: &ValidatedRequest) {
    let router_only = catalog
        .lookup(&request.path)
        .is_some_and(|found| found.source == CommandSource::Router);
    if router_only && request.risk > Risk::Write {
        item.disposition = Disposition::NeedsInput;
        ROUTER_ONLY_ABOVE_WRITE.clone_into(&mut item.rule_id);
        item.reason = Reason::ReviewRequired;
        item.after = None;
        item.output = None;
    }
}
