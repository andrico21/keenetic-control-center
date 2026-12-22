//! The changes of the telephony pages: what each is called in a route, which domain write and audit
//! action it is, and which page shows its result.

use kcc_domain::nvox;

use crate::{net_pages::Tab, page_kit::action::Operation};

/// One change of the pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    /// Set an option, or switch a switch on.
    Set,
    /// Return an option to its default, or switch a switch off.
    Reset,
    /// Add a SIP line.
    LineAdd,
    /// Remove a SIP line.
    LineRemove,
    /// Clear the call history.
    HistoryClear,
    /// Add a number to a list of a SIP line's incoming call filter.
    FilterAdd,
    /// Replace a number of a list.
    FilterEdit,
    /// Remove a number from a list.
    FilterRemove,
}

impl Op {
    /// Every change.
    const ALL: [Self; 8] = [
        Self::Set,
        Self::Reset,
        Self::LineAdd,
        Self::LineRemove,
        Self::HistoryClear,
        Self::FilterAdd,
        Self::FilterEdit,
        Self::FilterRemove,
    ];

    /// The route segment.
    pub(super) const fn slug(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Reset => "reset",
            Self::LineAdd => "line-add",
            Self::LineRemove => "line-remove",
            Self::HistoryClear => "history-clear",
            Self::FilterAdd => "filter-add",
            Self::FilterEdit => "filter-edit",
            Self::FilterRemove => "filter-remove",
        }
    }

    /// The change named by the route segment `slug`.
    pub(super) fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.slug() == slug)
    }

    /// The domain write and its audit action.
    pub(super) const fn operation(self) -> Operation {
        const NVOX: &kcc_domain::DomainDescriptor = &nvox::DESCRIPTOR;
        match self {
            Self::Set => Operation::write(NVOX, "option", "web.nvox_set"),
            Self::Reset => Operation::write(NVOX, "option", "web.nvox_reset"),
            Self::LineAdd => Operation::write(NVOX, "line_add", "web.nvox_line_add"),
            Self::LineRemove => Operation::write(NVOX, "line_remove", "web.nvox_line_remove"),
            Self::HistoryClear => Operation::write(NVOX, "history_clear", "web.nvox_history_clear"),
            Self::FilterAdd => Operation::write(NVOX, "filter_add", "web.nvox_filter_add"),
            Self::FilterEdit => Operation::write(NVOX, "filter_edit", "web.nvox_filter_edit"),
            Self::FilterRemove => Operation::write(NVOX, "filter_remove", "web.nvox_filter_remove"),
        }
    }
}

/// The page named by the `page` of a query: the station, the lines or the history.
pub(super) fn tab_of(page: &str) -> Tab {
    match page {
        "lines" => Tab::PhoneLines,
        "history" => Tab::PhoneHistory,
        _ => Tab::Phone,
    }
}
