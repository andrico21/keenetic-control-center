//! What the call history page shows: one bounded page of the calls and one of the phone book, as
//! the router names their members, and the clear of the history for a role that may.
//!
//! Both tables are private: a row is shown to the person who asked and is never logged.

use askama::Template;
use kcc_domain::{
    DomainError, RouterCtx,
    nvox::{self, rows::Page},
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    op::Op,
    view::{LiveTable, live_table},
};
use crate::{
    page::{Localize as _, Shell},
    page_kit::{context::fragment_shell, gate::Controls, request::with_query},
};

/// How many rows of a table one page shows.
const PAGE_ROWS: usize = 25;

/// The call history region.
#[derive(Template)]
#[template(path = "partials/phone_history.html")]
pub(crate) struct HistoryRegion {
    /// Locale carrier.
    shell: Shell,
    /// The calls of the page, when the router keeps a history.
    calls: Option<LiveTable>,
    /// The address of the next page of calls, when the page is full.
    next_calls: Option<String>,
    /// The phone book's first page, when the router keeps one.
    contacts: Option<LiveTable>,
    /// The address of the next page of the phone book, when the page is full.
    next_contacts: Option<String>,
    /// The dialog that clears the history, when the role may.
    clear: Option<String>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(HistoryRegion);
fragment!(HistoryRegion);

impl HistoryRegion {
    /// Reads the page of calls at `calls` and of the phone book at `contacts` from the router of
    /// `domain`, and builds the region for `router` in `locale`.
    ///
    /// # Errors
    ///
    /// Returns the failure to read a table the router's catalog lists.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(
        domain: &RouterCtx,
        (locale, router): (Locale, &str),
        controls: &Controls,
        (calls, contacts): (usize, usize),
    ) -> Result<Self, DomainError> {
        let listed = |path: &str| domain.catalog.lookup(path).is_some();
        let page = |offset| Page::new(offset, PAGE_ROWS);
        let first = if listed("show nvox call-history") {
            Some(nvox::read_calls(domain, page(calls)).await?)
        } else {
            None
        };
        let second = if listed("show nvox phonebook") {
            Some(nvox::read_contacts(domain, page(contacts)).await?)
        } else {
            None
        };
        let more = |found: &Option<nvox::rows::Rows>, name: &str, other: usize| {
            found.as_ref().filter(|rows| rows.more).map(|rows| {
                let next = rows.offset.saturating_add(rows.rows.len()).to_string();
                let rest = other.to_string();
                let pairs = if name == "calls" {
                    [("calls", next.as_str()), ("contacts", rest.as_str())]
                } else {
                    [("calls", rest.as_str()), ("contacts", next.as_str())]
                };
                with_query(&format!("/ui/r/{router}/phone/history"), &pairs)
            })
        };
        Ok(Self {
            shell: fragment_shell(locale),
            next_calls: more(&first, "calls", contacts),
            next_contacts: more(&second, "contacts", calls),
            calls: first.as_ref().and_then(|rows| {
                live_table(tr(locale, keys::WEB_NVOX_CALLS_TITLE, None), &rows.rows)
            }),
            contacts: second.as_ref().and_then(|rows| {
                live_table(tr(locale, keys::WEB_NVOX_CONTACTS_TITLE, None), &rows.rows)
            }),
            clear: (controls.allows("history_clear") && listed("nvox call-history clear")).then(
                || {
                    with_query(
                        &format!("/ui/r/{router}/nvox/{}", Op::HistoryClear.slug()),
                        &[("page", "history")],
                    )
                },
            ),
            oob: false,
        })
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}
