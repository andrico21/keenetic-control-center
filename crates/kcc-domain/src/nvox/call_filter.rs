//! The incoming call filter of a SIP line: the numbers the line blocks (`blacklist`) and the
//! numbers it admits (`whitelist`), and the switches that make each list count.
//!
//! The catalog has one command for each list, `nvox sip <id> blacklist <map>`, whose argument is a
//! text of at most 128 bytes. kcc reads the text as numbers separated by `|` (the way the router
//! writes a dial map); this reading is assumed, the capture holds no list. An entry is one number:
//! it is added, replaced or removed by one catalog-validated line that sets the whole text, read
//! back by the line's own words with the lines of the SIP line beside it, and the removal of the last
//! entry is the `no` form of the option. The switches are the options `enable-blacklist`,
//! `enable-whitelist` and `enable-whitelist-phonebook`, changed like any option.
//!
//! The numbers are private: [`Number`], [`Filter`] and [`LineFilter`] print none in `Debug`, no
//! refusal carries one, and nothing here logs a value.

pub(super) mod plan;

use core::fmt;

use kcc_i18n::{bundle::MessageKey, keys};
use serde::Serialize;

use super::{
    configured::{Configuration, Held, Item},
    line,
    spec::find,
};
use crate::{Result, RouterCtx};

/// The longest number, in characters: a leading `+` and the digits.
pub const MAX_NUMBER: usize = 32;

/// The most numbers a list shows.
pub const MAX_NUMBERS: usize = 64;

/// What separates the numbers inside the text of a list.
const SEPARATOR: char = '|';

/// One of the two lists of a SIP line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FilterList {
    /// The numbers the line refuses.
    Blacklist,
    /// The numbers the line admits.
    Whitelist,
}

impl FilterList {
    /// Both lists.
    pub const ALL: [Self; 2] = [Self::Blacklist, Self::Whitelist];

    /// The router's word of the list.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Blacklist => "blacklist",
            Self::Whitelist => "whitelist",
        }
    }

    /// The list the router's word `word` names.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|list| list.word().eq_ignore_ascii_case(word))
    }

    /// The message that names the list on a page.
    #[inline]
    #[must_use]
    pub const fn label(self) -> MessageKey {
        match self {
            Self::Blacklist => keys::WEB_NVOX_FILTER_BLACKLIST,
            Self::Whitelist => keys::WEB_NVOX_FILTER_WHITELIST,
        }
    }

    /// Whether the router's catalog has the command that sets the list.
    #[inline]
    #[must_use]
    pub fn offered(self, catalog: &kcc_catalog::Catalog) -> bool {
        find(self.key()).is_some_and(|spec| spec.can_set(catalog))
    }

    /// The key of the option that holds the list's numbers.
    const fn key(self) -> &'static str {
        match self {
            Self::Blacklist => "sip.blacklist",
            Self::Whitelist => "sip.whitelist",
        }
    }

    /// The key of the switch that makes the list count.
    const fn switch(self) -> &'static str {
        match self {
            Self::Blacklist => "sip.enable-blacklist",
            Self::Whitelist => "sip.enable-whitelist",
        }
    }
}

/// One phone number of a list: an optional leading `+`, then digits, at most [`MAX_NUMBER`]
/// characters. It prints nothing in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub struct Number(String);

impl Number {
    /// The number `text` spells.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::Validation`] for an empty text, a longer one, or any character but
    /// digits and a leading `+`; the refusal names the field, never the text.
    #[inline]
    pub fn parse(text: &str) -> Result<Self> {
        let digits = text.strip_prefix('+').unwrap_or(text);
        if digits.is_empty()
            || text.chars().count() > MAX_NUMBER
            || !digits.chars().all(|digit| digit.is_ascii_digit())
        {
            return Err(line::invalid("number"));
        }
        Ok(Self(text.to_owned()))
    }

    /// The number as written.
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Number {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Number(..)")
    }
}

/// What to do with one entry of a list.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EntryChange {
    /// Add a number the list does not hold, at its end.
    Add(Number),
    /// Take a number the list holds away; the last one takes the option away.
    Remove(Number),
    /// Replace a number the list holds with one it does not, in its place.
    Replace {
        /// The number to replace.
        from: Number,
        /// Its replacement.
        to: Number,
    },
}

/// One list of a SIP line: its switch, and its numbers as the router holds them.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Filter {
    /// Whether the line applies the list.
    pub enabled: bool,
    /// The numbers, at most [`MAX_NUMBERS`], in the router's order.
    pub numbers: Vec<String>,
    /// Whether the router holds a list that kcc cannot read (a text over 256 characters): none of
    /// its numbers are shown, and a change of the list is refused.
    pub unreadable: bool,
}

impl fmt::Debug for Filter {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Filter")
            .field("enabled", &self.enabled)
            .field("numbers", &self.numbers.len())
            .field("unreadable", &self.unreadable)
            .finish()
    }
}

/// The incoming call filter of one SIP line.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct LineFilter {
    /// The line's id, as the router lists it.
    pub line: String,
    /// The numbers the line refuses.
    pub blacklist: Filter,
    /// The numbers the line admits.
    pub whitelist: Filter,
    /// Whether the numbers of the phone book are admitted as well.
    pub whitelist_phonebook: bool,
}

impl fmt::Debug for LineFilter {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LineFilter")
            .field("blacklist", &self.blacklist)
            .field("whitelist", &self.whitelist)
            .finish_non_exhaustive()
    }
}

impl LineFilter {
    /// The list `list` of the line.
    #[inline]
    #[must_use]
    pub const fn list(&self, list: FilterList) -> &Filter {
        match list {
            FilterList::Blacklist => &self.blacklist,
            FilterList::Whitelist => &self.whitelist,
        }
    }
}

/// The numbers `list` holds on `item`, all the text of the option keeps (at most 256 characters).
fn entries(item: &Item, list: FilterList) -> Vec<String> {
    let held = find(list.key()).and_then(|spec| item.settings.get(&spec.key()));
    match held {
        Some(Held::Values(values)) => values.first().map_or_default(|text| {
            text.split(SEPARATOR)
                .filter(|number| !number.is_empty())
                .map(str::to_owned)
                .collect()
        }),
        Some(Held::Flag(_) | Held::Rows(_)) | None => Vec::new(),
    }
}

/// Whether the switch `key` is on for `item`.
fn on(item: &Item, key: &str) -> bool {
    find(key).is_some_and(|spec| item.is_on(spec))
}

/// The filter of the SIP line `item`.
#[inline]
#[must_use]
pub fn of_line(item: &Item) -> LineFilter {
    let list = |kind: FilterList| Filter {
        enabled: on(item, kind.switch()),
        numbers: entries(item, kind).into_iter().take(MAX_NUMBERS).collect(),
        unreadable: item.unread.iter().any(|key| key == kind.key()),
    };
    LineFilter {
        line: item.id.clone(),
        blacklist: list(FilterList::Blacklist),
        whitelist: list(FilterList::Whitelist),
        whitelist_phonebook: on(item, "sip.enable-whitelist-phonebook"),
    }
}

/// The filter of every SIP line of `configuration`.
#[inline]
#[must_use]
pub fn of_lines(configuration: &Configuration) -> Vec<LineFilter> {
    configuration.lines.iter().map(of_line).collect()
}

/// The filter of every SIP line the router lists.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn read(router: &RouterCtx) -> Result<Vec<LineFilter>> {
    Ok(of_lines(&super::configured::read(router).await?))
}
