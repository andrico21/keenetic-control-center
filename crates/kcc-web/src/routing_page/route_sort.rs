//! How the static routes table sorts and filters its rows.

use super::route_rows::{StaticRoute, address_key, text_key};
use crate::table::{
    Direction, Sort,
    rows::{Row, SortKey},
};

impl Row for StaticRoute {
    const COLUMNS: &'static [&'static str] =
        &["destination", "gateway", "interface", "metric", "comment"];

    const DEFAULT: Sort = Sort::new("destination", Direction::Ascending);

    fn key(&self, column: &str) -> SortKey {
        match column {
            "gateway" => self.gateway().map_or(SortKey::Missing, address_key),
            "interface" => text_key(self.interface()),
            "comment" => text_key(self.comment()),
            "metric" => self
                .metric()
                .map_or(SortKey::Missing, |value| SortKey::Number(i128::from(value))),
            _ => address_key(&self.destination()),
        }
    }

    fn matches(&self, needle: &str) -> bool {
        self.stored().to_lowercase().contains(needle)
            || self.destination().to_lowercase().contains(needle)
            || self
                .comment()
                .is_some_and(|note| note.to_lowercase().contains(needle))
    }
}
