//! Command and parameter catalog for the router RCI surface.

#![expect(
    clippy::pub_use,
    reason = "the crate root re-exports the established kcc-catalog public API"
)]

extern crate alloc;

mod catalog_types;
mod cli;
mod cli_grammar;
#[cfg(test)]
mod cli_ipv6_access_list_tests;
#[cfg(test)]
mod cli_leaf_tests;
#[cfg(test)]
mod cli_nvox_context_tests;
/// Generated embedded catalog artifacts.
pub mod generated;
mod hex_argument;
mod next_words;
mod request;
mod runtime;
mod search;
mod secret_value;
mod validate;

pub use catalog_types::{
    Argument, ArgumentKind, CatalogError, CatalogVersion, Command, CommandKind, CommandSource,
    ModelMatch, NextWords, Risk,
};
pub use request::ValidatedRequest;
pub use runtime::Catalog;
pub use search::SearchResult;
pub use secret_value::{SecretValue, WireValue};
pub use validate::{HttpMethod, RawAuthorization, RequestOptions, ValidationIssue};

#[cfg(test)]
mod cli_tests;
#[cfg(test)]
mod config_read_bounds_tests;
#[cfg(test)]
mod config_read_cost_tests;
#[cfg(test)]
mod config_read_rule_tests;
#[cfg(test)]
mod config_read_tests;
#[cfg(test)]
mod firmware_5_2_rules_tests;
#[cfg(test)]
mod firmware_5_2_tests;
#[cfg(test)]
mod hex_keyword_tests;
#[cfg(test)]
mod next_words_tests;
#[cfg(test)]
mod number_keyword_tests;
#[cfg(test)]
mod ordinary_body_bounds_tests;
#[cfg(test)]
mod persists_tests;
#[cfg(test)]
mod risk_tests;
#[cfg(test)]
mod router_pins_tests;
#[cfg(test)]
mod router_reads_5_2_tests;
#[cfg(test)]
mod router_tests;
#[cfg(test)]
mod secret_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod typing_tests;
#[cfg(test)]
mod untyped_arguments_tests;
#[cfg(test)]
mod validate_boundary_tests;
#[cfg(test)]
mod validate_cost_tests;
#[cfg(test)]
mod validate_issue_tests;
