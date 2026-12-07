//! Dynamic DNS domain: reads, option plans, removal, the staged addition, its undoing and
//! the secrecy of the profile password, on every firmware profile of the fake router.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "dyndns/add.rs"]
mod add;
#[path = "dyndns/foreign.rs"]
mod foreign;
#[path = "dyndns/helpers.rs"]
mod helpers;
#[path = "dyndns/plan.rs"]
mod plan;
#[path = "dyndns/read.rs"]
mod read;
#[path = "dyndns/risk.rs"]
mod risk;
#[path = "dyndns/secret.rs"]
mod secret;
#[path = "dyndns/service.rs"]
mod service;
mod support;
#[path = "dyndns/undo.rs"]
mod undo;
