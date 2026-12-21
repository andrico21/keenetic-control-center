//! The keyword filter, the `ip hotspot filter` profiles: what the router lists, one change of a
//! profile, its removal and the assignments to clients and segments.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "keyword_filter/assign.rs"]
mod assign;
#[path = "ntce_support/helpers.rs"]
mod ntce_support;
#[path = "keyword_filter/profiles.rs"]
mod profiles;
#[path = "keyword_filter/readbacks.rs"]
mod readbacks;
#[path = "keyword_filter/reads.rs"]
mod reads;
#[path = "keyword_support/router.rs"]
mod router;
mod support;
