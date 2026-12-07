//! Wireless access lists: read, type, add, remove, clear, on every firmware profile of the
//! fake router.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "wifi_acl/address.rs"]
mod address;
#[path = "wifi_acl/helpers.rs"]
mod helpers;
#[path = "wifi_acl/read.rs"]
mod read;
#[path = "wifi_acl/readback.rs"]
mod readback;
#[path = "wifi_acl/risk.rs"]
mod risk;
mod support;
#[path = "wifi_acl/write.rs"]
mod write;
