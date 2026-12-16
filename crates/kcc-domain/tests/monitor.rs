//! Packet capture and the cable test: the rule's validation, its plans listed first in the
//! router's exact spelling, the read-back of every line, the start refused while nothing
//! bounds the capture, the reset of the sole rule and the cable test as a management change.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "monitor/cable.rs"]
mod cable;
#[path = "monitor/helpers.rs"]
mod helpers;
#[path = "monitor/read.rs"]
mod read;
#[path = "monitor/reset.rs"]
mod reset;
#[path = "monitor/rule.rs"]
mod rule;
#[path = "monitor/rule_readback.rs"]
mod rule_readback;
#[path = "monitor/spec.rs"]
mod spec;
#[path = "monitor/start.rs"]
mod start;
mod support;
