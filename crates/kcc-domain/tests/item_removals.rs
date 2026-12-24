//! Todo 36: every kind of item kcc adds on a router can be removed, by the row's whole key,
//! after the router is known to list it, and verified by reading the router back.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "item_removals/ambiguous.rs"]
mod ambiguous;
#[path = "item_removals/dhcp.rs"]
mod dhcp;
#[path = "item_removals/keyed_readback.rs"]
mod keyed_readback;
#[path = "item_removals/nat.rs"]
mod nat;
#[path = "item_removals/nat_collateral.rs"]
mod nat_collateral;
#[path = "item_removals/nat_sweep.rs"]
mod nat_sweep;
#[path = "item_removals/peers.rs"]
mod peers;
#[path = "item_removals/profiles_mesh.rs"]
mod profiles_mesh;
#[path = "item_removals/schedules.rs"]
mod schedules;
mod support;

use crate::support::Fixture;

/// The `no` lines the router was sent, in order.
fn removals(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| line.starts_with("no "))
        .collect()
}

/// Whether the running configuration `running` has the line `held`.
fn listed(running: &str, held: &str) -> bool {
    running.lines().any(|line| line.trim() == held)
}
