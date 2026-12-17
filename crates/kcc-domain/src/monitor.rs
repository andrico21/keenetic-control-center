//! Packet capture, the cable test and the router's self-test.
//!
//! A capture rule is the `monitor capture interface <name> ...` lines of one interface; the
//! capture itself runs on the router and is reported by `show monitor capture interface
//! status`. Setting a rule never switches the capture on: starting it is a plan of its own
//! that refuses a capture nothing bounds. The cable test and the self-test are reads of what
//! the router answers; the owner's router refused both reads in the capture, so their rows are
//! kept as the router wrote them. Packet captures are private: nothing here logs a rule or a
//! counter.

use kcc_app::{permissions::Permission, workflow::CliChangeRequest};
use kcc_catalog::Risk;
use serde_json::json;

use crate::{ChangeOp, DomainDescriptor, DomainId, OperationDescriptor, descriptor};

/// The rows of a cable-diagnostics or self-test answer.
pub mod models;
/// The plans of the capture rule, its start, its reset and the cable test.
pub mod plan;
/// The reads of the capture rules and status, the cable result and the self-test.
pub mod read;
/// The validated fields of a capture rule.
pub mod spec;

/// The capture and cable-test write inventory: the catalog classes the capture commands
/// Destructive, and the cable test takes a port's link down.
const WRITES: &[OperationDescriptor] = &[
    descriptor::operation(
        "rule",
        "monitor capture interface",
        Risk::Destructive,
        Permission::Diagnostics,
    ),
    descriptor::operation(
        "start",
        "monitor capture interface enable",
        Risk::Destructive,
        Permission::Diagnostics,
    ),
    descriptor::operation(
        "reset",
        "monitor capture interface reset",
        Risk::Destructive,
        Permission::Diagnostics,
    ),
    descriptor::operation(
        "cable_test",
        "interface cable-diagnostics",
        Risk::Management,
        Permission::Diagnostics,
    ),
];

/// Packet capture and cable diagnostics domain metadata.
///
/// The reads ([`read::rules`], [`read::status`], [`read::cable_result`], [`read::self_test`])
/// are not registry reads: the capture tool's fixed item list does not ask them (its paths file
/// does), and the registry's reads are the ones that list covers.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Monitor,
    read_ops: &[],
    write_ops: WRITES,
    required_components: &[],
};

/// Converts a plan of this domain into a protected CLI request for the interface `name`.
#[inline]
#[must_use]
pub fn change_request(operation: &ChangeOp, name: &str) -> CliChangeRequest {
    CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "monitor", "interface": name}),
    )
}
