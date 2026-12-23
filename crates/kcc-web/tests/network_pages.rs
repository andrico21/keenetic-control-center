//! The network pages against the fake router.
//!
//! The pages are the interfaces, the internet connections, Wi-Fi and the mesh. Each page
//! is checked per role, with one change read back with the unsaved badge, one value
//! refused before anything is sent and one router refusal shown in the router's own
//! words; the interfaces page also proves the management guard around taking `Bridge0`
//! down.

#[expect(
    dead_code,
    reason = "the shared Web UI test support; this suite needs part of it"
)]
#[path = "support/mod.rs"]
mod support;

use kcc_rci::{ObjectName, RciBody, RciPath};
use serde_json::Value;

use crate::support::{
    outcome::TestResult,
    web::{Fixture, ROUTER},
};

/// The fake router's `show interface` answer for `name`.
///
/// # Errors
///
/// Fails the test when the router does not answer with the interface.
pub(crate) async fn interface(fixture: &Fixture, name: &str) -> TestResult<Value> {
    let client = fixture.registry().client(ROUTER).await?;
    match client
        .show_interface(&ObjectName::try_from(name.to_owned())?)
        .await?
    {
        RciBody::Json(response) => response
            .value
            .pointer("/show/interface")
            .cloned()
            .ok_or_else(|| "no interface in the answer".into()),
        RciBody::Text(_) | _ => Err("the interface answer is not JSON".into()),
    }
}

/// The fake router's `show last-change` answer.
///
/// # Errors
///
/// Fails the test when the router does not answer with JSON.
pub(crate) async fn last_change(fixture: &Fixture) -> TestResult<Value> {
    let client = fixture.registry().client(ROUTER).await?;
    match client
        .show(&RciPath::from_segments(["show", "last-change"])?, &())
        .await?
    {
        RciBody::Json(response) => Ok(response.value),
        RciBody::Text(_) | _ => Err("the last-change answer is not JSON".into()),
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/interfaces.rs"]
mod interfaces;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/interface_columns.rs"]
mod interface_columns;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/interface_guard.rs"]
mod interface_guard;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/internet.rs"]
mod internet;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/interface_drawer.rs"]
mod interface_drawer;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/internet_checks.rs"]
mod internet_checks;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/internet_host_uniq.rs"]
mod internet_host_uniq;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "a test fails by returning an error"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/internet_on_demand.rs"]
mod internet_on_demand;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/wifi.rs"]
mod wifi;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/mesh.rs"]
mod mesh;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/mesh_settings.rs"]
mod mesh_settings;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/mesh_log.rs"]
mod mesh_log;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/monitor.rs"]
mod monitor;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/mesh_member.rs"]
mod mesh_member;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/unread.rs"]
mod unread;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/wifi_acl.rs"]
mod wifi_acl;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/wifi_acl_empty.rs"]
mod wifi_acl_empty;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/wifi_real_shape.rs"]
mod wifi_real_shape;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/wifi_networks.rs"]
mod wifi_networks;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/wifi_uplinks.rs"]
mod wifi_uplinks;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#[path = "network_pages/wifi_network_add.rs"]
mod wifi_network_add;
