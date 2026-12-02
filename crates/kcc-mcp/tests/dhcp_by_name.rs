//! `kcc_dhcp_write` on a pool the router binds to its interface by the interface's name.
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// Todo 34: a static lease is applied on a pool bound by the interface's name.
    ///
    /// `show interface` of the real shape names `Bridge1` `net-2` and the pool binds that
    /// name, as 2 of the 4 pools of a real KN-1811 on 5.1.10 do.
    #[tokio::test]
    async fn a_static_lease_is_applied_on_a_pool_bound_by_the_interface_name() -> TestResult {
        let interfaces: Value = serde_json::from_str(include_str!(
            "../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json"
        ))?;
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("interface", interfaces)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let pool = lab
            .call(
                "kcc_dhcp_write",
                json!({"host":"lab-1","op":"pool","name":"pool-3","begin":"198.51.100.10",
                    "end":"198.51.100.50","interface":"net-2"}),
                false,
            )
            .await?;
        assert_eq!(pool.error(), None, "{pool:?}");

        let lease = lab
            .call(
                "kcc_dhcp_write",
                json!({"host":"lab-1","op":"static_lease","mac":"02:00:00:00:34:aa",
                    "begin":"198.51.100.77"}),
                false,
            )
            .await?;

        assert_eq!(lease.error(), None, "{lease:?}");
        assert_eq!(lease.value()?.get("applied"), Some(&json!(true)));
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            running.contains("ip dhcp host 02:00:00:00:34:aa 198.51.100.77"),
            "{running}"
        );
        lab.stop().await
    }
}
