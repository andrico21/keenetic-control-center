//! Todo 36: every kind of item the MCP tools add, they remove: the item table's tool cells name
//! tools, ops and removing members the session lists, and the removals of a static lease, a DHCP
//! pool, a schedule and its action, a WireGuard peer and a port forward of any form run and
//! refuse a key the router does not list as `validation_failed`, sending nothing.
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
#[path = "item_removals/ambiguous.rs"]
mod ambiguous;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "item_removals/left.rs"]
mod left;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "item_removals/nat_collateral.rs"]
mod nat_collateral;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "item_removals/peer_management.rs"]
mod peer_management;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "item_removals/remove_flag.rs"]
mod remove_flag;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
#[path = "item_removals/surface_adds.rs"]
mod surface_adds;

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

    /// The item table of the domain suite: the tool cells are the MCP's.
    const ITEMS: &str = include_str!("../../kcc-domain/tests/whole_config/item_ops.txt");

    /// A WireGuard-shaped key made at run time: 43 characters of base64 and the padding, the
    /// last character of the body chosen by `byte`.
    fn key(byte: u8) -> String {
        format!(
            "{}{}=",
            "A".repeat(42),
            char::from(b'A'.saturating_add(byte))
        )
    }

    /// A lab of one fake `lab-1` with the running configuration `lines`.
    async fn lab(lines: &[String]) -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in lines {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The `no` lines the router received, the disarm of a recovery timer apart.
    fn removals(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .commands()
                    .flatten()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|line| line.starts_with("no ") && !line.contains("fail-safe timer"))
            .collect())
    }

    /// Todo 36: every tool cell of the item table names a tool the session lists, an op in its
    /// `op` choices and, after `+`, a member of its input.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn every_mcp_cell_of_the_item_table_names_a_tool_an_op_and_a_member() -> TestResult {
        let lab = lab(&[]).await?;
        let listed = lab.client.list_all_tools().await?;
        let mut missing = Vec::new();
        for line in ITEMS
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let fields: Vec<&str> = line.split(" |").map(str::trim).collect();
            let kind = fields.first().copied().unwrap_or_default();
            for cell in fields.iter().skip(7).take(2) {
                if *cell == "-" || cell.starts_with("UNMODELED: ") || cell.starts_with("DEFERRED: ")
                {
                    continue;
                }
                let (tool_op, removing) = cell
                    .split_once('+')
                    .map_or((*cell, None), |(head, tail)| (head, Some(tail)));
                let (tool, op) = tool_op.split_once(':').unwrap_or((tool_op, ""));
                let Some(found) = listed.iter().find(|candidate| candidate.name == tool) else {
                    missing.push(format!("{kind}: no tool {tool}"));
                    continue;
                };
                let schema = Value::Object((*found.input_schema).clone());
                let ops = schema.to_string();
                if !ops.contains(&format!("\"{op}\"")) {
                    missing.push(format!("{kind}: {tool} has no op {op}"));
                }
                if let Some(member) = removing
                    && schema.pointer(&format!("/properties/{member}")).is_none()
                {
                    missing.push(format!("{kind}: {tool} has no member {member}"));
                }
            }
        }
        lab.stop().await?;
        assert!(missing.is_empty(), "{}", missing.join("\n"));
        Ok(())
    }

    /// The removals of the tests: tool, arguments, and the line the router must receive.
    fn calls() -> Vec<(&'static str, Value, String)> {
        let (first, second) = (key(1), key(2));
        vec![
            (
                "kcc_dhcp_write",
                json!({"host":"lab-1","op":"static_lease","mac":"02:00:00:00:36:01","remove":true}),
                "no ip dhcp host 02:00:00:00:36:01".to_owned(),
            ),
            (
                "kcc_dhcp_write",
                json!({"host":"lab-1","op":"pool","name":"pool-36","remove":true}),
                "no ip dhcp pool pool-36".to_owned(),
            ),
            (
                "kcc_schedules_write",
                json!({"host":"lab-1","op":"create","name":"day","remove":true}),
                "no schedule day".to_owned(),
            ),
            (
                "kcc_schedules_write",
                json!({"host":"lab-1","op":"action","name":"night","value":"stop","at":[30,6],"days":"1,2,3,4,5","remove":true}),
                "no schedule night action stop 30 6 1,2,3,4,5".to_owned(),
            ),
            (
                "kcc_vpn_clients_write",
                json!({"host":"lab-1","op":"wireguard_peer","name":"Wireguard7","public_key":first,"remove":true,"confirm":true}),
                format!("no interface Wireguard7 wireguard peer {first}"),
            ),
            (
                "kcc_nat_write",
                json!({"host":"lab-1","op":"forward","interface":"Bridge0","to_interface":"ISP","remove":true}),
                "no ip static Bridge0 ISP".to_owned(),
            ),
            (
                "kcc_nat_write",
                json!({"host":"lab-1","op":"forward","network":"203.0.113.0","mask":"255.255.255.0","to_interface":"ISP","remove":true}),
                "no ip static 203.0.113.0 255.255.255.0 ISP".to_owned(),
            ),
            (
                "kcc_nat_write",
                json!({"host":"lab-1","op":"forward","protocol":"tcp","interface":"ISP","port":8080,"to_host":"02:00:00:00:36:01","to_port":80,"remove":true}),
                "no ip static tcp ISP 8080 02:00:00:00:36:01 80".to_owned(),
            ),
            (
                "kcc_vpn_clients_write",
                json!({"host":"lab-1","op":"wireguard_peer","name":"Wireguard7","public_key":second,"remove":true,"confirm":true}),
                format!("no interface Wireguard7 wireguard peer {second}"),
            ),
        ]
    }

    /// The configuration the removals of [`calls`] find.
    fn held() -> Vec<String> {
        let (first, second) = (key(1), key(2));
        vec![
            "ip dhcp host 02:00:00:00:36:01 192.0.2.50".to_owned(),
            "ip dhcp pool pool-36".to_owned(),
            "schedule night".to_owned(),
            "schedule night action stop 30 6 1,2,3,4,5".to_owned(),
            "schedule day".to_owned(),
            "interface Wireguard7".to_owned(),
            format!("interface Wireguard7 wireguard peer {first}"),
            format!("interface Wireguard7 wireguard peer {second}"),
            "ip static Bridge0 ISP".to_owned(),
            "ip static 203.0.113.0 255.255.255.0 ISP".to_owned(),
            "ip static tcp ISP 8080 02:00:00:00:36:01 80".to_owned(),
        ]
    }

    /// Todo 36: each removal sends the one `no` line of the row's whole key and succeeds.
    #[tokio::test]
    async fn each_item_is_removed_by_its_key() -> TestResult {
        let lab = lab(&held()).await?;

        for (tool, call, line) in calls() {
            let before = removals(&lab)?;
            let reply = lab.call(tool, call.clone(), false).await?;

            assert_eq!(reply.error(), None, "{call}: {reply:?}");
            let new: Vec<String> = removals(&lab)?.split_off(before.len());
            assert_eq!(new, [line], "{call}");
        }
        lab.stop().await
    }

    /// Todo 36: a key the router does not list, a pool that is the only one serving a lease and a
    /// schedule a client names are `validation_failed`, sending nothing.
    #[tokio::test]
    async fn an_unlisted_or_used_item_is_validation_failed_and_nothing_is_sent() -> TestResult {
        let mut lines = held();
        lines.push("ip hotspot host 02:00:00:00:36:03 schedule night".to_owned());
        let lab = lab(&lines).await?;
        let missing = key(9);

        for call in [
            json!({"host":"lab-1","op":"static_lease","mac":"02:00:00:00:36:09","remove":true}),
            json!({"host":"lab-1","op":"pool","name":"pool-99","remove":true}),
        ] {
            let reply = lab.call("kcc_dhcp_write", call.clone(), false).await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{call}: {reply:?}"
            );
        }
        for call in [
            json!({"host":"lab-1","op":"create","name":"week","remove":true}),
            json!({"host":"lab-1","op":"create","name":"night","remove":true}),
            json!({"host":"lab-1","op":"action","name":"night","value":"start","at":[1_u8,1_u8],"days":"1","remove":true}),
        ] {
            let reply = lab.call("kcc_schedules_write", call.clone(), false).await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{call}: {reply:?}"
            );
        }
        for (tool, call) in [
            (
                "kcc_vpn_clients_write",
                json!({"host":"lab-1","op":"wireguard_peer","name":"Wireguard7","public_key":missing,"remove":true}),
            ),
            (
                "kcc_nat_write",
                json!({"host":"lab-1","op":"forward","interface":"Bridge1","to_interface":"ISP","remove":true}),
            ),
        ] {
            let reply = lab.call(tool, call.clone(), false).await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{call}: {reply:?}"
            );
        }

        assert!(removals(&lab)?.is_empty(), "nothing sent");
        lab.stop().await
    }
}
