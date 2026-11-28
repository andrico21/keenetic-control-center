//! The fake router's default clients and DHCP answers, read raw: the router's own key
//! names and envelopes for every model and firmware profile.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    extern crate alloc;

    use alloc::collections::BTreeSet;
    use core::iter;

    use kcc_rci::{RciClient, RciPath};
    use kcc_testkit::{
        FaultInjection,
        model::{Model, Profile},
    };
    use serde_json::{Value, json};

    use crate::support::{TestResult, json, spawned};

    /// The raw answer of `show <segments>`.
    async fn shown(client: &RciClient, segments: &[&str]) -> TestResult<Value> {
        let path = RciPath::from_segments(iter::once(&"show").chain(segments).copied())?;
        json(client.show(&path, &()).await?)
    }

    /// The rows of `answer` under `field`, which must be an object envelope.
    fn rows<'answer>(answer: &'answer Value, field: &str) -> TestResult<&'answer Vec<Value>> {
        answer
            .get(field)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("no `{field}` list in {answer}").into())
    }

    /// Checks the hotspot rows of `profile`: traffic as `rxbytes`/`txbytes`, a host name,
    /// the activity flag and, for an active host, an interface object with an id.
    fn assert_hotspot(profile: &str, hotspot: &Value) -> TestResult {
        let hosts = rows(hotspot, "host")?;
        assert!(!hosts.is_empty(), "{profile}: hosts");
        for host in hosts {
            for key in ["rxbytes", "txbytes"] {
                assert!(
                    host.get(key).is_some_and(Value::is_u64),
                    "{profile}: {key} {host}"
                );
            }
            assert!(
                host.get("hostname").is_some_and(Value::is_string),
                "{profile}: {host}"
            );
            let active = host.get("active").and_then(Value::as_bool);
            assert!(active.is_some(), "{profile}: active {host}");
            if active == Some(true) {
                assert!(
                    host.pointer("/interface/id").is_some_and(Value::is_string),
                    "{profile}: interface object {host}"
                );
            }
        }
        Ok(())
    }

    /// Checks the seed leases of `profile`: exactly one `infinity` lease, every other
    /// expiry a number of seconds.
    fn assert_leases(profile: &str, bindings: &Value) -> TestResult {
        let leases = rows(bindings, "lease")?;
        let never = leases
            .iter()
            .filter(|lease| lease.get("expires") == Some(&json!("infinity")))
            .count();
        assert_eq!(never, 1, "{profile}: one infinity lease in {bindings}");
        let numeric = leases
            .iter()
            .filter(|lease| lease.get("expires").is_some_and(Value::is_u64))
            .count();
        assert_eq!(
            numeric,
            leases.len().saturating_sub(1),
            "{profile}: {bindings}"
        );
        Ok(())
    }

    /// Checks the ARP rows of `profile`: a name, an `ip` and the captured state spelling.
    fn assert_arp(profile: &str, arp: &Value) -> TestResult {
        let neighbours = arp.as_array().ok_or("an ARP list")?;
        assert!(!neighbours.is_empty(), "{profile}: ARP rows");
        for neighbour in neighbours {
            for key in ["name", "ip"] {
                assert!(
                    neighbour.get(key).is_some_and(Value::is_string),
                    "{profile}: {key} {neighbour}"
                );
            }
            assert_eq!(
                neighbour.get("state"),
                Some(&json!("REACHABLE")),
                "{profile}"
            );
        }
        Ok(())
    }

    /// Todo 13: every profile's default hotspot, leases, ARP table and `show rc ip dhcp
    /// host` rows carry the key names and envelopes of the captured KN-1811 5.1.10 answers.
    #[tokio::test]
    async fn default_client_and_dhcp_answers_keep_the_captured_keys() -> TestResult {
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let profile = Profile::new(model, *firmware)?;
                let named = format!("{model} {firmware:?}");
                let (handle, client) = spawned(profile, FaultInjection::default()).await?;
                assert_hotspot(&named, &shown(&client, &["ip", "hotspot"]).await?)?;
                assert_leases(&named, &shown(&client, &["ip", "dhcp", "bindings"]).await?)?;
                assert_arp(&named, &shown(&client, &["ip", "arp"]).await?)?;
                drop(
                    client
                        .parse("ip dhcp host 02:00:00:00:13:98 192.0.2.98")
                        .await?,
                );
                let running = client.show_rc(json!({"ip":{"dhcp":{"host":{}}}})).await?;
                let hosts = running
                    .configuration_tree()
                    .pointer("/ip/dhcp/host")
                    .and_then(Value::as_array)
                    .ok_or_else(|| format!("{named}: no static hosts"))?;
                assert!(!hosts.is_empty(), "{named}: static hosts");
                for host in hosts {
                    let keys = host
                        .as_object()
                        .map(|fields| fields.keys().map(String::as_str).collect::<BTreeSet<_>>());
                    assert_eq!(keys, Some(BTreeSet::from(["ip", "mac"])), "{named}: {host}");
                }
                handle.shutdown().await?;
            }
        }
        Ok(())
    }
}
