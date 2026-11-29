//! The fake router's DNS answers keep the shapes a real 5.1.10 router gives.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use kcc_rci::{RciClient, RciPath};
    use kcc_testkit::{
        FaultInjection,
        model::{Model, Profile},
    };
    use serde_json::{Value, json};

    use crate::support::{TestResult, json, spawned};

    /// The DNS lines every profile receives before its answers are read.
    ///
    /// One upstream of each protocol with optional arguments and one with fewer, and plain
    /// servers keyed by address and domain and by an empty domain on an interface.
    const LINES: [&str; 6] = [
        "dns-proxy tls upstream 192.0.2.67 853 sni dot-1.example.invalid on ISP",
        "dns-proxy tls upstream 198.51.100.67",
        "dns-proxy https upstream https://doh-1.example.invalid/dns-query dnsm",
        "dns-proxy https upstream https://doh-2.example.invalid/dns-query json sni hash-2 on ISP domain lan-2.example.invalid",
        "ip name-server 198.51.100.53 lan-1.example.invalid",
        "ip name-server 198.51.100.54 \"\" on ISP",
    ];

    /// The `show rc` subtree at `pointer` after a request for its root `request`, `null`
    /// when the answer has none.
    async fn configured(client: &RciClient, request: Value, pointer: &str) -> TestResult<Value> {
        let tree = client.show_rc(request).await?;
        Ok(tree
            .configuration_tree()
            .pointer(pointer)
            .cloned()
            .unwrap_or(Value::Null))
    }

    /// Todo 25: every profile's DNS answers have the captured shapes.
    ///
    /// On every model and firmware line `show rc dns-proxy`, `show rc ip name-server` and
    /// `show dns-proxy` have the captured shapes.
    ///
    /// A fresh router lists no name server and no encrypted upstream member. Upstream rows
    /// are objects named by the catalog's arguments with only the given ones, the TLS port a
    /// number; `show dns-proxy` lists the upstreams in `proxy-status` rows with text fields.
    #[tokio::test]
    async fn default_dns_answers_keep_the_captured_shapes() -> TestResult {
        let shown = RciPath::from_segments(["show", "dns-proxy"])?;
        let mut checked = 0_usize;
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let profile = Profile::new(model, *firmware)?;
                let (handle, client) = spawned(profile, FaultInjection::default()).await?;
                let fresh = configured(&client, json!({"dns-proxy": {}}), "/dns-proxy").await?;
                let seeded = configured(
                    &client,
                    json!({"ip": {"name-server": {}}}),
                    "/ip/name-server",
                )
                .await?;
                for line in LINES {
                    drop(client.parse(line).await?);
                }
                let proxy = configured(&client, json!({"dns-proxy": {}}), "/dns-proxy").await?;
                let servers = configured(
                    &client,
                    json!({"ip": {"name-server": {}}}),
                    "/ip/name-server",
                )
                .await?;
                let status = json(client.show(&shown, &()).await?)?;
                handle.shutdown().await?;

                assert_eq!(fresh.get("tls"), None, "{profile:?}: {fresh}");
                assert_eq!(fresh.get("https"), None, "{profile:?}: {fresh}");
                assert_eq!(seeded, Value::Null, "{profile:?}");
                assert_eq!(
                    proxy.pointer("/tls/upstream"),
                    Some(&json!([
                        {"address": "192.0.2.67", "port": 853_u16, "fqdn": "dot-1.example.invalid",
                            "interface": "ISP"},
                        {"address": "198.51.100.67"}
                    ])),
                    "{profile:?}: {proxy}"
                );
                assert_eq!(
                    proxy.pointer("/https/upstream"),
                    Some(&json!([
                        {"url": "https://doh-1.example.invalid/dns-query", "format": "dnsm"},
                        {"url": "https://doh-2.example.invalid/dns-query", "format": "json",
                            "hash": "hash-2", "interface": "ISP",
                            "domain": "lan-2.example.invalid"}
                    ])),
                    "{profile:?}: {proxy}"
                );
                assert_eq!(
                    servers,
                    json!([
                        {"address": "198.51.100.53", "domain": "lan-1.example.invalid"},
                        {"address": "198.51.100.54", "domain": "", "interface": "ISP"}
                    ]),
                    "{profile:?}"
                );
                assert_eq!(
                    status.pointer("/proxy-status/0/proxy-tls/server-tls/1"),
                    Some(
                        &json!({"address": "198.51.100.67", "port": 853_u16, "sni": "",
                        "spki": "", "interface": "", "domain": ""})
                    ),
                    "{profile:?}: {status}"
                );
                assert_eq!(
                    status.pointer("/proxy-status/0/proxy-https/server-https/0"),
                    Some(&json!({"uri": "https://doh-1.example.invalid/dns-query",
                        "format": "dnsm", "spki": "", "interface": "", "domain": ""})),
                    "{profile:?}: {status}"
                );
                assert_eq!(status.get("tls"), None, "{profile:?}: {status}");
                assert_eq!(status.get("https"), None, "{profile:?}: {status}");
                checked = checked.saturating_add(1);
            }
        }
        assert!(checked >= Model::ALL.len(), "{checked}");
        Ok(())
    }
}
