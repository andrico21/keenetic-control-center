//! `kcc_dns_write` on static records, domain lists and routes by domain list: each removed
//! by its key, a route added with its flags, and an unlisted key or a second add refused
//! unsent.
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

    /// The lines the router holds before each test.
    const HELD: [&str; 6] = [
        "ip host nas.example.invalid 192.0.2.10",
        "object-group fqdn list-1",
        "object-group fqdn list-1 include a.example.invalid",
        "object-group fqdn list-1 exclude c.example.invalid",
        "object-group fqdn list-2",
        "dns-proxy route object-group list-1 198.51.100.1 Wireguard0 auto reject",
    ];

    /// A lab of one fake `lab-1` holding [`HELD`].
    async fn holding() -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in HELD {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The parser lines the router of `lab` was sent, reads excluded.
    fn written(lab: &Lab) -> TestResult<usize> {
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
            .filter(|line| !line.starts_with("show "))
            .count())
    }

    /// Todo 32: `remove` takes a record, an included and an excluded domain, a route and a
    /// whole list off by their keys.
    #[tokio::test]
    async fn entries_are_removed_by_their_key() -> TestResult {
        let lab = holding().await?;
        let calls: [Value; 5] = [
            json!({"host":"lab-1","op":"static_host","name":"nas.example.invalid",
                "address":"192.0.2.10","remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-1",
                "address":"a.example.invalid","remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-1",
                "address":"c.example.invalid","enabled":false,"remove":true}),
            json!({"host":"lab-1","op":"route","name":"list-1","interface":"Wireguard0",
                "remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-2","remove":true}),
        ];
        for call in calls {
            let reply = lab.call("kcc_dns_write", call.clone(), false).await?;
            assert_eq!(reply.error(), None, "{call}: {reply:?}");
            assert_eq!(reply.value()?.get("applied"), Some(&json!(true)), "{call}");
        }
        let running = lab.router("lab-1")?.running_config_text();
        for gone in [
            "ip host",
            "fqdn list-1 include",
            "fqdn list-1 exclude",
            "dns-proxy route",
            "list-2",
        ] {
            assert!(!running.contains(gone), "{gone}: {running}");
        }
        lab.stop().await
    }

    /// Todo 32: a removal of a whole list that also carries `enabled`, `description` or
    /// `value` is `invalid_arguments` and sends nothing: only a bare `remove` takes the list
    /// off.
    #[tokio::test]
    async fn a_whole_list_removal_with_other_members_is_refused() -> TestResult {
        let lab = holding().await?;
        let before = written(&lab)?;
        let calls: [Value; 4] = [
            json!({"host":"lab-1","op":"fqdn_group","name":"list-2","enabled":false,
                "remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-2","enabled":true,
                "remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-2","description":"x",
                "remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-2","value":"x",
                "remove":true}),
        ];
        for call in calls {
            let reply = lab.call("kcc_dns_write", call.clone(), false).await?;
            assert_eq!(
                reply.error(),
                Some("invalid_arguments"),
                "{call}: {reply:?}"
            );
        }
        assert_eq!(written(&lab)?, before, "nothing sent");
        assert!(
            lab.router("lab-1")?
                .running_config_text()
                .contains("object-group fqdn list-2")
        );
        lab.stop().await
    }

    /// Todo 32: `route` adds the route with its gateway, interface and flags; the same list
    /// and interface again is `validation_failed` and nothing is sent.
    #[tokio::test]
    async fn a_route_is_added_once_with_its_flags() -> TestResult {
        let lab = holding().await?;
        let call = json!({"host":"lab-1","op":"route","name":"list-2",
            "address":"198.51.100.2","interface":"Wireguard1","auto":true,"reject":true});

        let added = lab.call("kcc_dns_write", call.clone(), false).await?;
        let before = written(&lab)?;
        let again = lab.call("kcc_dns_write", call, false).await?;

        assert_eq!(added.error(), None, "{added:?}");
        let running = lab.router("lab-1")?.running_config_text();
        assert!(
            running.contains(
                "dns-proxy route object-group list-2 198.51.100.2 Wireguard1 auto reject"
            ),
            "{running}"
        );
        assert_eq!(again.error(), Some("validation_failed"), "{again:?}");
        assert_eq!(written(&lab)?, before, "nothing sent");
        lab.stop().await
    }

    /// Todo 32: a removal of an entry the router does not list, and a list added again,
    /// are `validation_failed` and send nothing.
    #[tokio::test]
    async fn an_unlisted_removal_or_a_listed_add_is_refused() -> TestResult {
        let lab = holding().await?;
        let before = written(&lab)?;
        let calls: [Value; 5] = [
            json!({"host":"lab-1","op":"static_host","name":"nas.example.invalid",
                "address":"192.0.2.11","remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-9","remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-1",
                "address":"c.example.invalid","remove":true}),
            json!({"host":"lab-1","op":"route","name":"list-1","interface":"Wireguard1",
                "remove":true}),
            json!({"host":"lab-1","op":"fqdn_group","name":"list-1"}),
        ];
        for call in calls {
            let reply = lab.call("kcc_dns_write", call.clone(), false).await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{call}: {reply:?}"
            );
        }
        assert_eq!(written(&lab)?, before, "nothing sent");
        lab.stop().await
    }
}
