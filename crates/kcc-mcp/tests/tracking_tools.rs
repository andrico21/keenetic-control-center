//! `kcc_policies_write` routes by domain list and `kcc_routing_write` tracking objects on a
//! router that reports KeeneticOS 5.2: the lines sent, the confirmation a management change
//! needs, and the reads.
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

    /// A lab of one fake `lab-1` reporting KeeneticOS 5.2, with the running configuration
    /// `lines`.
    async fn lab(lines: &[&str]) -> TestResult<Lab> {
        let version = json!({
            "title": "5.2.2", "release": "5.02.C.2.0-1", "model": "Keenetic Ultra", "device": "Ultra",
            "hw_id": "KN-1811", "hw_version": "10000000", "hw_type": "router",
            "sandbox": "stable", "vendor": "Keenetic", "manufacturer": "Keenetic Ltd.",
            "series": "KN", "region": "EA",
            "ndm": {"exact": "0-00000000", "cdate": "1 Jan 2026"},
            "ndw": {"components": "base", "features": "wifi2ghz"}
        });
        let fake = FakeRouter::builder(Profile::default())
            .show_fixture("version", version)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        for line in lines {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The tracking write `op` with `extra` members.
    fn write(op: &str, extra: Value) -> Value {
        let mut arguments = json!({"host": "lab-1", "op": op});
        if let (Some(fields), Value::Object(more)) = (arguments.as_object_mut(), extra) {
            fields.extend(more);
        }
        arguments
    }

    /// A route by domain list is added and read through the policy tools, and removed again.
    #[tokio::test]
    async fn a_policy_route_by_domain_list_is_added_read_and_removed() -> TestResult {
        let lab = lab(&["object-group fqdn list-1", "ip policy Policy9"]).await?;
        let route = json!({"name": "Policy9", "group": "list-1", "interface": "ISP", "auto": true});

        let added = lab
            .call(
                "kcc_policies_write",
                write("dns_route", route.clone()),
                false,
            )
            .await?;
        assert_eq!(added.error(), None, "{added:?}");
        let read = lab
            .call(
                "kcc_policies_read",
                json!({"host": "lab-1", "op": "dns_routes"}),
                false,
            )
            .await?;
        assert!(read.value()?.to_string().contains("list-1"), "{read:?}");
        let mut removal = route;
        if let Some(fields) = removal.as_object_mut() {
            drop(fields.insert("enabled".to_owned(), json!(false)));
        }
        let removed = lab
            .call("kcc_policies_write", write("dns_route", removal), false)
            .await?;

        assert_eq!(removed.error(), None, "{removed:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("dns-proxy route object-group list-1")
        );
        lab.stop().await
    }

    /// A route naming a list the router does not keep is refused with nothing sent.
    #[tokio::test]
    async fn a_route_of_an_unlisted_domain_list_is_refused() -> TestResult {
        let lab = lab(&["ip policy Policy9"]).await?;
        let route = json!({"name": "Policy9", "group": "list-1", "interface": "ISP"});

        let refused = lab
            .call("kcc_policies_write", write("dns_route", route), false)
            .await?;

        assert_eq!(refused.error(), Some("validation_failed"), "{refused:?}");
        assert!(
            !lab.router("lab-1")?
                .running_config_text()
                .contains("dns-proxy route")
        );
        lab.stop().await
    }

    /// An object is added with a plain write, an attachment needs `confirm`, and the object
    /// removal of an attached object needs it too.
    #[tokio::test]
    async fn an_attachment_and_the_removal_of_an_attached_object_need_confirmation() -> TestResult {
        let lab = lab(&["interface Bridge0 vrrp group 1"]).await?;
        let object = json!({"id": "1", "interface": "ISP"});
        let attach =
            json!({"id": "1", "interface": "Bridge0", "group": 1_u32, "decrement": 10_u32});

        let added = lab
            .call(
                "kcc_routing_write",
                write("track_ip_routing", object),
                false,
            )
            .await?;
        assert_eq!(added.error(), None, "{added:?}");
        let unconfirmed = lab
            .call(
                "kcc_routing_write",
                write("vrrp_track", attach.clone()),
                false,
            )
            .await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        let mut confirmed = attach;
        if let Some(fields) = confirmed.as_object_mut() {
            drop(fields.insert("confirm".to_owned(), json!(true)));
        }
        let attached = lab
            .call("kcc_routing_write", write("vrrp_track", confirmed), false)
            .await?;
        assert_eq!(attached.error(), None, "{attached:?}");
        let removal = json!({"id": "1", "remove": true});
        let refused = lab
            .call(
                "kcc_routing_write",
                write("track_ip_routing", removal.clone()),
                false,
            )
            .await?;
        assert_eq!(refused.error(), Some("confirm_required"), "{refused:?}");
        let mut confirmed_removal = removal;
        if let Some(fields) = confirmed_removal.as_object_mut() {
            drop(fields.insert("confirm".to_owned(), json!(true)));
        }
        let removed = lab
            .call(
                "kcc_routing_write",
                write("track_ip_routing", confirmed_removal),
                false,
            )
            .await?;

        assert_eq!(removed.error(), None, "{removed:?}");
        lab.stop().await
    }

    /// The tracking read lists the object and its state.
    #[tokio::test]
    async fn the_tracking_read_lists_the_objects() -> TestResult {
        let lab = lab(&["track ip-routing 1 interface ISP"]).await?;

        let read = lab
            .call(
                "kcc_routing_read",
                json!({"host": "lab-1", "op": "tracking"}),
                false,
            )
            .await?;

        assert_eq!(read.error(), None, "{read:?}");
        assert!(read.value()?.to_string().contains("ip-routing"), "{read:?}");
        lab.stop().await
    }
}
