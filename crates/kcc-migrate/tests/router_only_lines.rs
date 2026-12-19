//! A command only the router's own command tree has is never copied blindly (todo 43 fix).
//!
//! The 5.1 catalog lists router-only commands the manuals do not document, so the planner can
//! now build their lines. A line of such a command that is bound to the source's hardware or
//! site, performs an action, or is classed above a write must not become a plain default
//! copy: the migration would send it to the target unreviewed. One synthetic source holds one
//! line of each family; the dispositions are the machine-read enum and the rule id.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use core::{error::Error, net::SocketAddr, str::FromStr as _};

    use kcc_migrate::{
        inventory::{InventoryClient, TargetInventory, source_version},
        planner::{Choices, MigrationMaps, Planner},
        rules::{ClassifiedItem, Disposition},
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile, outbound::loopback_client,
    };
    use secrecy::SecretString;

    /// The id of the planner's own guard for a router-only command classed above a write.
    const GUARD: &str = "router-only-above-write";

    /// One line of each family: the source line, the start of the line the plan shows for it,
    /// the disposition and the rule that must decide it.
    const FAMILIES: [(&str, Disposition, &str); 18] = [
        (
            "authentication tag tag-1 method method-1",
            Disposition::NeedsInput,
            "review-authentication",
        ),
        (
            "discovery auto-scan interface Bridge0",
            Disposition::NeedsInput,
            GUARD,
        ),
        (
            "monitor capture interface Bridge0 enable",
            Disposition::SkipHardware,
            "diagnostic-capture",
        ),
        (
            "monitor capture interface Bridge0 output-directory dir-1",
            Disposition::SkipHardware,
            "diagnostic-capture",
        ),
        (
            "monitor capture interface Bridge0 filter host-1",
            Disposition::SkipHardware,
            "diagnostic-capture",
        ),
        (
            "nvox dect base serial S000001",
            Disposition::SkipHardware,
            "hardware-nvox-dect",
        ),
        (
            "nvox fxs port 1 impedance 600",
            Disposition::SkipHardware,
            "hardware-nvox-fxs",
        ),
        (
            "system update acknowledge",
            Disposition::SkipIdentity,
            "action-update-acknowledge",
        ),
        (
            "easyconfig components install component-1",
            Disposition::SkipIdentity,
            "action-easyconfig-components",
        ),
        (
            "easyconfig components commit",
            Disposition::SkipIdentity,
            "action-easyconfig-components",
        ),
        (
            "easyconfig pppoe start PPPoE0",
            Disposition::SkipIdentity,
            "action-easyconfig-pppoe",
        ),
        (
            "interface Bridge0 ipv6 access-group acl-1 in",
            Disposition::NeedsInput,
            GUARD,
        ),
        (
            "ipv6 access-list acl-1 permit tcp any any port eq 443",
            Disposition::NeedsInput,
            GUARD,
        ),
        (
            "interface Bridge0 ip dhcp relay enable",
            Disposition::NeedsInput,
            "review-dhcp-relay",
        ),
        (
            "interface Bridge0 ip dhcp relay upstream server 192.0.2.1",
            Disposition::NeedsInput,
            "review-dhcp-relay",
        ),
        (
            "interface Bridge0 ip nat to-source 198.51.100.1",
            Disposition::NeedsInput,
            "review-nat-to-source",
        ),
        // Controls: a manual management command and a router-only write stay copies.
        (
            "interface Bridge5 ip address 192.0.2.1 255.255.255.0",
            Disposition::Copy,
            "default-copy",
        ),
        ("service nvox", Disposition::Copy, "default-copy"),
    ];

    /// A real read-only inventory of the default fake KN-1811 on 5.1.
    async fn inventory() -> Result<TargetInventory, Box<dyn Error>> {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let (address, handle) = router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let url = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
        let inventory = TargetInventory::collect(&client, Some(source_version("5.1.0")?)).await?;
        handle.shutdown().await?;
        Ok(inventory)
    }

    /// The planner's classification of `text` on the fake 5.1 target.
    async fn classified(text: &str) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        Ok(Planner::classify(
            &source,
            &inventory().await?,
            &MigrationMaps::default(),
            &Choices::default(),
        )?)
    }

    /// Every family of router-only line has the disposition and the rule of its class.
    #[tokio::test]
    async fn a_router_only_line_is_never_a_blind_default_copy() -> Result<(), Box<dyn Error>> {
        let text = FAMILIES
            .iter()
            .map(|(line, _, _)| *line)
            .collect::<Vec<_>>()
            .join("\n");
        let items = classified(&format!("{text}\n")).await?;
        assert_eq!(items.len(), FAMILIES.len(), "one item per source line");
        for ((line, disposition, rule), item) in FAMILIES.iter().zip(&items) {
            assert_eq!(
                (item.disposition, item.rule_id.as_str()),
                (*disposition, *rule),
                "{line}"
            );
        }
        Ok(())
    }

    /// The DECT base PIN is skipped as source hardware and its value shows nowhere in the
    /// classification the plan and the report print.
    #[expect(
        clippy::expect_used,
        clippy::absolute_paths,
        clippy::integer_division_remainder_used,
        reason = "test PIN generation with time nanoseconds"
    )]
    #[tokio::test]
    async fn a_dect_pin_is_skipped_and_never_shown() -> Result<(), Box<dyn Error>> {
        // Use a PIN that starts with 07, so it cannot collide with ephemeral TCP ports (49152+)
        // or typical log timestamps. Generated at runtime to avoid hardcoded constants.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time should work")
            .subsec_nanos();
        let pin = format!("07{:06}", nanos % 1_000_000);
        let items = classified(&format!("nvox dect base pin {pin}\n")).await?;
        let [item] = items.as_slice() else {
            return Err("one line, one item".into());
        };
        assert_eq!(
            (item.disposition, item.rule_id.as_str()),
            (Disposition::SkipHardware, "hardware-nvox-dect")
        );
        for shown in [Some(item.before.as_str()), item.after.as_deref()]
            .into_iter()
            .flatten()
        {
            assert!(
                !shown.split_whitespace().any(|word| word == pin),
                "the plan shows the PIN: {shown}"
            );
        }
        Ok(())
    }
}
