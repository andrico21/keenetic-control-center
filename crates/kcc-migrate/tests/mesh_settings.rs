//! The mesh settings, the automatic-update policy and the B7 lines are copied to a target as
//! they are (todo 44, B6 and B7): the backhaul and broadcast flags, the update policy, a
//! member's update channel, a client's DNS filter and a published web application's access,
//! each as the one line the source holds.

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

    /// The lines of the mesh settings, as a real router prints them.
    const LINES: [&str; 6] = [
        "mws backhaul shutdown",
        "mws auto-ap-shutdown",
        "mws member member-1 update channel stable",
        "components auto-update disable",
        "components auto-update channel stable",
        "components auto-update schedule schedule-1",
    ];

    /// The B7 lines: a client's filter rows and a published entry's access options.
    const B7_LINES: [&str; 5] = [
        "dns-proxy filter assign host preset 02:00:00:00:25:01 preset-1",
        "dns-proxy filter assign host profile 02:00:00:00:25:02 profile-1",
        "ip http proxy app-1 security-level public",
        "ip http proxy app-1 auth",
        "ip http proxy app-2 security-level private",
    ];

    /// The planner's classification of `text` on the default fake 5.1 target.
    async fn classified(text: &str) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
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
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        Ok(Planner::classify(
            &source,
            &inventory,
            &MigrationMaps::default(),
            &Choices::default(),
        )?)
    }

    #[tokio::test]
    async fn the_mesh_settings_and_the_update_policy_are_copied_line_for_line()
    -> Result<(), Box<dyn Error>> {
        let items = classified(&format!("{}\n", LINES.join("\n"))).await?;

        assert_eq!(items.len(), LINES.len(), "one item per source line");
        for (line, item) in LINES.iter().zip(&items) {
            assert_eq!(
                (item.disposition, item.rule_id.as_str()),
                (Disposition::Copy, "default-copy"),
                "{line}"
            );
            assert_eq!(item.after.as_deref(), Some(*line), "{line}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_client_filters_and_the_published_entry_access_are_copied_line_for_line()
    -> Result<(), Box<dyn Error>> {
        let items = classified(&format!("{}\n", B7_LINES.join("\n"))).await?;

        assert_eq!(items.len(), B7_LINES.len(), "one item per source line");
        for (line, item) in B7_LINES.iter().zip(&items) {
            assert_eq!(
                (item.disposition, item.rule_id.as_str()),
                (Disposition::Copy, "default-copy"),
                "{line}"
            );
            assert_eq!(item.after.as_deref(), Some(*line), "{line}");
        }
        Ok(())
    }
}
