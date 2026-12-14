//! A tunnel connection in a migration is sent whole or not at all: the lines a real router prints
//! (the server in clear, the password as `ns3`) are copied, and when a secret line is not sent the
//! rest of the connection is held with its reason. No secret reaches a plan text.

extern crate alloc;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use alloc::collections::BTreeSet;
    use core::{error::Error, net::SocketAddr, str::FromStr as _};
    use std::process;

    use kcc_config::{config_text::parse, ns3};
    use kcc_migrate::{
        inventory::{InventoryClient, RadioBand, TargetInventory, source_version},
        planner::{Choices, MigrationMaps, Planner},
        rules::{ClassifiedItem, Disposition},
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile, outbound::loopback_client,
    };
    use secrecy::{ExposeSecret as _, SecretString};

    /// The server of the source's PPTP connection, built at run time.
    fn server() -> String {
        format!("planted-server-{}.example.test", process::id())
    }

    /// The payload a router prints for the planted password, built at run time.
    fn payload() -> Result<String, Box<dyn Error>> {
        Ok(ns3::encode(&SecretString::from(format!(
            "planted password {}",
            process::id()
        )))?)
    }

    /// A source with a PPTP connection and a GRE tunnel, as a real router prints them.
    fn body(payload: &str) -> String {
        [
            "! $$$ Model: Keenetic Giga".to_owned(),
            "! $$$ Version: 5.1.3".to_owned(),
            "interface PPTP0".to_owned(),
            " description host-5".to_owned(),
            format!(" peer {}", server()),
            " authentication identity user-5".to_owned(),
            format!(" authentication password ns3 {payload}"),
            " up".to_owned(),
            "!".to_owned(),
            "interface Gre0".to_owned(),
            " tunnel source 192.0.2.5".to_owned(),
            " tunnel destination 198.51.100.7".to_owned(),
            " up".to_owned(),
            "!".to_owned(),
            String::new(),
        ]
        .join("\n")
    }

    /// A real read-only inventory of the default fake KN-1811.
    async fn inventory() -> Result<TargetInventory, Box<dyn Error>> {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let (address, handle) = router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let url = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
        let mut collected =
            TargetInventory::collect(&client, Some(source_version("5.1.3")?)).await?;
        handle.shutdown().await?;
        for radio in &mut collected.radios {
            radio.bands = BTreeSet::from([RadioBand::Ghz5]);
        }
        Ok(collected)
    }

    /// The classified lines of the connection `id`.
    fn connection<'items>(
        items: &'items [ClassifiedItem],
        id: &str,
    ) -> Vec<&'items ClassifiedItem> {
        let head = format!("interface {id}");
        items
            .iter()
            .filter(|item| item.before.trim().starts_with(&head))
            .collect()
    }

    /// Every line a real router prints is copied, the password as stored, and neither the server
    /// nor the password reaches a redacted line, a reason or any debug text.
    #[tokio::test]
    async fn the_lines_a_router_prints_are_copied_and_stay_out_of_the_plan_text()
    -> Result<(), Box<dyn Error>> {
        let target = inventory().await?;
        let stored = payload()?;
        let source = SourceConfig::from_bytes(body(&stored).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        for id in ["PPTP0", "Gre0"] {
            let group = connection(&items, id);
            assert!(!group.is_empty(), "{id}");
            for item in group {
                assert_eq!(item.disposition, Disposition::Copy, "{id}: {item:?}");
            }
        }
        let password = items
            .iter()
            .find(|item| item.before.contains("authentication password"))
            .ok_or("a password line")?;
        let sent = password.output.as_ref().ok_or("an output")?.expose_secret();
        assert!(sent.contains(&stored), "the payload is sent as stored");
        for text in [format!("{items:?}"), password.before.clone()] {
            assert!(!text.contains(&stored), "{text}");
            assert!(!text.contains(&server()), "{text}");
            assert!(!text.contains("198.51.100.7"), "{text}");
        }
        Ok(())
    }

    /// A connection whose password line is not sent is held whole.
    ///
    /// The target's own password for the connection differs, so the password line waits for the
    /// operator's choice and no other line of the connection is sent meanwhile; the other
    /// connection is not touched. Once the operator overwrites the target's password, the
    /// connection is copied whole.
    #[tokio::test]
    async fn a_connection_is_held_whole_while_its_password_line_is_not_sent()
    -> Result<(), Box<dyn Error>> {
        let mut target = inventory().await?;
        let stored = payload()?;
        let other = ns3::encode(&SecretString::from("another planted password".to_owned()))?;
        target.running_config = parse(&format!(
            "interface PPTP0\n authentication password ns3 {other}\n!\n"
        ))?;
        let source = SourceConfig::from_bytes(body(&stored).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let password = items
            .iter()
            .find(|item| item.before.contains("authentication password"))
            .ok_or("a password line")?;
        assert_eq!(password.disposition, Disposition::Conflict, "{password:?}");
        for item in connection(&items, "PPTP0")
            .into_iter()
            .filter(|item| !item.before.contains("authentication password"))
        {
            assert_eq!(item.disposition, Disposition::SkipHardware, "{item:?}");
            assert_eq!(item.rule_id, "tunnel-connection-held", "{item:?}");
            assert_eq!(item.reason.key(), "migration-reason-tunnel-held");
            assert!(item.output.is_none(), "nothing is sent for {item:?}");
        }
        for item in connection(&items, "Gre0") {
            assert_eq!(item.disposition, Disposition::Copy, "{item:?}");
        }

        let mut choices = Choices::default();
        let _new: bool = choices
            .overwrite_scalars
            .insert("interface PPTP0 authentication password ns3".to_owned());
        let resolved = Planner::classify(&source, &target, &MigrationMaps::default(), &choices)?;
        for item in connection(&resolved, "PPTP0") {
            assert_eq!(item.disposition, Disposition::Copy, "{item:?}");
        }
        Ok(())
    }
}
