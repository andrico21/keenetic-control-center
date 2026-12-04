//! What the target's `show interface` says it has: hardware names come from the router's
//! own `id` of an entry of a hardware kind, never from a name an operator can choose.
//!
//! An interface can be renamed to any text, and the answer lists that alias beside the
//! `id`. A bridge renamed `GigabitEthernet0/4`, or an entry spelled like a port that is no
//! port, must not make the target "have" the port: the lines bound to that hardware read
//! `target-lacks`. An alias still answers the one lookup that needs it, the member of a
//! bridge, and a list shaped like a real router's still reads `matches`.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use core::{error::Error, str::FromStr as _};

    use kcc_migrate::{
        inventory::{InventoryClient, TargetInventory},
        planner::{Choices, MigrationMaps, Planner},
        rules::{Disposition, evidence::Evidence},
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials, version::FirmwareVersion};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, capture::replay::Replay, outbound::loopback_client,
    };
    use secrecy::SecretString;
    use serde_json::{Map, Value, json};

    /// A switch port, a switch VLAN, a base port and a radio, none of which the hostile
    /// lists below have.
    const HARDWARE: [(&str, &str); 4] = [
        ("GigabitEthernet0/4", "port"),
        ("GigabitEthernet0/Vlan5", "vlan"),
        ("GigabitEthernet9", "base port"),
        ("WifiMaster7", "radio"),
    ];

    /// The source of [`HARDWARE`], a bridge membership naming the alias `host-9`, and one
    /// naming the access point `WifiMaster0/AccessPoint1`.
    fn source() -> Result<SourceConfig, Box<dyn Error>> {
        let mut text = "! $$$ Model: Keenetic Ultra\n! $$$ Version: 5.1.0\n".to_owned();
        text.extend(
            HARDWARE
                .iter()
                .map(|(name, _kind)| format!("interface {name}\n description x\n!\n")),
        );
        text.push_str("interface Bridge5\n include host-9\n include WifiMaster0/AccessPoint1\n!\n");
        Ok(SourceConfig::from_bytes(text.as_bytes())?)
    }

    /// The inventory of a fake that replays the committed fixtures but answers `show
    /// interface` with `list`.
    async fn inventory(list: Value) -> Result<TargetInventory, Box<dyn Error>> {
        let router = Replay::committed()?
            .builder()?
            .show_fixture("interface", list)
            .build()?;
        let (address, handle) = router.serve(([127, 0, 0, 1], 0).into()).await?;
        let url = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
        let collected =
            TargetInventory::collect(&client, Some(FirmwareVersion::from_str("5.1.0")?)).await?;
        handle.shutdown().await?;
        Ok(collected)
    }

    /// What the target answered for each of [`HARDWARE`], in order.
    async fn answers(list: Value) -> Result<Vec<Option<Evidence>>, Box<dyn Error>> {
        let target = inventory(list).await?;
        let items = Planner::classify(
            &source()?,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        Ok(HARDWARE
            .iter()
            .map(|(name, _kind)| {
                items
                    .iter()
                    .find(|item| item.before.starts_with(&format!("interface {name} ")))
                    .and_then(|item| item.evidence)
            })
            .collect())
    }

    /// The answer of the one membership line `include <member>` of `Bridge5`.
    async fn member(list: Value, member: &str) -> Result<Option<Evidence>, Box<dyn Error>> {
        let target = inventory(list).await?;
        let items = Planner::classify(
            &source()?,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        let found = items
            .iter()
            .find(|item| item.before == format!("interface Bridge5 include {member}"))
            .ok_or("no membership item")?;
        assert_eq!(
            found.disposition == Disposition::SkipHardware,
            found.evidence.is_some(),
            "a membership is left out exactly when the target lacks the member"
        );
        Ok(found.evidence)
    }

    /// An interface entry as the router prints it.
    fn entry(id: &str, kind: &str, alias: &str) -> Value {
        json!({"id": id, "type": kind, "interface-name": alias})
    }

    /// Todo 47: an alias an operator chose never makes the target have the hardware.
    ///
    /// A bridge named like a port, like a switch (whose VLANs hang on it) and like a radio.
    #[tokio::test]
    async fn an_alias_spelled_like_hardware_is_not_that_hardware() -> Result<(), Box<dyn Error>> {
        for alias in [
            "GigabitEthernet0/4",
            "GigabitEthernet0",
            "WifiMaster7",
            "GigabitEthernet9",
        ] {
            let list = json!({"Bridge9": entry("Bridge9", "Bridge", alias)});
            assert_eq!(
                answers(list).await?,
                vec![Some(Evidence::TargetLacks); 4],
                "a bridge named {alias}"
            );
        }
        Ok(())
    }

    /// Todo 47: an entry of another kind, or one that spells a hardware name for the wrong
    /// kind, contributes no hardware.
    ///
    /// The kind and the shape of the `id` must both say hardware.
    #[tokio::test]
    async fn only_an_entry_of_a_hardware_kind_with_the_id_of_that_kind_is_hardware()
    -> Result<(), Box<dyn Error>> {
        let spoofs = [
            entry("GigabitEthernet0/4", "Bridge", "Bridge9"),
            entry("GigabitEthernet0/Vlan5", "Wireguard", "Wireguard9"),
            entry("WifiMaster7", "AccessPoint", "x"),
            entry("GigabitEthernet9", "Port", "x"),
            entry("GigabitEthernet0/4", "Vlan", "x"),
            entry("GigabitEthernet0/Vlan5", "Port", "x"),
            entry("GigabitEthernet0/4", "WifiMaster", "x"),
            entry("WifiMaster7", "Port", "x"),
        ];
        for spoof in spoofs {
            let list = json!({"x": spoof.clone()});
            assert_eq!(
                answers(list).await?,
                vec![Some(Evidence::TargetLacks); 4],
                "{spoof}"
            );
        }
        let untyped =
            json!({"x": {"id": "GigabitEthernet0/4", "interface-name": "GigabitEthernet0/4"}});
        assert_eq!(
            answers(untyped).await?,
            vec![Some(Evidence::TargetLacks); 4]
        );
        Ok(())
    }

    /// Todo 47: an `id` that is not text contributes nothing, and the map key never stands
    /// for it.
    #[tokio::test]
    async fn an_id_that_is_not_text_is_no_hardware() -> Result<(), Box<dyn Error>> {
        for bad in [json!(5_u32), json!(null)] {
            let list = json!({"GigabitEthernet0/4": {"id": bad.clone(), "type": "Port"}});
            assert_eq!(
                answers(list).await?,
                vec![Some(Evidence::TargetLacks); 4],
                "{bad}"
            );
        }
        let keyed = json!({"GigabitEthernet0/4": {"type": "Port"}});
        assert_eq!(answers(keyed).await?, vec![Some(Evidence::TargetLacks); 4]);
        for refused in [json!(["GigabitEthernet0/4"]), json!({})] {
            let list = json!({"GigabitEthernet0/4": {"id": refused.clone(), "type": "Port"}});
            assert!(
                inventory(list).await.is_err(),
                "an id of {refused} is not read at all"
            );
        }
        Ok(())
    }

    /// Todo 47: look-alike and control-character names are other names.
    #[tokio::test]
    async fn a_look_alike_or_a_name_with_control_characters_is_no_hardware()
    -> Result<(), Box<dyn Error>> {
        for (id, kind) in [
            ("GigabitEthernet0/4\n", "Port"),
            ("GigabitEthernet0/4\u{0}", "Port"),
            ("Gigabit\u{415}thernet0/4", "Port"),
            (" GigabitEthernet0/4", "Port"),
            ("WifiMaster7\n", "WifiMaster"),
            ("GigabitEthernet0/Vlan5\u{0}", "Vlan"),
            ("GigabitEthernet9\n", "GigabitEthernet"),
        ] {
            let list = json!({"x": entry(id, kind, "x")});
            assert_eq!(
                answers(list).await?,
                vec![Some(Evidence::TargetLacks); 4],
                "{id:?}"
            );
        }
        Ok(())
    }

    /// Todo 47: a very long list is read, and none of its look-alike entries is hardware.
    #[tokio::test]
    async fn a_list_of_a_hundred_thousand_entries_is_read_and_confirms_nothing()
    -> Result<(), Box<dyn Error>> {
        let mut list = Map::new();
        for number in 0..100_000_u32 {
            drop(list.insert(
                format!("k{number}"),
                json!({"id": format!("Bridge{number}"), "type": "Bridge"}),
            ));
        }
        drop(list.insert(
            "spoof".to_owned(),
            entry("Bridge100000", "Bridge", "GigabitEthernet0/4"),
        ));
        assert_eq!(
            answers(Value::Object(list)).await?,
            vec![Some(Evidence::TargetLacks); 4]
        );
        Ok(())
    }

    /// Todo 47: entries of a hardware kind named by their own `id` are hardware, whatever
    /// alias they carry.
    #[tokio::test]
    async fn an_entry_of_a_hardware_kind_with_its_own_id_is_that_hardware()
    -> Result<(), Box<dyn Error>> {
        let list = json!({
            "0": entry("GigabitEthernet0/4", "Port", "4"),
            "GigabitEthernet0": entry("GigabitEthernet0", "GigabitEthernet", "GigabitEthernet0"),
            "GigabitEthernet9": entry("GigabitEthernet9", "GigabitEthernet", "Uplink"),
            "GigabitEthernet0/Vlan5": entry("GigabitEthernet0/Vlan5", "Vlan", "GigabitEthernet0/Vlan5"),
            "WifiMaster7": entry("WifiMaster7", "WifiMaster", "WifiMaster7"),
        });
        assert_eq!(answers(list).await?, vec![Some(Evidence::Matches); 4]);
        let by_switch =
            json!({"GigabitEthernet0": entry("GigabitEthernet0", "GigabitEthernet", "x")});
        assert_eq!(
            answers(by_switch).await?,
            [
                Some(Evidence::TargetLacks),
                Some(Evidence::Matches),
                Some(Evidence::TargetLacks),
                Some(Evidence::TargetLacks)
            ],
            "a VLAN is confirmed by its switch alone"
        );
        Ok(())
    }

    /// Todo 47: a bridge's member named by an alias, or by the id of an interface that is
    /// no hardware, is found; one nobody has is not.
    #[tokio::test]
    async fn a_bridge_member_is_found_by_its_alias_or_its_own_id() -> Result<(), Box<dyn Error>> {
        let list = json!({
            "WifiMaster0/AccessPoint1": entry("WifiMaster0/AccessPoint1", "AccessPoint", "host-9"),
        });
        assert_eq!(member(list.clone(), "host-9").await?, None, "by alias");
        assert_eq!(
            member(list.clone(), "WifiMaster0/AccessPoint1").await?,
            None,
            "by id"
        );
        assert_eq!(
            member(json!({}), "host-9").await?,
            Some(Evidence::TargetLacks),
            "nobody has it"
        );
        Ok(())
    }
}
