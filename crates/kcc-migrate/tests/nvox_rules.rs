//! How the migration treats telephony: SIP lines and the settings the lines share are copied, a
//! password only as a secret, the DECT base, the phone ports and the handsets a line names are
//! hardware of the source and are held until an operator includes them, and a SIP line is sent
//! whole or not at all.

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
    use secrecy::SecretString;

    /// The password of the source's line, built at run time.
    fn password() -> String {
        format!("planted sip {}", process::id())
    }

    /// The payload a router prints for `password`.
    fn payload(password: &str) -> Result<String, Box<dyn Error>> {
        Ok(ns3::encode(&SecretString::from(password.to_owned()))?)
    }

    /// A source with a SIP line, the settings lines share, the DECT base, a handset, a phone port
    /// and the handset mask of the line.
    fn body(stored: &str) -> String {
        [
            "! $$$ Model: Keenetic Giga".to_owned(),
            "! $$$ Version: 5.1.3".to_owned(),
            "nvox".to_owned(),
            " sip line-1".to_owned(),
            "  login user-1".to_owned(),
            format!("  password ns3 {stored}"),
            "  domain sip-1.example.invalid".to_owned(),
            "  incoming-mask 0000000001".to_owned(),
            " sip-common".to_owned(),
            "  udp-port 5060".to_owned(),
            " dect".to_owned(),
            "  base".to_owned(),
            "   handset-poll-interval 5".to_owned(),
            "  handset 0000000001".to_owned(),
            "   name name-1".to_owned(),
            " fxs".to_owned(),
            "  country DE".to_owned(),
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

    /// The classified line that holds `word`.
    fn line<'items>(
        items: &'items [ClassifiedItem],
        word: &str,
    ) -> Result<&'items ClassifiedItem, Box<dyn Error>> {
        items
            .iter()
            .find(|item| item.before.trim().contains(word))
            .ok_or_else(|| format!("no item with {word}").into())
    }

    /// Lines of a SIP line and its shared settings are copied.
    ///
    /// A password goes as a secret, never in
    /// the plan text; the DECT base, the handset, the phone port and the handset mask are held as
    /// hardware of the source with their reason. An operator can include the DECT, phone port and
    /// handset lines by number; the handset mask stays unsupported even then, because the catalog
    /// types the handset as `1`, `2` or the word `String`, and kcc sends no value it cannot check.
    #[tokio::test]
    async fn lines_are_copied_and_the_hardware_of_the_source_is_held() -> Result<(), Box<dyn Error>>
    {
        let stored = payload(&password())?;
        let source = SourceConfig::from_bytes(body(&stored).as_bytes())?;
        let target = inventory().await?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        for word in ["login user-1", "domain sip-1", "udp-port 5060", "password"] {
            let item = line(&items, word)?;
            assert_eq!(item.disposition, Disposition::Copy, "{word}: {item:?}");
        }
        let secret = line(&items, "password")?;
        assert_eq!(secret.rule_id, "copy-ns3-secret");
        assert!(
            !format!("{secret:?}").contains(&stored)
                && !format!("{secret:?}").contains(&password()),
            "the credential is in no printed form of the item"
        );
        for (word, rule) in [
            ("incoming-mask", "hardware-nvox-sip-incoming-mask"),
            ("handset-poll-interval", "hardware-nvox-dect"),
            ("name name-1", "hardware-nvox-dect"),
            ("country DE", "hardware-nvox-fxs"),
        ] {
            let item = line(&items, word)?;
            assert_eq!(
                item.disposition,
                Disposition::SkipHardware,
                "{word}: {item:?}"
            );
            assert_eq!(item.rule_id, rule, "{word}");
            assert_eq!(
                item.reason.key(),
                "migration-reason-hardware-telephony",
                "{word}"
            );
        }
        let mut choices = Choices::default();
        for word in ["handset-poll-interval", "incoming-mask"] {
            let held = line(&items, word)?;
            let _new: bool = choices.include.insert(held.source_index);
        }
        let included = Planner::classify(&source, &target, &MigrationMaps::default(), &choices)?;
        assert_eq!(
            line(&included, "handset-poll-interval")?.disposition,
            Disposition::Copy,
            "an included DECT line is copied"
        );
        assert_eq!(
            line(&included, "incoming-mask")?.disposition,
            Disposition::Unsupported,
            "the mask names a handset the catalog cannot check, so it is never sent"
        );
        Ok(())
    }

    /// A SIP line is sent whole or not at all.
    ///
    /// The target's own password for the line differs, so
    /// the password line waits for the operator's choice, and the other lines of the line are
    /// held meanwhile; once the operator overwrites the target's password, all are copied.
    #[tokio::test]
    async fn a_line_is_held_while_its_password_line_is_not_sent() -> Result<(), Box<dyn Error>> {
        let mut target = inventory().await?;
        let stored = payload(&password())?;
        let other = payload(&format!("{}-other", password()))?;
        target.running_config = parse(&format!("nvox\n sip line-1\n  password ns3 {other}\n!\n"))?;
        let source = SourceConfig::from_bytes(body(&stored).as_bytes())?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let password_line = line(&items, "password")?;
        assert_eq!(
            password_line.disposition,
            Disposition::Conflict,
            "{password_line:?}"
        );
        for word in ["login user-1", "domain sip-1"] {
            let item = line(&items, word)?;
            assert!(
                !matches!(item.disposition, Disposition::Copy | Disposition::Remap),
                "{word}: {item:?}"
            );
            assert_eq!(
                item.reason.key(),
                "migration-reason-nvox-line-held",
                "{word}"
            );
            assert_eq!(item.rule_id, "nvox-line-held", "{word}");
            assert!(item.output.is_none(), "nothing is sent for {word}");
        }
        let shared = line(&items, "udp-port 5060")?;
        assert_eq!(
            shared.disposition,
            Disposition::Copy,
            "another line's settings are not held"
        );

        let mut choices = Choices::default();
        let _new: bool = choices
            .overwrite_scalars
            .insert("nvox sip line-1 password ns3".to_owned());
        let resolved = Planner::classify(&source, &target, &MigrationMaps::default(), &choices)?;
        for word in ["password", "login user-1", "domain sip-1"] {
            let item = line(&resolved, word)?;
            assert_eq!(item.disposition, Disposition::Copy, "{word}: {item:?}");
        }
        Ok(())
    }
    /// The incoming call filter of a SIP line is copied.
    ///
    /// The review names the numbers of its two lists as private; a list whose line is held keeps
    /// the reason of the hold.
    #[tokio::test]
    async fn a_call_filter_is_copied_and_the_review_names_its_numbers_private()
    -> Result<(), Box<dyn Error>> {
        let number = |index: u32| format!("+{}", 440_000_000_u32.saturating_add(index));
        let stored = payload(&password())?;
        let text = [
            "! $$$ Model: Keenetic Giga".to_owned(),
            "! $$$ Version: 5.1.3".to_owned(),
            "nvox".to_owned(),
            " sip line-1".to_owned(),
            "  login user-1".to_owned(),
            format!("  password ns3 {stored}"),
            format!("  blacklist {}", number(1)),
            format!("  whitelist \"{}|{}\"", number(2), number(3)),
            "  enable-blacklist".to_owned(),
            "!".to_owned(),
            String::new(),
        ]
        .join("\n");
        let source = SourceConfig::from_bytes(text.as_bytes())?;
        let mut target = inventory().await?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let single = line(&items, "blacklist +")?;
        assert_eq!(single.disposition, Disposition::Copy, "{single:?}");
        assert_eq!(single.rule_id, "copy-nvox-call-filter");
        assert_eq!(single.reason.key(), "migration-reason-private-numbers");
        // The catalog's line check refuses a `|` (a pipe), as it does in a `digit-map`: a list of
        // several numbers is left out as unsupported, never dropped silently.
        let several = line(&items, "whitelist +")?;
        assert_eq!(several.disposition, Disposition::Unsupported, "{several:?}");
        assert_eq!(several.reason.key(), "migration-reason-unsupported-command");
        let switch = line(&items, "enable-blacklist")?;
        assert_eq!(switch.rule_id, "default-copy", "{switch:?}");

        let other = payload(&format!("{}-other", password()))?;
        target.running_config = parse(&format!("nvox\n sip line-1\n  password ns3 {other}\n!\n"))?;
        let held = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;
        let list = line(&held, "blacklist +")?;
        assert_eq!(list.rule_id, "nvox-line-held", "{list:?}");
        assert_eq!(list.reason.key(), "migration-reason-nvox-line-held");
        Ok(())
    }

    /// A source SIP line with a password and the given lines of its call filter.
    fn filter_source(filter: &[String]) -> Result<SourceConfig, Box<dyn Error>> {
        let stored = payload(&password())?;
        let mut lines = vec![
            "! $$$ Model: Keenetic Giga".to_owned(),
            "! $$$ Version: 5.1.3".to_owned(),
            "nvox".to_owned(),
            " sip line-1".to_owned(),
            "  login user-1".to_owned(),
            format!("  password ns3 {stored}"),
        ];
        lines.extend(filter.iter().map(|line| format!("  {line}")));
        lines.extend(["!".to_owned(), String::new()]);
        Ok(SourceConfig::from_bytes(lines.join("\n").as_bytes())?)
    }

    /// The switches of a list whose numbers are not sent are held with it.
    ///
    /// A whitelist that is enabled without its numbers would refuse every incoming call, so the
    /// group is held whole, with a reason of its own, and a group that can be built is copied whole.
    #[tokio::test]
    async fn the_switches_of_a_list_that_is_not_sent_are_held_with_it() -> Result<(), Box<dyn Error>>
    {
        let number = |index: u32| format!("+{}", 440_000_000_u32.saturating_add(index));
        let source = filter_source(&[
            format!("whitelist \"{}|{}\"", number(2), number(3)),
            "enable-whitelist".to_owned(),
            "enable-whitelist-phonebook".to_owned(),
            format!("blacklist {}", number(1)),
            "enable-blacklist".to_owned(),
        ])?;
        let target = inventory().await?;

        let items = Planner::classify(
            &source,
            &target,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let several = line(&items, "whitelist +")?;
        assert_eq!(several.disposition, Disposition::Unsupported, "{several:?}");
        for word in ["enable-whitelist", "enable-whitelist-phonebook"] {
            let held = line(&items, word)?;
            assert_eq!(held.disposition, Disposition::SkipHardware, "{word}");
            assert_eq!(held.rule_id, "nvox-filter-held", "{word}");
            assert_eq!(held.reason.key(), "migration-reason-nvox-filter-held");
            assert!(held.output.is_none(), "nothing is sent for {word}");
        }
        let sent = line(&items, "enable-blacklist")?;
        assert_eq!(sent.disposition, Disposition::Copy, "{sent:?}");
        let list = line(&items, "blacklist +")?;
        assert_eq!(list.disposition, Disposition::Copy, "{list:?}");
        Ok(())
    }

    /// The numbers of a whitelist are private, as those of a blacklist are.
    #[tokio::test]
    async fn a_whitelist_names_its_numbers_private() -> Result<(), Box<dyn Error>> {
        let number = format!("+{}", 440_000_007_u32);
        let source =
            filter_source(&[format!("whitelist {number}"), "enable-whitelist".to_owned()])?;

        let items = Planner::classify(
            &source,
            &inventory().await?,
            &MigrationMaps::default(),
            &Choices::default(),
        )?;

        let list = line(&items, "whitelist +")?;
        assert_eq!(list.disposition, Disposition::Copy, "{list:?}");
        assert_eq!(list.rule_id, "copy-nvox-call-filter");
        assert_eq!(list.reason.key(), "migration-reason-private-numbers");
        let switch = line(&items, "enable-whitelist")?;
        assert_eq!(switch.disposition, Disposition::Copy, "{switch:?}");
        Ok(())
    }

    /// A case's name, its whitelist line, the lines left out, and the switches held and sent.
    type Case<'case> = (
        &'case str,
        &'case str,
        &'case [usize],
        &'case [&'case str],
        &'case [&'case str],
    );

    /// Leaving a list line out of the source holds that list's switches, and nothing else.
    #[tokio::test]
    async fn a_list_left_out_of_the_source_holds_its_switches() -> Result<(), Box<dyn Error>> {
        const WHITE: [&str; 2] = ["enable-whitelist", "enable-whitelist-phonebook"];
        const BLACK: [&str; 1] = ["enable-blacklist"];
        let number = |index: u32| format!("+{}", 440_000_000_u32.saturating_add(index));
        let single = format!("whitelist {}", number(2));
        let several = format!("whitelist \"{}|{}\"", number(2), number(3));
        let target = inventory().await?;
        // Lines 0 and 1 are the login and the password, the filter lines follow from 2.
        let cases: [Case<'_>; 5] = [
            ("one number", &single, &[2], &WHITE, &BLACK),
            ("several numbers", &several, &[2], &WHITE, &BLACK),
            ("blacklist", &single, &[5], &BLACK, &WHITE),
            ("list and its switches", &single, &[2, 3, 4], &[], &BLACK),
            (
                "unrelated line",
                &single,
                &[0],
                &[],
                &["enable-whitelist", "enable-blacklist"],
            ),
        ];
        for (name, whitelist, left_out, held, sent) in cases {
            let source = filter_source(&[
                whitelist.to_owned(),
                "enable-whitelist".to_owned(),
                "enable-whitelist-phonebook".to_owned(),
                format!("blacklist {}", number(1)),
                "enable-blacklist".to_owned(),
            ])?;
            let trimmed = source.without(&left_out.iter().copied().collect());

            let items = Planner::classify(
                &trimmed,
                &target,
                &MigrationMaps::default(),
                &Choices::default(),
            )?;

            for word in held {
                let item = line(&items, word)?;
                assert_eq!(item.rule_id, "nvox-filter-held", "{name}: {word}");
                assert_eq!(
                    item.disposition,
                    Disposition::SkipHardware,
                    "{name}: {word}"
                );
                assert!(item.output.is_none(), "{name}: {word}");
            }
            for word in sent {
                let item = line(&items, word)?;
                assert_eq!(item.disposition, Disposition::Copy, "{name}: {word}");
            }
            let count = items
                .iter()
                .filter(|item| item.rule_id == "nvox-filter-held")
                .count();
            assert_eq!(count, held.len(), "{name}");
        }
        Ok(())
    }
}
