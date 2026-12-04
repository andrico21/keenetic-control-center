//! The engine's two helpers for a migration with lines left out and lines included by number:
//! `SourceConfig::without` and `Planner::include_keys`.
//!
//! The command line, the MCP tools and the Web wizard all plan the source without the lines
//! the operator left out, keep each kept line's number in the whole source, and turn the
//! numbers of the lines the operator includes into the planner's include keys.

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

    use kcc_config::config_text::flatten;
    use kcc_migrate::{
        inventory::{InventoryClient, TargetInventory, source_version},
        planner::{Choices, IncludeError, Planner},
        rules::include,
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile, outbound::loopback_client,
    };
    use secrecy::SecretString;

    /// The header of a source file the planner reads.
    const HEADER: &str = "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\n";

    /// A source of four lines, numbered as `flatten` numbers them.
    ///
    /// They are a port the target lacks (0), a plain line (1), the DECT base PIN, which no
    /// read can answer for (2), and the packet capture, which is not hardware (3).
    fn fixture(pin: &str) -> Result<SourceConfig, Box<dyn Error>> {
        let text = format!(
            "{HEADER}interface GigabitEthernet0/3\n description spare\n!\ninterface Bridge5\n description lab\n!\nnvox dect base pin {pin}\nmonitor capture interface Bridge0 enable\n"
        );
        Ok(SourceConfig::from_bytes(text.as_bytes())?)
    }

    /// A real read-only inventory of the default fake router with an empty interface list.
    ///
    /// Every switch port, VLAN, base port and radio line of a source reads as missing.
    async fn target_without_interfaces() -> Result<TargetInventory, Box<dyn Error>> {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let (address, handle) = router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let url = RouterUrl::from_str(&format!("http://{address}"))?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let client = InventoryClient::from_client(&loopback_client(url, credentials).await?);
        let mut collected =
            TargetInventory::collect(&client, Some(source_version("4.3.0")?)).await?;
        handle.shutdown().await?;
        collected.interface_inventory = Some(BTreeSet::new());
        Ok(collected)
    }

    /// The source's lines as text, in order.
    fn lines_of(source: &SourceConfig) -> Vec<String> {
        flatten(&source.ast)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Leaving lines out removes them and the contexts they empty, and every kept line
    /// keeps its number in the whole source.
    #[test]
    fn without_removes_lines_and_emptied_contexts_and_maps_numbers_back()
    -> Result<(), Box<dyn Error>> {
        let source = SourceConfig::from_bytes(
            b"interface Bridge1\n description one\n ip address 192.0.2.1 255.255.255.0\n!\ninterface Bridge2\n description two\n!\nip host one.example 192.0.2.9\n",
        )?;
        let (trimmed, kept) = source.without(&BTreeSet::from([1, 2]));
        assert_eq!(
            lines_of(&trimmed),
            [
                "interface Bridge1 description one",
                "ip host one.example 192.0.2.9"
            ],
            "the left-out settings and the emptied Bridge2 are gone"
        );
        assert_eq!(kept, [0, 3], "kept settings keep their whole-source index");
        assert_eq!(
            lines_of(&source).len(),
            4,
            "the source itself is not changed"
        );
        Ok(())
    }

    /// A number the source has no line for names nothing: the result is the one without it.
    #[test]
    fn without_ignores_numbers_the_source_does_not_have() -> Result<(), Box<dyn Error>> {
        let source = fixture("0")?;
        let (alone, alone_kept) = source.without(&BTreeSet::from([1]));
        let (beyond, beyond_kept) = source.without(&BTreeSet::from([1, 99, usize::MAX]));
        assert_eq!(lines_of(&alone), lines_of(&beyond));
        assert_eq!(alone_kept, beyond_kept);
        assert_eq!(beyond_kept, [0, 2, 3]);
        let (whole, whole_kept) = source.without(&BTreeSet::new());
        assert_eq!(lines_of(&whole), lines_of(&source));
        assert_eq!(whole_kept, [0, 1, 2, 3]);
        Ok(())
    }

    /// A line the target left out with an answer about its hardware is includable.
    ///
    /// Its key is the line's words without the last one: neither the last word of the
    /// port's line nor the DECT PIN is in a key.
    #[tokio::test]
    async fn an_includable_line_has_its_key_without_its_last_word() -> Result<(), Box<dyn Error>> {
        let pin = format!("{}{}", 4821_u16, 7_u8);
        let source = fixture(&pin)?;
        let target = target_without_interfaces().await?;
        let kept = [0, 1, 2, 3];

        let keys = Planner::include_keys(
            &source,
            (&source, &kept),
            &target,
            &Choices::default(),
            &BTreeSet::from([0, 2]),
        )?;

        let lines = flatten(&source.ast);
        let expected = [0, 2]
            .iter()
            .filter_map(|&index| lines.get(index).and_then(include::key))
            .collect::<BTreeSet<_>>();
        assert_eq!(keys, expected);
        assert_eq!(keys.len(), 2, "one key for each included line");
        assert!(
            keys.iter()
                .all(|key| !key.split(' ').any(|word| word == "spare" || word == pin)),
            "a key holds the last word of a line: {keys:?}"
        );
        assert!(
            keys.contains("interface GigabitEthernet0/3 description"),
            "{keys:?}"
        );
        assert!(keys.contains("nvox dect base pin"), "{keys:?}");
        Ok(())
    }

    /// A line the target did not leave out with an answer, and a number the source does not
    /// have, are refused by number and name no part of the line.
    #[tokio::test]
    async fn a_line_that_is_not_includable_or_not_there_is_refused() -> Result<(), Box<dyn Error>> {
        let pin = format!("{}{}", 4821_u16, 7_u8);
        let source = fixture(&pin)?;
        let target = target_without_interfaces().await?;
        let kept = [0, 1, 2, 3];
        let ask = |numbers: &[usize]| {
            Planner::include_keys(
                &source,
                (&source, &kept),
                &target,
                &Choices::default(),
                &numbers.iter().copied().collect(),
            )
        };

        assert!(
            matches!(ask(&[1]), Err(IncludeError::NotIncludable { index: 1 })),
            "a copied line is not left out for its hardware"
        );
        assert!(
            matches!(ask(&[3]), Err(IncludeError::NotIncludable { index: 3 })),
            "the packet capture carries no answer about hardware"
        );
        assert!(
            matches!(ask(&[99]), Err(IncludeError::UnknownLine { index: 99 })),
            "the source has no line 99"
        );
        assert!(
            matches!(
                ask(&[0, 3, 99]),
                Err(IncludeError::NotIncludable { index: 3 })
            ),
            "the first refusal, in the order of the numbers, is the one reported"
        );
        assert!(
            matches!(ask(&[0, 99]), Err(IncludeError::UnknownLine { index: 99 })),
            "an includable line does not hide an unknown one"
        );
        assert_eq!(ask(&[])?, BTreeSet::new(), "an empty list asks for nothing");
        for refused in [ask(&[2, 3]), ask(&[3])] {
            let text = match refused {
                Ok(keys) => format!("{keys:?}"),
                Err(error) => format!("{error} {error:?}"),
            };
            assert!(!text.contains(&pin), "the refusal shows the PIN: {text}");
        }
        Ok(())
    }

    /// A line is includable only while the target still leaves it out: a target that has
    /// the port copies the line, so it is not an include.
    #[tokio::test]
    async fn a_line_the_target_confirms_is_not_includable() -> Result<(), Box<dyn Error>> {
        let source = fixture("0")?;
        let mut target = target_without_interfaces().await?;
        target.interface_inventory = Some(BTreeSet::from(["GigabitEthernet0/3".to_owned()]));

        let refused = Planner::include_keys(
            &source,
            (&source, &[0, 1, 2, 3]),
            &target,
            &Choices::default(),
            &BTreeSet::from([0]),
        );

        assert!(
            matches!(refused, Err(IncludeError::NotIncludable { index: 0 })),
            "{refused:?}"
        );
        Ok(())
    }

    /// The numbers are the whole source's, whatever is left out.
    ///
    /// A source without its first lines still includes the line that is third in the whole
    /// source, and refuses a line that was left out.
    #[tokio::test]
    async fn the_numbers_are_those_of_the_whole_source() -> Result<(), Box<dyn Error>> {
        let pin = format!("{}{}", 4821_u16, 7_u8);
        let whole = fixture(&pin)?;
        let target = target_without_interfaces().await?;
        let (trimmed, kept) = whole.without(&BTreeSet::from([0, 1]));
        assert_eq!(kept, [2, 3]);

        let included = Planner::include_keys(
            &whole,
            (&trimmed, &kept),
            &target,
            &Choices::default(),
            &BTreeSet::from([2]),
        )?;
        assert_eq!(included, BTreeSet::from(["nvox dect base pin".to_owned()]));

        let left_out = Planner::include_keys(
            &whole,
            (&trimmed, &kept),
            &target,
            &Choices::default(),
            &BTreeSet::from([0]),
        );
        assert!(
            matches!(left_out, Err(IncludeError::NotIncludable { index: 0 })),
            "{left_out:?}"
        );
        Ok(())
    }
}
