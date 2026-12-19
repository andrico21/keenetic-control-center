//! Lines are included by their number in the whole source, and only the line numbered is
//! included (todo 47).
//!
//! The command line, the MCP tools and the Web wizard plan the source without the lines the
//! operator left out; such a source keeps the numbers its lines have in the whole one, so a
//! number names one line whatever else is left out. Lines that differ only in their last
//! word (phone ports, the flag lines of a radio, a port's two `switchport mode` lines, a
//! bridge's members) used to share one include key; each has its own number.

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
        planner::{Choices, IncludeError, MigrationMaps, Planner},
        rules::Disposition,
        source::SourceConfig,
    };
    use kcc_rci::{RouterUrl, auth::Credentials};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, model::Profile, outbound::loopback_client,
    };
    use secrecy::SecretString;

    /// The header of a source file the planner reads.
    const HEADER: &str = "! $$$ Model: Keenetic Giga\n! $$$ Version: 4.3.0\n";

    /// Lines that differ only in their last word, none of which the target has: two phone
    /// ports (0, 1), a port's two modes (2, 3), a radio's three flags (4, 5, 6) and two
    /// members of a bridge (7, 8).
    const SIBLINGS: &str = "nvox fxs port 1\nnvox fxs port 2\ninterface GigabitEthernet0/9\n switchport mode access\n switchport mode trunk\n!\ninterface WifiMaster7\n up\n tx-burst\n spatial-reuse\n!\ninterface Bridge1\n include GigabitEthernet0/8\n include GigabitEthernet0/7\n!\n";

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

    /// The numbers of the lines of `source` that are not left out for their hardware once
    /// the operator includes `include`, in the order the plan lists them.
    fn taken(
        source: &SourceConfig,
        target: &TargetInventory,
        include: &BTreeSet<usize>,
    ) -> Result<Vec<usize>, Box<dyn Error>> {
        let mut choices = Choices::default();
        choices.include.clone_from(include);
        let items = Planner::classify(source, target, &MigrationMaps::default(), &choices)?;
        Ok(items
            .iter()
            .filter(|item| item.disposition != Disposition::SkipHardware)
            .map(|item| item.source_index)
            .collect())
    }

    /// Leaving lines out removes them and the contexts they empty, and every kept line
    /// keeps its number in the whole source.
    #[test]
    fn without_removes_lines_and_emptied_contexts_and_keeps_the_whole_numbers()
    -> Result<(), Box<dyn Error>> {
        let source = SourceConfig::from_bytes(
            b"interface Bridge1\n description one\n ip address 192.0.2.1 255.255.255.0\n!\ninterface Bridge2\n description two\n!\nip host one.example 192.0.2.9\n",
        )?;
        let trimmed = source.without(&BTreeSet::from([1, 2]));
        assert_eq!(
            lines_of(&trimmed),
            [
                "interface Bridge1 description one",
                "ip host one.example 192.0.2.9"
            ],
            "the left-out settings and the emptied Bridge2 are gone"
        );
        assert_eq!(
            [0, 1].map(|index| trimmed.number_of(index)),
            [0, 3],
            "kept settings keep their whole-source number"
        );
        assert_eq!(trimmed.whole_len(), 4, "the whole source had four lines");
        assert_eq!(
            lines_of(&source).len(),
            4,
            "the source itself is not changed"
        );
        assert_eq!(source.whole_len(), 4);
        assert_eq!(
            source.number_of(2),
            2,
            "a whole source numbers its own lines"
        );
        Ok(())
    }

    /// A number the source has no line for names nothing: the result is the one without it.
    #[test]
    fn without_ignores_numbers_the_source_does_not_have() -> Result<(), Box<dyn Error>> {
        let source = fixture("0")?;
        let alone = source.without(&BTreeSet::from([1]));
        let beyond = source.without(&BTreeSet::from([1, 99, usize::MAX]));
        assert_eq!(lines_of(&alone), lines_of(&beyond));
        let numbers = |view: &SourceConfig| [0, 1, 2].map(|index| view.number_of(index));
        assert_eq!(numbers(&alone), numbers(&beyond));
        assert_eq!(numbers(&beyond), [0, 2, 3]);
        let whole = source.without(&BTreeSet::new());
        assert_eq!(lines_of(&whole), lines_of(&source));
        assert_eq!(
            [0, 1, 2, 3].map(|index| whole.number_of(index)),
            [0, 1, 2, 3]
        );
        Ok(())
    }

    /// Leaving lines out of a source that has lines left out numbers by the whole source.
    #[test]
    fn a_source_without_lines_can_lose_more_and_keeps_the_whole_numbers()
    -> Result<(), Box<dyn Error>> {
        let source = fixture("0")?;
        let again = source
            .without(&BTreeSet::from([0]))
            .without(&BTreeSet::from([0]));
        assert_eq!(
            lines_of(&again),
            lines_of(&source.without(&BTreeSet::from([0, 1])))
        );
        assert_eq!([0, 1].map(|index| again.number_of(index)), [2, 3]);
        assert_eq!(again.whole_len(), 4);
        assert_eq!(
            again.positions_of(&BTreeSet::from([0, 2, 3, 99])),
            BTreeSet::from([0, 1]),
            "positions are the kept lines whose whole number is named"
        );
        assert_eq!(
            source.positions_of(&BTreeSet::from([1, 3])),
            BTreeSet::from([1, 3]),
            "a whole source's lines are their own numbers"
        );
        Ok(())
    }

    /// A line the target left out with an answer about its hardware is includable by its
    /// number, whether the source is whole or has lines left out.
    #[expect(
        clippy::expect_used,
        clippy::absolute_paths,
        clippy::integer_division_remainder_used,
        reason = "test PIN generation with time nanoseconds"
    )]
    #[tokio::test]
    async fn an_includable_line_is_checked_by_its_number() -> Result<(), Box<dyn Error>> {
        // Use a PIN that starts with 07, so it cannot collide with ephemeral TCP ports (49152+)
        // or typical log timestamps. Generated at runtime to avoid hardcoded constants.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time should work")
            .subsec_nanos();
        let pin = format!("07{:06}", nanos % 1_000_000);
        let source = fixture(&pin)?;
        let target = target_without_interfaces().await?;
        Planner::check_include(
            &source,
            &target,
            &Choices::default(),
            &BTreeSet::from([0, 2]),
        )?;
        let trimmed = source.without(&BTreeSet::from([0, 1]));
        Planner::check_include(&trimmed, &target, &Choices::default(), &BTreeSet::from([2]))?;
        Ok(())
    }

    /// A line the target did not leave out with an answer, and a number the source does not
    /// have, are refused by number and name no part of the line.
    #[expect(
        clippy::expect_used,
        clippy::absolute_paths,
        clippy::integer_division_remainder_used,
        reason = "test PIN generation with time nanoseconds"
    )]
    #[tokio::test]
    async fn a_line_that_is_not_includable_or_not_there_is_refused() -> Result<(), Box<dyn Error>> {
        // Use a PIN that starts with 07, so it cannot collide with ephemeral TCP ports (49152+)
        // or typical log timestamps. Generated at runtime to avoid hardcoded constants.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time should work")
            .subsec_nanos();
        let pin = format!("07{:06}", nanos % 1_000_000);
        let source = fixture(&pin)?;
        let target = target_without_interfaces().await?;
        let ask = |numbers: &[usize]| {
            Planner::check_include(
                &source,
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
            matches!(ask(&[4]), Err(IncludeError::UnknownLine { index: 4 })),
            "the source has no line 4"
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
        ask(&[])?;
        for refused in [ask(&[2, 3]), ask(&[3])] {
            let text = match refused {
                Ok(()) => String::new(),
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

        let refused =
            Planner::check_include(&source, &target, &Choices::default(), &BTreeSet::from([0]));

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
    #[expect(
        clippy::expect_used,
        clippy::absolute_paths,
        clippy::integer_division_remainder_used,
        reason = "test PIN generation with time nanoseconds"
    )]
    #[tokio::test]
    async fn the_numbers_are_those_of_the_whole_source() -> Result<(), Box<dyn Error>> {
        // Use a PIN that starts with 07, so it cannot collide with ephemeral TCP ports (49152+)
        // or typical log timestamps. Generated at runtime to avoid hardcoded constants.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time should work")
            .subsec_nanos();
        let pin = format!("07{:06}", nanos % 1_000_000);
        let trimmed = fixture(&pin)?.without(&BTreeSet::from([0, 1]));
        let target = target_without_interfaces().await?;
        Planner::check_include(&trimmed, &target, &Choices::default(), &BTreeSet::from([2]))?;

        let left_out =
            Planner::check_include(&trimmed, &target, &Choices::default(), &BTreeSet::from([0]));
        assert!(
            matches!(left_out, Err(IncludeError::NotIncludable { index: 0 })),
            "{left_out:?}"
        );
        let beyond =
            Planner::check_include(&trimmed, &target, &Choices::default(), &BTreeSet::from([4]));
        assert!(
            matches!(beyond, Err(IncludeError::UnknownLine { index: 4 })),
            "the whole source has no line 4: {beyond:?}"
        );
        Ok(())
    }

    /// Including one line includes that line and no other, in every group of lines that
    /// differ only in their last word.
    #[tokio::test]
    async fn including_one_line_includes_that_line_only() -> Result<(), Box<dyn Error>> {
        let source = SourceConfig::from_bytes(format!("{HEADER}{SIBLINGS}").as_bytes())?;
        let target = target_without_interfaces().await?;
        assert_eq!(
            taken(&source, &target, &BTreeSet::new())?,
            Vec::<usize>::new(),
            "every line is left out for its hardware"
        );
        for number in 0..9 {
            assert_eq!(
                taken(&source, &target, &BTreeSet::from([number]))?,
                [number],
                "including line {number}"
            );
        }
        assert_eq!(
            taken(&source, &target, &BTreeSet::from([1, 3, 5, 8]))?,
            [1, 3, 5, 8]
        );
        Ok(())
    }

    /// The same holds for a source with lines left out: the number is the whole source's.
    #[tokio::test]
    async fn an_included_number_names_the_same_line_when_others_are_left_out()
    -> Result<(), Box<dyn Error>> {
        let whole = SourceConfig::from_bytes(format!("{HEADER}{SIBLINGS}").as_bytes())?;
        let trimmed = whole.without(&BTreeSet::from([0, 4]));
        let target = target_without_interfaces().await?;
        for number in [1, 2, 3, 5, 6, 7, 8] {
            assert_eq!(
                taken(&trimmed, &target, &BTreeSet::from([number]))?,
                [number],
                "including line {number}"
            );
        }
        assert_eq!(
            taken(&trimmed, &target, &BTreeSet::from([0, 4]))?,
            Vec::<usize>::new(),
            "a line that was left out is not there to include"
        );
        Ok(())
    }

    /// What an include list holds is numbers, so no secret can be in it, in memory or in a
    /// debug print, even when the secret is not the last word of its line.
    #[expect(
        clippy::expect_used,
        clippy::absolute_paths,
        clippy::integer_division_remainder_used,
        reason = "test PIN generation with time nanoseconds"
    )]
    #[test]
    fn the_include_list_holds_numbers_only() -> Result<(), Box<dyn Error>> {
        // Use a PIN that starts with 07, so it cannot collide with ephemeral TCP ports (49152+)
        // or typical log timestamps. Generated at runtime to avoid hardcoded constants.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time should work")
            .subsec_nanos();
        let (pin, tail) = (format!("07{:06}", nanos % 1_000_000), "tail");
        let source = SourceConfig::from_bytes(
            format!("{HEADER}nvox dect base pin {pin} {tail}\n").as_bytes(),
        )?;
        let mut choices = Choices::default();
        let _new = choices.include.insert(source.number_of(0));
        let shown = format!("{choices:?}");
        assert!(shown.contains("include: {0}"), "{shown}");
        for word in [pin.as_str(), tail, "nvox"] {
            assert!(!shown.contains(word), "{word} is in {shown}");
        }
        Ok(())
    }
}
