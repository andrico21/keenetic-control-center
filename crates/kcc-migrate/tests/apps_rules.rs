//! How the migration treats file sharing and media: the options and services copy, a share or a
//! directory names a place on a volume the target may not have and waits for an operator, an
//! interface the target lacks holds the line that listens on it, and printers are hardware.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    reason = "integration-test assertions define the task contract"
)]
mod tests {
    use alloc::collections::{BTreeMap, BTreeSet};
    use core::{error::Error, str::FromStr as _};

    use kcc_catalog::Catalog;
    use kcc_config::config_text::parse;
    use kcc_migrate::{
        maps::{InterfaceMap, PortMap, RadioMap},
        rules::{
            self, ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition,
            InterfaceInventory, reason::Reason,
        },
    };
    use kcc_rci::version::FirmwareVersion;

    extern crate alloc;

    /// Classifies `source` onto a 5.1 target that has `Bridge0` and `ISP`.
    fn classify(source: &str) -> Result<Vec<ClassifiedItem>, Box<dyn Error>> {
        let catalog =
            Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.1.0")?, Some("KN-1811"))?;
        let (source_ast, target_ast) = (parse(source)?, parse("")?);
        let installed = BTreeSet::new();
        let known = BTreeSet::from(["Bridge0".to_owned(), "ISP".to_owned()]);
        let view = ClassificationTarget::new(
            Some(&catalog),
            &target_ast,
            &installed,
            None,
            InterfaceInventory::Available(&known),
        );
        let (ports, radios, interfaces) = (
            PortMap::default(),
            RadioMap::default(),
            InterfaceMap::default(),
        );
        let (passwords, overwrites) = (BTreeMap::new(), BTreeSet::new());
        let choices =
            ClassificationChoices::new(&ports, &radios, &interfaces, &passwords, &overwrites);
        Ok(rules::classify(&source_ast, view, &choices)?)
    }

    /// The disposition and rule of each line of `source`.
    fn kinds(source: &str) -> Result<Vec<(Disposition, String)>, Box<dyn Error>> {
        Ok(classify(source)?
            .into_iter()
            .map(|item| (item.disposition, item.rule_id))
            .collect())
    }

    /// The options of the SMB server and of `WebDAV`, the services that run the applications and
    /// the settings of the media server and the torrent client are copied as they are.
    #[test]
    fn the_options_and_the_services_are_copied() -> Result<(), Box<dyn Error>> {
        let found = kinds(
            "service cifs\nservice dlna\nservice torrent\ncifs\n automount\n permissive\n map-hidden\nip http webdav\nip http webdav enable\nip http webdav permissive\nip http webdav security-level private\ndlna\n port 8200\n display-name name-1\ntorrent\n peer-port 51413\n rpc-port 8090\n io-priority low\nudpxy\n port 4022\n",
        )?;

        assert!(
            found
                .iter()
                .all(|(disposition, _rule)| *disposition == Disposition::Copy),
            "{found:?}"
        );
        Ok(())
    }

    /// What publishes the `WebDAV` server or the torrent remote control to the Internet is held for
    /// review, like a published proxy entry; the same lines kept private, and the neighbours,
    /// copy.
    #[test]
    fn what_publishes_an_application_is_held_for_review() -> Result<(), Box<dyn Error>> {
        let found = kinds(
            "ip http webdav security-level public\nip http webdav security-level private\ntorrent\n rpc-port 8090 public\n rpc-port 8090\n peer-port 51413\n",
        )?;

        assert_eq!(
            found,
            [
                (
                    Disposition::NeedsInput,
                    "review-webdav-published".to_owned()
                ),
                (Disposition::Copy, "default-copy".to_owned()),
                (
                    Disposition::NeedsInput,
                    "review-torrent-published".to_owned()
                ),
                (Disposition::Copy, "default-copy".to_owned()),
                (Disposition::Copy, "default-copy".to_owned()),
            ]
        );
        Ok(())
    }

    /// The published level is held whatever its letter case and with words after it, flat or
    /// nested, for the proxy, `WebDAV` and torrent lines; the private spellings copy.
    #[test]
    fn a_published_level_is_held_in_any_spelling() -> Result<(), Box<dyn Error>> {
        let cases = [
            (
                "review-webdav-published",
                [
                    "ip http webdav security-level PUBLIC\n",
                    "ip http webdav security-level Public\n",
                    "ip http webdav security-level public extra\n",
                    "ip http webdav\n security-level PUBLIC\n",
                ],
            ),
            (
                "review-torrent-published",
                [
                    "torrent\n rpc-port 8090 PUBLIC\n",
                    "torrent\n rpc-port 8090 Public\n",
                    "torrent\n rpc-port 8090 public extra\n",
                    "torrent rpc-port 8090 PUBLIC\n",
                ],
            ),
            (
                "review-proxy-published",
                [
                    "ip http proxy host-1 security-level PUBLIC\n",
                    "ip http proxy host-1 security-level Public\n",
                    "ip http proxy host-1 security-level public extra\n",
                    "ip http proxy host-1\n security-level PUBLIC\n",
                ],
            ),
        ];
        for (rule, texts) in cases {
            for text in texts {
                assert_eq!(
                    kinds(text)?,
                    [(Disposition::NeedsInput, rule.to_owned())],
                    "{text}"
                );
            }
        }
        assert_eq!(
            kinds("ip http webdav security-level private\ntorrent\n rpc-port 8090 private\n")?,
            [
                (Disposition::Copy, "default-copy".to_owned()),
                (Disposition::Copy, "default-copy".to_owned()),
            ]
        );
        Ok(())
    }

    /// The upstream line of a published entry is held for review.
    ///
    /// The device it forwards to is one of the source network. The line is held in any letter case
    /// and nested, and the entry's name and options copy, so the target gets the entry private and
    /// without a destination.
    #[test]
    fn the_device_a_published_entry_forwards_to_is_held_for_review() -> Result<(), Box<dyn Error>> {
        for text in [
            "ip http proxy host-1 upstream http 192.0.2.40 8080\n",
            "ip http proxy host-1 upstream HTTPS host-2 443\n",
            "ip http proxy host-1\n upstream connect 02:00:00:00:00:01 8080\n",
        ] {
            assert_eq!(
                kinds(text)?,
                [(Disposition::NeedsInput, "review-proxy-upstream".to_owned())],
                "{text}"
            );
        }
        assert_eq!(
            kinds(
                "ip http proxy host-1\nip http proxy host-1 ssl redirect\nip http proxy host-1 domain ndns\n"
            )?,
            [
                (Disposition::Copy, "default-copy".to_owned()),
                (Disposition::Copy, "default-copy".to_owned()),
                (Disposition::Copy, "default-copy".to_owned()),
            ]
        );
        Ok(())
    }

    /// The catalog reads the keywords of a command in any letter case, so a hand-written
    /// `UPSTREAM` or `Security-Level Public` line is held like its lowercase form.
    #[test]
    fn the_keywords_of_a_proxy_line_are_matched_in_any_letter_case() -> Result<(), Box<dyn Error>> {
        for (text, rule) in [
            (
                "ip http proxy host-1 UPSTREAM http host-2 80\n",
                "review-proxy-upstream",
            ),
            (
                "IP HTTP PROXY host-1 Upstream http host-2 80\n",
                "review-proxy-upstream",
            ),
            (
                "ip http proxy HOST-1 Security-Level Public\n",
                "review-proxy-published",
            ),
            (
                "Ip Http Proxy host-1 SECURITY-LEVEL public\n",
                "review-proxy-published",
            ),
        ] {
            assert_eq!(
                kinds(text)?,
                [(Disposition::NeedsInput, rule.to_owned())],
                "{text}"
            );
        }
        Ok(())
    }

    /// A share, a media directory and the downloads folder name a place on a volume of the
    /// source: each is held with its own reason until an operator includes it, and the line's
    /// neighbours are not.
    #[test]
    fn a_place_on_a_volume_waits_for_an_operator() -> Result<(), Box<dyn Error>> {
        let found = classify(
            "cifs\n automount\n share docs volume-1:/docs \"Documents\"\ndlna\n directory volume-1:/video\ntorrent\n directory volume-1:/downloads\n peer-port 51413\n",
        )?;

        let held: Vec<_> = found
            .iter()
            .filter(|item| item.disposition == Disposition::NeedsInput)
            .map(|item| (item.rule_id.as_str(), item.reason))
            .collect();
        assert_eq!(
            held,
            [
                ("review-cifs-share", Reason::VolumePath),
                ("review-dlna-directory", Reason::VolumePath),
                ("review-torrent-directory", Reason::VolumePath)
            ]
        );
        assert_eq!(found[0].disposition, Disposition::Copy);
        assert_eq!(found[4].disposition, Disposition::Copy);
        Ok(())
    }

    /// An interface the DLNA server or `udpxy` listens on must exist on the target: one the
    /// target has copies, one it lacks holds the line.
    #[test]
    fn an_interface_the_target_lacks_holds_the_line_that_listens_on_it()
    -> Result<(), Box<dyn Error>> {
        let found = classify(
            "udpxy\n interface Bridge0\ndlna\n interface Bridge0\nudpxy\n interface Bridge9\ndlna\n interface Bridge9\n",
        )?;

        let dispositions: Vec<_> = found.iter().map(|item| item.disposition).collect();
        assert_eq!(
            dispositions,
            [
                Disposition::Copy,
                Disposition::Copy,
                Disposition::SkipHardware,
                Disposition::SkipHardware
            ]
        );
        Ok(())
    }

    /// A printer is bound to the hardware it is plugged into: its lines are left out and can be
    /// included by number.
    #[test]
    fn a_printer_is_hardware() -> Result<(), Box<dyn Error>> {
        let found = kinds("printer printer-1\n bidirectional\n status-polling\n")?;

        assert_eq!(
            found,
            [
                (
                    Disposition::SkipHardware,
                    "hardware-printer-binding".to_owned()
                ),
                (
                    Disposition::SkipHardware,
                    "hardware-printer-binding".to_owned()
                ),
            ]
        );
        Ok(())
    }
}
