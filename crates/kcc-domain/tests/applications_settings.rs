//! The settings of `WebDAV`, the DLNA server, the torrent client and `udpxy`: one catalog line each,
//! the value checked in the planner, an interface named as the router lists it, and anything
//! that opens the application to more of the network a management change.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "applications_support/expected.rs"]
mod expected;
#[path = "applications_settings/exposure.rs"]
mod exposure;
#[path = "applications_support/media.rs"]
mod media;
#[path = "ntce_support/helpers.rs"]
mod ntce_support;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    applications::{
        self,
        setting::{Kind, Setting},
    },
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    expected::expected,
    media::{MEDIA_PROFILES, media_router},
    ntce_support::{held, sent},
    support::{Fixture, TestResult},
};

/// A value each setting takes, and the line it becomes. DLNA and the other media applications
/// run on the KN-3810, `WebDAV` on the KN-1811.
const SAMPLES: [(Setting, &str, &str); 9] = [
    (
        Setting::WebdavSecurityLevel,
        "private",
        "ip http webdav security-level private",
    ),
    (Setting::DlnaPort, "8200", "dlna port 8200"),
    (
        Setting::DlnaDisplayName,
        "Living room media",
        "dlna display-name \"Living room media\"",
    ),
    (Setting::TorrentPeerPort, "51413", "torrent peer-port 51413"),
    (Setting::TorrentRpcPort, "8090", "torrent rpc-port 8090"),
    (
        Setting::TorrentDirectory,
        "volume-1:/downloads",
        "torrent directory volume-1:/downloads",
    ),
    (Setting::TorrentIoPriority, "low", "torrent io-priority low"),
    (Setting::UdpxyPort, "4022", "udpxy port 4022"),
    (
        Setting::UdpxyInterface,
        "Bridge0",
        "udpxy interface Bridge0",
    ),
];

/// The router a setting is tried on: `WebDAV` is on every router, the others on the KN-3810.
pub(crate) async fn router_for(setting: Setting, firmware: Firmware) -> TestResult<Fixture> {
    if setting == Setting::WebdavSecurityLevel {
        Fixture::spawn(firmware).await
    } else {
        media_router(firmware, FaultInjection::default()).await
    }
}

/// Every setting is one line with its value, read back, and returns to the router's default.
///
/// The default is its `no` form where the catalog has one. The planner of the reset and the answer
/// to "can it be reset" agree, and the catalog has no `no` form of `WebDAV`'s level or the
/// torrent ports.
#[tokio::test]
async fn every_setting_is_one_line_and_returns_to_its_default() -> TestResult {
    for (setting, value, line) in SAMPLES {
        for firmware in MEDIA_PROFILES {
            let fixture = router_for(setting, firmware).await?;
            let mut changes = fixture.changes().await?;

            let plan = applications::plan_setting(fixture.context(), setting, value)
                .await
                .map_err(|error| format!("{setting:?} {firmware:?} set: {error:?}"))?;
            drop(applications::apply(&mut changes, &plan).await?);
            let shown = applications::read(fixture.context()).await?.value(setting);
            let reset = applications::plan_reset(fixture.context(), setting).await;
            let offered = applications::can_reset(fixture.context(), setting);

            assert_eq!(sent(&fixture), [line], "{setting:?} {firmware:?}");
            assert_eq!(
                shown.as_deref(),
                Some(value),
                "{setting:?} reads back what was set"
            );
            assert_eq!(offered, reset.is_ok(), "{setting:?} {firmware:?}");
            if let Ok(back) = reset {
                drop(applications::apply(&mut changes, &back).await?);
                let after = applications::read(fixture.context()).await?.value(setting);
                assert_eq!(after, None, "{setting:?} is back to the default");
                assert_eq!(
                    sent(&fixture).last(),
                    Some(&format!("no {}", setting.words().join(" ")))
                );
            } else {
                assert!(
                    matches!(reset, Err(DomainError::Validation { issues: _ })),
                    "{setting:?} {firmware:?}: the catalog has no `no` form"
                );
            }
            drop(changes);
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// The settings the 5.1 catalog cannot return to a default are the three it has no `no` form
/// of, so the controls kcc offers are not a guess.
#[tokio::test]
async fn the_catalog_has_no_default_for_the_webdav_level_and_the_torrent_ports() -> TestResult {
    let fixture = media_router(Firmware::V5_1, FaultInjection::default()).await?;
    let resettable: Vec<Setting> = Setting::ALL
        .into_iter()
        .filter(|setting| applications::can_reset(fixture.context(), *setting))
        .collect();
    assert_eq!(
        resettable,
        [
            Setting::DlnaPort,
            Setting::DlnaDisplayName,
            Setting::TorrentDirectory,
            Setting::TorrentIoPriority,
            Setting::UdpxyPort,
            Setting::UdpxyInterface
        ]
    );
    fixture.shutdown().await
}

/// A value of the wrong shape is refused in the planner before any request.
///
/// That is a port outside 1 to 65535 or not in digits, a word the setting does not take, text of
/// the wrong size and a place that is not one safe word.
#[tokio::test]
async fn a_value_the_setting_does_not_take_is_never_sent() -> TestResult {
    let long = "x".repeat(65);
    let refused: [(Setting, &str); 17] = [
        (Setting::DlnaPort, "0"),
        (Setting::DlnaPort, "65536"),
        (Setting::DlnaPort, "80a"),
        (Setting::DlnaPort, " 80"),
        (Setting::DlnaPort, "+80"),
        (Setting::DlnaPort, ""),
        (Setting::TorrentRpcPort, "8090 private"),
        (Setting::TorrentRpcPort, "8090 public extra"),
        (Setting::TorrentRpcPort, "public"),
        (Setting::WebdavSecurityLevel, "protected"),
        (Setting::TorrentIoPriority, "high"),
        (Setting::DlnaDisplayName, ""),
        (Setting::DlnaDisplayName, &long),
        (Setting::TorrentDirectory, "no-volume"),
        (Setting::TorrentDirectory, "volume-1:/a;b"),
        (Setting::TorrentDirectory, "volume-1:/../a"),
        (Setting::UdpxyInterface, "Bridge0 extra"),
    ];
    for firmware in MEDIA_PROFILES {
        let fixture = media_router(firmware, FaultInjection::default()).await?;
        for (setting, value) in refused {
            let outcome = applications::plan_setting(fixture.context(), setting, value).await;
            assert!(outcome.is_err(), "{firmware:?}: {setting:?} {value:?}");
        }
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 4: a word the catalog matches in any letter case is matched so, and the router gets
/// the catalog's spelling.
#[tokio::test]
async fn words_are_matched_in_any_letter_case_and_sent_as_the_catalog_spells_them() -> TestResult {
    for firmware in MEDIA_PROFILES {
        let fixture = media_router(firmware, FaultInjection::default()).await?;
        let mut changes = fixture.changes().await?;
        for (setting, typed) in [
            (Setting::TorrentIoPriority, "LoW"),
            (Setting::TorrentRpcPort, "8090 PUBLIC"),
        ] {
            let plan = applications::plan_setting(fixture.context(), setting, typed).await?;
            drop(applications::apply(&mut changes, &plan).await?);
        }
        assert_eq!(
            sent(&fixture),
            ["torrent io-priority low", "torrent rpc-port 8090 public"],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A set replaces the old row and takes no neighbour.
///
/// A router that acknowledges the line and keeps the old state fails its read-back; returning a
/// setting that is not set to its default is refused as absent, and returning the sole setting
/// verifies.
#[tokio::test]
async fn a_set_replaces_the_old_row_and_a_router_that_keeps_it_fails() -> TestResult {
    for firmware in MEDIA_PROFILES {
        let fixture = media_router(firmware, FaultInjection::default()).await?;
        assert!(fixture.handle().configure("dlna port 8200"));
        assert!(fixture.handle().configure("dlna display-name name-1"));
        let mut changes = fixture.changes().await?;

        let plan = applications::plan_setting(fixture.context(), Setting::DlnaPort, "8300").await?;
        let request = applications::change_request(&plan)?;
        drop(applications::apply(&mut changes, &plan).await?);
        let unset = applications::plan_reset(fixture.context(), Setting::TorrentPeerPort).await;

        assert_eq!(
            expected(&request.verify, false),
            ["dlna port 8200"],
            "{firmware:?}: the old row must be gone"
        );
        assert_eq!(
            expected(&request.verify, true),
            ["dlna port 8300", "dlna display-name name-1"]
        );
        assert_eq!(
            held(&fixture, "dlna")?,
            ["dlna port 8300", "dlna display-name name-1"],
            "{firmware:?}"
        );
        assert!(matches!(unset, Err(DomainError::ItemAbsent)));
        drop(changes);
        fixture.shutdown().await?;

        let blind = media_router(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        let mut blind_changes = blind.changes().await?;
        let lied = applications::plan_setting(blind.context(), Setting::DlnaPort, "8300").await?;
        let outcome = applications::apply(&mut blind_changes, &lied).await;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(blind_changes);
        blind.shutdown().await?;
    }
    Ok(())
}

/// The kind of every setting is the catalog's: the table's kinds and the sample values cover
/// every kind the planner checks.
#[test]
fn the_settings_cover_every_kind_of_value() {
    let kinds: Vec<Kind> = Setting::ALL.iter().map(|setting| setting.kind()).collect();
    for wanted in [
        Kind::Port,
        Kind::PortPublic,
        Kind::Text,
        Kind::Interface,
        Kind::Mount,
    ] {
        assert!(kinds.contains(&wanted), "{wanted:?}");
    }
    assert_eq!(
        Setting::ALL.to_vec(),
        SAMPLES
            .iter()
            .map(|(setting, _, _)| *setting)
            .collect::<Vec<_>>(),
        "every setting has a sample, in the table's order"
    );
}
