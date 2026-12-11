//! What opens an application to more of the network, an interface named as the router lists it,
//! and an application the router lacks.

use kcc_app::workflow::CliCommand;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    applications::{self, setting::Setting},
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
    vlan_ports,
};

use crate::{
    media::{MEDIA_PROFILES, media_router},
    ntce_support::sent,
    router_for,
    support::{Fixture, PROFILES, TestResult},
};

/// Lesson 5: what opens the application to more of the network is a management change.
///
/// What closes it, and a removal, is not. The catalog classes every `ip http` line a management
/// change, so `WebDAV`'s are in both directions.
#[tokio::test]
async fn what_opens_an_application_to_more_of_the_network_is_a_management_change() -> TestResult {
    let cases: [(Setting, &str, Risk); 7] = [
        (Setting::WebdavSecurityLevel, "public", Risk::Management),
        (Setting::WebdavSecurityLevel, "PUBLIC", Risk::Management),
        (Setting::WebdavSecurityLevel, "private", Risk::Management),
        (Setting::UdpxyInterface, "Bridge0", Risk::Management),
        (Setting::TorrentRpcPort, "8090 public", Risk::Management),
        (Setting::TorrentRpcPort, "8090", Risk::Write),
        (Setting::DlnaPort, "8200", Risk::Write),
    ];
    for firmware in MEDIA_PROFILES {
        for (setting, value, risk) in cases {
            let fixture = router_for(setting, firmware).await?;
            let plan = applications::plan_setting(fixture.context(), setting, value).await?;
            assert_eq!(plan.risk, risk, "{firmware:?}: {setting:?} {value:?}");
            fixture.shutdown().await?;
        }
        let fixture = media_router(firmware, FaultInjection::default()).await?;
        assert!(fixture.handle().configure("udpxy interface Bridge0"));
        let reset = applications::plan_reset(fixture.context(), Setting::UdpxyInterface).await?;
        assert_eq!(reset.risk, Risk::Write, "{firmware:?}: a reset is a write");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 3: an interface is named as the router lists it.
///
/// Another letter case and an unlisted name are refused with nothing sent, and on a router that
/// keys its ports by number the line carries the row's own id, with the verdict of an interface.
#[tokio::test]
async fn an_interface_is_named_as_the_router_lists_it() -> TestResult {
    for firmware in MEDIA_PROFILES {
        let fixture = media_router(firmware, FaultInjection::default()).await?;
        for typed in ["bridge0", "Bridge", "Bridge01", "Nowhere"] {
            let outcome =
                applications::plan_setting(fixture.context(), Setting::UdpxyInterface, typed).await;
            assert!(
                matches!(outcome, Err(DomainError::ItemAbsent)),
                "{firmware:?}: {typed}"
            );
        }
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;

        let builder = FakeRouter::builder(Profile::new(Model::Kn3810, firmware)?)
            .show_fixture("interface", vlan_ports::listing())
            .faults(vlan_ports::faults());
        let numbered = Fixture::spawn_builder(builder, None).await?;
        let plan =
            applications::plan_setting(numbered.context(), Setting::UdpxyInterface, "2").await?;
        let line = plan
            .commands
            .first()
            .map(CliCommand::expose_for_send)
            .transpose()?;
        assert_eq!(
            line.as_deref().map(String::as_str),
            Some("udpxy interface GigabitEthernet0/2"),
            "{firmware:?}: the key spelling never reaches the router"
        );
        assert_eq!(plan.risk, Risk::Management);
        numbered.shutdown().await?;
    }
    Ok(())
}

/// A router that does not have an application (the KN-1811 on 5.1 was probed without DLNA, the
/// torrent client and `udpxy`) is refused before anything is sent, and says so in the read.
#[tokio::test]
async fn an_application_the_router_lacks_is_refused_before_a_request() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let probed = firmware == Firmware::V5_1;
        let state = applications::read(fixture.context()).await?;
        let before = sent(&fixture);
        let outcomes = [
            applications::plan_setting(fixture.context(), Setting::DlnaPort, "8200").await,
            applications::plan_setting(fixture.context(), Setting::TorrentPeerPort, "1").await,
            applications::plan_setting(fixture.context(), Setting::UdpxyPort, "1").await,
            applications::plan_reset(fixture.context(), Setting::UdpxyPort).await,
            applications::plan_directory_add(fixture.context(), "volume-1:/m").await,
        ];

        assert!(
            state.cifs.available && state.webdav.available,
            "{firmware:?}: the KN-1811 has file sharing and WebDAV"
        );
        assert_eq!(
            [
                state.dlna.available,
                state.torrent.available,
                state.udpxy.available
            ],
            [!probed; 3],
            "{firmware:?}"
        );
        for outcome in outcomes.iter().filter(|_| probed) {
            assert!(
                matches!(outcome, Err(DomainError::Validation { issues: _ })),
                "{firmware:?}: {outcome:?}"
            );
        }
        assert_eq!(sent(&fixture), before);
        fixture.shutdown().await?;
    }
    Ok(())
}
