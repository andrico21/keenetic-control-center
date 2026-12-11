//! The services that run the applications and the DLNA server's directories: a service is a
//! management change in both directions through the one rule of the services, a directory is
//! one line added and removed whole.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "applications_support/expected.rs"]
mod expected;
#[path = "applications_support/media.rs"]
mod media;
#[path = "ntce_support/helpers.rs"]
mod ntce_support;
mod support;

use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    applications::{self, app::App},
    services,
};
use kcc_testkit::FaultInjection;

use crate::{
    expected::expected,
    media::{MEDIA_PROFILES, media_router},
    ntce_support::{held, sent},
    support::{Fixture, PROFILES, TestResult},
};

/// The services that run the file-sharing and media applications ask to be confirmed, like the
/// router's management services, whichever way they are switched; an ordinary service does not.
#[test]
fn the_file_sharing_and_media_services_are_management_changes() {
    for name in ["http", "ssh", "telnet", "cifs", "dlna", "torrent", "udpxy"] {
        assert_eq!(services::service_risk(name), Risk::Management, "{name}");
    }
    for name in ["ntp", "upnp", "dhcp", "mdns", "afp", "ftp"] {
        assert_eq!(services::service_risk(name), Risk::Write, "{name}");
    }
}

/// An application's service is switched through the services' own planner: the line, the class
/// and the read-back are the services', so no other path to `service cifs` has a lower class.
#[tokio::test]
async fn an_application_service_is_planned_by_the_services_and_read_back_as_they_are() -> TestResult
{
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;

        let on = applications::plan_service(fixture.context(), App::Cifs, true)?;
        let own = services::plan_service(fixture.context(), "cifs", true)?;
        drop(applications::apply(&mut changes, &on).await?);
        let running = applications::read(fixture.context()).await?;
        let off = applications::plan_service(fixture.context(), App::Cifs, false)?;
        drop(applications::apply(&mut changes, &off).await?);
        let stopped = applications::read(fixture.context()).await?;
        let webdav = applications::plan_service(fixture.context(), App::Webdav, true);

        assert_eq!(on.risk, Risk::Management, "{firmware:?}");
        assert_eq!(off.risk, Risk::Management);
        assert_eq!(on, own, "the same plan the services make");
        assert!(running.cifs.enabled && !stopped.cifs.enabled);
        assert_eq!(sent(&fixture), ["service cifs", "no service cifs"]);
        assert!(
            matches!(webdav, Err(DomainError::Validation { issues: _ })),
            "WebDAV is part of the web server and has no service"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A DLNA directory is one line added and removed whole; the other directory and setting stay,
/// and the sole directory is removed and verified.
#[tokio::test]
async fn a_directory_is_added_and_removed_whole_and_the_sole_one_verifies() -> TestResult {
    for firmware in MEDIA_PROFILES {
        let fixture = media_router(firmware, FaultInjection::default()).await?;
        assert!(fixture.handle().configure("dlna port 8200"));
        let mut changes = fixture.changes().await?;
        for place in ["volume-1:/video", "volume-1:/music"] {
            let plan = applications::plan_directory_add(fixture.context(), place).await?;
            drop(applications::apply(&mut changes, &plan).await?);
        }
        let both = held(&fixture, "dlna directory")?;

        let first =
            applications::plan_directory_remove(fixture.context(), "volume-1:/video").await?;
        let request = applications::change_request(&first)?;
        drop(applications::apply(&mut changes, &first).await?);
        let last =
            applications::plan_directory_remove(fixture.context(), "volume-1:/music").await?;
        drop(applications::apply(&mut changes, &last).await?);
        let state = applications::read(fixture.context()).await?;

        assert_eq!(
            both,
            [
                "dlna directory volume-1:/video",
                "dlna directory volume-1:/music"
            ],
            "{firmware:?}"
        );
        assert_eq!(
            expected(&request.verify, false),
            ["dlna directory volume-1:/video"]
        );
        assert_eq!(
            expected(&request.verify, true),
            ["dlna port 8200", "dlna directory volume-1:/music"]
        );
        assert!(
            state.dlna.directories.is_empty(),
            "the sole directory is gone"
        );
        assert_eq!(state.dlna.port, Some(8200));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A directory is named by the place the router prints: another spelling is absent, one the
/// server already serves exists, and a place that is not one safe word is never sent.
#[tokio::test]
async fn a_directory_is_named_exactly_and_a_hostile_place_is_never_sent() -> TestResult {
    for firmware in MEDIA_PROFILES {
        let fixture = media_router(firmware, FaultInjection::default()).await?;
        assert!(fixture.handle().configure("dlna directory volume-1:/Video"));

        let case = applications::plan_directory_remove(fixture.context(), "volume-1:/video").await;
        let unlisted = applications::plan_directory_remove(fixture.context(), "volume-1:/").await;
        let twice = applications::plan_directory_add(fixture.context(), "volume-1:/Video").await;
        for place in [
            "volume-1",
            "volume-1:/a b",
            "volume-1:/..",
            "volume-1:/a;reboot",
            ":/x",
        ] {
            let outcome = applications::plan_directory_add(fixture.context(), place).await;
            assert!(
                matches!(outcome, Err(DomainError::InvalidCliToken)),
                "{firmware:?}: {place}"
            );
        }

        assert!(matches!(case, Err(DomainError::ItemAbsent)), "{firmware:?}");
        assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));
        assert!(matches!(twice, Err(DomainError::ItemExists)));
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The DLNA server shows what it serves to everyone, so a directory added while it runs is
/// published at once: a management change. While it is stopped, and for a removal, it is not.
#[tokio::test]
async fn a_directory_of_a_running_server_is_a_management_change() -> TestResult {
    for firmware in MEDIA_PROFILES {
        let fixture = media_router(firmware, FaultInjection::default()).await?;
        assert!(fixture.handle().configure("dlna directory volume-1:/old"));
        let stopped = applications::plan_directory_add(fixture.context(), "volume-1:/new").await?;
        assert!(fixture.handle().configure("service dlna"));
        let running = applications::plan_directory_add(fixture.context(), "volume-1:/new").await?;
        let removal =
            applications::plan_directory_remove(fixture.context(), "volume-1:/old").await?;

        assert_eq!(stopped.risk, Risk::Write, "{firmware:?}");
        assert_eq!(running.risk, Risk::Management);
        assert_eq!(removal.risk, Risk::Write);
        fixture.shutdown().await?;
    }
    Ok(())
}
