//! The three reads: profiles from `show rc dyndns`, update state, services.

use kcc_domain::dyndns::{models::Profile, read, values::Interval};
use kcc_testkit::FaultInjection;
use serde_json::json;

use crate::{
    helpers::name,
    support::{Fixture, PROFILES, TestResult},
};

/// A router with no `dyndns` node has no profile and no state row, and offers the services.
#[tokio::test]
async fn a_router_without_profiles_reads_as_empty() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();

        assert_eq!(read::profiles(router).await?, Vec::<Profile>::new());
        assert_eq!(read::state(router).await?.len(), 0);
        let updaters = read::updaters(router).await?;
        assert_eq!(updaters.len(), 12, "{firmware:?}");
        assert!(
            updaters
                .iter()
                .all(|updater| updater.service.is_some() && updater.api.is_some())
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Profiles are read by name with every option the router keeps, in key order, and the state
/// has one row per profile.
#[tokio::test]
async fn profiles_and_their_state_are_read_by_name() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "dyndns profile alpha type noip",
            "dyndns profile alpha domain alpha.example.invalid",
            "dyndns profile alpha username user-1",
            "dyndns profile alpha send-address",
            "dyndns profile alpha update-interval 1 days 2 hours 3 minutes 4 seconds",
            "dyndns profile beta domain beta.example.invalid",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }

        let profiles = read::profiles(fixture.context()).await?;
        let [alpha, beta] = profiles.as_slice() else {
            return Err(format!("{profiles:?}").into());
        };
        assert_eq!(alpha.name, "alpha");
        assert_eq!(alpha.service.as_deref(), Some("noip"));
        assert_eq!(alpha.domain.as_deref(), Some("alpha.example.invalid"));
        assert_eq!(alpha.username.as_deref(), Some("user-1"));
        assert_eq!(alpha.send_address, Some(true));
        assert_eq!(alpha.update_interval, Interval::new(1, 2, 3, 4));
        assert!(!alpha.password_set);
        assert_eq!(beta.name, "beta");
        assert_eq!(beta.service, None);
        assert_eq!(beta.send_address, None);

        let state = read::state(fixture.context()).await?;
        let rows: Vec<_> = state.iter().map(|row| row.profile.as_deref()).collect();
        assert_eq!(rows, [Some("alpha"), Some("beta")]);
        assert_eq!(
            state.first().and_then(|row| row.service.as_deref()),
            Some("noip")
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The real shape of a profile that holds only the address switch, under a key that is not
/// a plain word, decodes to that one profile.
#[tokio::test]
async fn a_profile_with_only_the_address_switch_is_listed() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().rc_override(
            "/dyndns",
            json!({"profile": {"_profile-1": {"send-address": true}}}),
        );
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;

        let profiles = read::profiles(fixture.context()).await?;
        let [only] = profiles.as_slice() else {
            return Err(format!("{profiles:?}").into());
        };
        assert_eq!(only.name, "_profile-1");
        assert_eq!(only.send_address, Some(true));
        assert!(only.is_set_up());
        assert!(name(&only.name).is_ok(), "a listed profile can be named");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The interval reads from an object of parts, from a number of seconds and from a text.
#[tokio::test]
async fn the_update_interval_reads_in_each_shape_the_router_may_use() -> TestResult {
    for firmware in PROFILES {
        for (shape, expected) in [
            (
                json!({"days": 1_u32, "hours": "2", "minutes": 3_u32}),
                (1_u32, 2_u32, 3_u32, 0_u32),
            ),
            (json!(93_784_u32), (1_u32, 2_u32, 3_u32, 4_u32)),
            (json!("90"), (0_u32, 0_u32, 1_u32, 30_u32)),
        ] {
            let faults = FaultInjection::default().rc_override(
                "/dyndns",
                json!({"profile": {"alpha": {"update-interval": shape}}}),
            );
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
            let profiles = read::profiles(fixture.context()).await?;
            let found = profiles.first().and_then(|profile| profile.update_interval);
            let (days, hours, minutes, seconds) = expected;
            assert_eq!(
                found.map(|interval| (
                    interval.days,
                    interval.hours,
                    interval.minutes,
                    interval.seconds
                )),
                Some((days, hours, minutes, seconds)),
                "{firmware:?}"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}
