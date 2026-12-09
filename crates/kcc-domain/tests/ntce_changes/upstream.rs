//! The upstream rate limits: a management change under the listed interface, set, replaced and
//! removed beside their neighbours.

use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    ntce::{
        self,
        upstream::{Direction, Rate},
    },
};

use crate::{
    ntce_support::{behind_vlans, held, sent},
    support::{Fixture, PROFILES, TestResult},
};

/// Lessons 3 and 5: an upstream limit is a management change on the topology of a real router.
///
/// It is sent under the interface's own id whichever way it was typed; an interface the router
/// does not list, a case variant and a rate of zero are refused before anything is sent;
/// removing a limit is a plain write.
#[tokio::test]
async fn an_upstream_limit_is_a_management_change_under_the_listed_interface() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();

        let by_key =
            ntce::plan_upstream_limit(router, &"2".parse()?, Direction::Input, Rate::Limit(100))
                .await?;
        let by_id = ntce::plan_upstream_limit(
            router,
            &"GigabitEthernet0/2".parse()?,
            Direction::Input,
            Rate::Limit(100),
        )
        .await?;
        let lower =
            ntce::plan_upstream_limit(router, &"bridge0".parse()?, Direction::Output, Rate::Auto)
                .await;
        let unlisted =
            ntce::plan_upstream_limit(router, &"Bridge9".parse()?, Direction::Output, Rate::Auto)
                .await;
        let zero = Rate::limit(0);

        assert_eq!(
            (by_key.risk, by_id.risk),
            (Risk::Management, Risk::Management),
            "{firmware:?}"
        );
        let line = |plan: &kcc_domain::ChangeOp| {
            let command = plan.commands.first()?;
            command.expose_for_send().ok().map(|text| text.to_string())
        };
        assert_eq!(line(&by_key), line(&by_id));
        assert_eq!(
            line(&by_key).as_deref(),
            Some("ntce upstream rate-limit GigabitEthernet0/2 input 100")
        );
        assert!(matches!(lower, Err(DomainError::ItemAbsent)));
        assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));
        assert!(matches!(zero, Err(DomainError::Validation { issues: _ })));
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// An upstream limit is set, replaced in place and removed; the other direction and the other
/// interface keep theirs, and a removal of the sole limit verifies.
#[tokio::test]
async fn an_upstream_limit_is_set_replaced_and_removed_beside_its_neighbours() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ntce upstream rate-limit GigabitEthernet0/1 output 50")
        );
        let mut changes = fixture.changes().await?;
        let isp = "ISP".parse()?;

        for rate in [Rate::Limit(100), Rate::Auto] {
            let plan =
                ntce::plan_upstream_limit(fixture.context(), &isp, Direction::Input, rate).await?;
            drop(ntce::apply(&mut changes, &plan).await?);
        }
        let held_after_set = held(&fixture, "ntce upstream")?;
        let removal = ntce::plan_upstream_remove(fixture.context(), &isp, Direction::Input).await?;
        drop(ntce::apply(&mut changes, &removal).await?);
        let again = ntce::plan_upstream_remove(fixture.context(), &isp, Direction::Input).await;

        assert_eq!(
            held_after_set,
            [
                "ntce upstream rate-limit GigabitEthernet0/1 output 50",
                "ntce upstream rate-limit ISP input auto"
            ],
            "{firmware:?}"
        );
        assert_eq!(removal.risk, Risk::Write);
        assert_eq!(
            held(&fixture, "ntce upstream")?,
            ["ntce upstream rate-limit GigabitEthernet0/1 output 50"]
        );
        assert!(matches!(again, Err(DomainError::ItemAbsent)));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A limit is removed per direction: the direction that has none is refused as absent and
/// nothing is sent, while the direction that has one is removed.
#[tokio::test]
async fn a_direction_with_no_limit_is_not_removed() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ntce upstream rate-limit ISP output 50")
        );
        let isp = "ISP".parse()?;

        let input = ntce::plan_upstream_remove(fixture.context(), &isp, Direction::Input).await;
        let output = ntce::plan_upstream_remove(fixture.context(), &isp, Direction::Output).await;

        assert!(
            matches!(input, Err(DomainError::ItemAbsent)),
            "{firmware:?}"
        );
        assert!(output.is_ok(), "{firmware:?}");
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
