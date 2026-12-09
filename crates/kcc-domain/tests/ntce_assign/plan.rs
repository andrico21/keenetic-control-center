//! The read-back a planned assignment carries: its own line, the old row gone and the neighbour.

use kcc_app::workflow::PresencePredicate;
use kcc_domain::ntce;
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{listing, seed},
    support::{PROFILES, TestResult},
};

/// The profiles the plan test uses: a blacklist and a whitelist with a rule.
const PROFILE_LINES: [&str; 3] = [
    "ntce filter profile profile-1 type deny",
    "ntce filter profile profile-2 type permit",
    "ntce filter profile profile-2 application app-1",
];

/// The plan reads back the old row of a replaced assignment gone and the other client's row
/// still configured.
///
/// A plan that checks only its own line would verify a router that keeps both rows, or takes
/// the neighbour with the change.
#[tokio::test]
async fn the_plan_reads_back_the_old_row_gone_and_the_neighbour_still_there() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILE_LINES);
        seed(
            &fixture,
            &[
                "ntce filter assign host 02:00:00:00:52:aa profile-1",
                "ntce filter assign host 02:00:00:00:52:bb profile-1",
            ],
        );

        let plan = ntce::filter::plan_assign_host(
            fixture.context(),
            "02:00:00:00:52:aa".parse()?,
            "profile-2",
        )
        .await?;

        let expected = |predicate: PresencePredicate| -> Vec<String> {
            plan.verify
                .iter()
                .filter(|spec| spec.predicate == Some(predicate))
                .filter_map(|spec| {
                    spec.expected.as_array().map(|words| {
                        words
                            .iter()
                            .filter_map(|word| word.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                })
                .collect()
        };
        assert_eq!(
            expected(PresencePredicate::ConfigCommandAbsent),
            ["ntce filter assign host 02:00:00:00:52:aa profile-1"],
            "{firmware:?}"
        );
        assert_eq!(
            expected(PresencePredicate::ConfigCommand),
            ["ntce filter assign host 02:00:00:00:52:bb profile-1"]
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
