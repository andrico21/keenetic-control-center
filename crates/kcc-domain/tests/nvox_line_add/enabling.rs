//! The enabling of an added SIP line is read back against everything the build set: a router
//! that acknowledges the enabling but has lost the account or the password since is not a line
//! that was added.

use core::time::Duration;

use kcc_domain::nvox;
use kcc_testkit::FaultInjection;
use tokio::time::timeout;

use crate::{
    lines_of,
    nvox_support::seeded,
    spec,
    support::{PROFILES, TestResult},
};

/// Whichever thing of the line is lost while the enabling is sent, the addition is not confirmed.
#[tokio::test]
async fn an_enabling_is_not_confirmed_when_the_line_lost_something_it_was_built_with() -> TestResult
{
    for firmware in PROFILES {
        for loss in [
            "no nvox sip line-9 login",
            "no nvox sip line-9 password",
            "no nvox sip line-9 domain",
        ] {
            let fixture = seeded(firmware, FaultInjection::default()).await?;
            let handle = fixture.handle();
            let mut changes = fixture.changes().await?;
            let wanted = spec(true);
            let meddling = async {
                timeout(
                    Duration::from_secs(20),
                    handle.wait_for_requests("POST", "/rci/", 3),
                )
                .await?;
                assert!(handle.configure(loss), "{loss}");
                TestResult::Ok(())
            };

            let (outcome, meddled) = tokio::join!(
                nvox::apply_line_add(&mut changes, fixture.context(), &wanted),
                meddling
            );
            drop(changes);
            meddled?;
            let kept = lines_of(&fixture)?;
            fixture.shutdown().await?;

            assert!(
                outcome.is_err(),
                "{firmware:?} {loss}: {outcome:?} {kept:?}"
            );
        }
    }
    Ok(())
}
