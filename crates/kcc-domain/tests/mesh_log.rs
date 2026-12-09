//! The mesh transition log: the captured continued exchange is read into records, only the
//! newest lines asked for are kept, and a stream that never ends is cut.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the mesh log contract"
)]
mod tests {
    use core::time::Duration;

    use kcc_domain::{DomainError, mesh};
    use kcc_testkit::model::{Model, Profile};
    use serde_json::Value;
    use tokio::time::timeout;

    use crate::support::{Fixture, PROFILES, TestResult};

    /// The real-shape `show mws log` answers: three continued chunks, the last repeating.
    const REAL_LOG: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-mws-log.json");

    /// The captured exchange (a chunk with records, then two empty `continued` chunks, the
    /// last one repeating forever) yields its records oldest first and ends the read.
    #[tokio::test]
    async fn the_log_is_read_from_the_continued_exchange() -> TestResult {
        for firmware in PROFILES {
            let answers: Vec<Value> = serde_json::from_str::<Value>(REAL_LOG)?
                .as_array()
                .cloned()
                .ok_or("answers")?;
            let builder = kcc_testkit::FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
                .continued_fixture("show/mws/log", answers);
            let fixture = Fixture::spawn_builder(builder, None).await?;

            let log = timeout(
                Duration::from_secs(5),
                mesh::log::read_log(fixture.context(), mesh::log::DEFAULT_LINES),
            )
            .await??;
            let entries = log.entries;

            assert!(!log.cut, "a finished exchange is not cut");
            assert_eq!(
                entries.iter().map(|entry| entry.id).collect::<Vec<_>>(),
                [Some(101), Some(102), Some(103)]
            );
            let [join, leave, roam] = entries.as_slice() else {
                return Err("three transition records".into());
            };
            assert_eq!(join.ap.as_deref(), Some("02:00:00:00:30:01"));
            assert_eq!((join.band, join.left.as_ref()), (Some(1), None));
            assert_eq!(leave.ap, None);
            assert_eq!(
                leave.left.as_ref().and_then(|left| left.ap.as_deref()),
                Some("02:00:00:00:30:02")
            );
            assert_eq!(roam.roam.as_deref(), Some("ft"));
            assert_eq!(roam.left.as_ref().and_then(|left| left.band), Some(1));
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Only the newest `max_lines` records are returned, and a count outside `1..=1000` is
    /// refused with nothing sent.
    #[tokio::test]
    async fn the_log_is_bounded_by_the_lines_asked_for() -> TestResult {
        for firmware in PROFILES {
            let answers: Vec<Value> = serde_json::from_str::<Value>(REAL_LOG)?
                .as_array()
                .cloned()
                .ok_or("answers")?;
            let builder = kcc_testkit::FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
                .continued_fixture("show/mws/log", answers);
            let fixture = Fixture::spawn_builder(builder, None).await?;

            let newest = timeout(
                Duration::from_secs(5),
                mesh::log::read_log(fixture.context(), 2),
            )
            .await??;
            assert_eq!(
                newest
                    .entries
                    .iter()
                    .map(|entry| entry.id)
                    .collect::<Vec<_>>(),
                [Some(102), Some(103)]
            );
            let before = fixture.handle().request_count();
            for lines in [0, 1001, u32::MAX] {
                assert!(matches!(
                    mesh::log::read_log(fixture.context(), lines).await,
                    Err(DomainError::Validation { issues: _ })
                ));
            }
            assert_eq!(fixture.handle().request_count(), before);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// A router that answers no transition has an empty log.
    #[tokio::test]
    async fn a_quiet_router_has_an_empty_log() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;

            let log = timeout(
                Duration::from_secs(5),
                mesh::log::read_log(fixture.context(), mesh::log::DEFAULT_LINES),
            )
            .await??;

            assert_eq!((log.entries, log.cut), (Vec::new(), false));
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// A read that reaches its deadline is not an error: it returns what it has and says it
    /// was cut.
    #[tokio::test]
    async fn a_read_cut_at_its_deadline_is_returned_marked_not_refused() -> TestResult {
        for firmware in PROFILES {
            let answers: Vec<Value> = serde_json::from_str::<Value>(REAL_LOG)?
                .as_array()
                .cloned()
                .ok_or("answers")?;
            let builder = kcc_testkit::FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
                .continued_fixture("show/mws/log", answers);
            let fixture = Fixture::spawn_builder(builder, None).await?;

            let log = timeout(
                Duration::from_secs(5),
                mesh::log::read_log_within(
                    fixture.context(),
                    mesh::log::DEFAULT_LINES,
                    Duration::ZERO,
                ),
            )
            .await??;

            assert!(log.cut, "{firmware:?}");
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
