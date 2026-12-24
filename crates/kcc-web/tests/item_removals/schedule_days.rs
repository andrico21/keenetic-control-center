//! A schedule action whose days are a list, the form a router keeps them in: the page offers
//! its own Remove, and that Remove takes exactly that action.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use crate::{
        kinds::{sent, typed},
        support::{outcome::TestResult, page::text, web::Fixture},
    };

    /// The addresses of the action removals `page` offers.
    fn offered(page: &str) -> Vec<String> {
        page.split("\"/ui/r/home/system/schedules/action/remove?")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .map(|query| {
                format!(
                    "/ui/r/home/system/schedules/action/remove?{}",
                    query.replace("&#38;", "&")
                )
            })
            .collect()
    }

    /// Todo 49: each action of a list of days has its own Remove, and each removes its action
    /// alone, the one that shares its kind and time included.
    #[tokio::test]
    async fn each_action_of_listed_days_is_removed_by_its_own_control() -> TestResult {
        let fixture = Fixture::new().await?;
        for line in [
            "schedule night",
            "schedule night action start 0 7 1,2,3,4,5",
            "schedule night action start 0 7 0,6",
            "schedule night action stop 30 22 *",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let operator = fixture.login("operator").await?;
        let page = text(
            fixture
                .get("/ui/r/home/system/schedules", &operator)
                .await?,
        )
        .await?;

        let removals = offered(&page);

        assert_eq!(removals.len(), 3, "{page}");
        let mut left = vec![
            "action start 0 7 1,2,3,4,5",
            "action start 0 7 0,6",
            "action stop 30 22 *",
        ];
        for address in removals {
            let before = sent(fixture.handle()).len();

            drop(
                fixture
                    .post(&address, &operator, &typed("night", "night"))
                    .await?,
            );

            let new = sent(fixture.handle()).split_off(before);
            let removed = new
                .iter()
                .find_map(|line| line.strip_prefix("no schedule night "))
                .ok_or_else(|| format!("{address}: {new:?}"))?
                .to_owned();
            left.retain(|row| *row != removed);
            let running = fixture.handle().running_config_text();
            assert!(!running.contains(&removed), "{removed}: {running}");
            for kept in &left {
                assert!(running.contains(kept), "{kept}: {running}");
            }
        }
        assert_eq!(left, Vec::<&str>::new());
        Ok(())
    }
}
