//! Spacing of the crawler's requests: a minimum gap between two of them.

use core::time::Duration;

use tokio::time::{Instant, sleep_until};

/// The shortest time between two requests: at most two per second.
pub const MIN_GAP: Duration = Duration::from_millis(500);

/// How fast the crawler may ask.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum Pace {
    /// At most two requests per second: the only pace against a real router.
    #[default]
    Polite,
    /// No gap, for a fake router on loopback; the crawl refuses it for any other address.
    Loopback,
}

/// Enforces the gap of a [`Pace`] on the tokio clock.
#[derive(Debug)]
pub(in crate::capture) struct Throttle {
    /// The shortest time between the starts of two requests.
    gap: Duration,
    /// When the previous request was released.
    last: Option<Instant>,
}

impl Throttle {
    /// A throttle for `pace`.
    pub(in crate::capture) const fn new(pace: Pace) -> Self {
        Self {
            gap: match pace {
                Pace::Polite => MIN_GAP,
                Pace::Loopback => Duration::ZERO,
            },
            last: None,
        }
    }

    /// Waits until the gap since the previous request has passed, then starts the next.
    // cancel-safe: waiting holds no state a cancelled call leaves half done.
    pub(in crate::capture) async fn wait(&mut self) {
        if let Some(due) = self.last.and_then(|last| last.checked_add(self.gap)) {
            sleep_until(due).await;
        }
        self.last = Some(Instant::now());
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use core::time::Duration;

    use tokio::time::Instant;

    use super::{Pace, Throttle};

    /// Todo 43: the polite pace keeps two requests at least half a second apart.
    #[tokio::test(start_paused = true)]
    async fn the_polite_pace_keeps_requests_half_a_second_apart() {
        let mut throttle = Throttle::new(Pace::Polite);
        throttle.wait().await;
        let first = Instant::now();
        throttle.wait().await;
        throttle.wait().await;
        assert!(
            Instant::now().duration_since(first) >= Duration::from_secs(1),
            "two more requests took less than a second"
        );
    }

    /// Todo 43: the loopback pace adds no wait.
    #[tokio::test(start_paused = true)]
    async fn the_loopback_pace_adds_no_wait() {
        let mut throttle = Throttle::new(Pace::Loopback);
        let first = Instant::now();
        for _round in 0_u8..5_u8 {
            throttle.wait().await;
        }
        assert_eq!(Instant::now().duration_since(first), Duration::ZERO);
    }
}
