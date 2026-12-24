//! The configured action rows of the schedules, for a surface that lists them.

use super::{ActionTime, ScheduleAction, configured, weekdays::ScheduleDays};
use crate::{Result, RouterCtx};

/// One action row of one schedule, as the router writes it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ActionRow {
    /// The schedule's name.
    pub schedule: String,
    /// `start` or `stop`.
    pub action: String,
    /// Minute.
    pub minute: String,
    /// Hour.
    pub hour: String,
    /// Days of the week, as the router writes them.
    pub days: String,
}

impl ActionRow {
    /// The row of `schedule` with these words.
    #[inline]
    #[must_use]
    pub fn new(
        schedule: String,
        action: String,
        (minute, hour, days): (String, String, String),
    ) -> Self {
        Self {
            schedule,
            action,
            minute,
            hour,
            days,
        }
    }

    /// The action in the form a removal names it; `None` for a row in a notation a removal
    /// would not write the same way.
    #[inline]
    #[must_use]
    pub fn time(&self) -> Option<ActionTime> {
        let action = match self.action.as_str() {
            "start" => ScheduleAction::Start,
            "stop" => ScheduleAction::Stop,
            _ => return None,
        };
        Some(ActionTime::new(
            action,
            number(&self.minute)?,
            number(&self.hour)?,
            self.days.parse::<ScheduleDays>().ok()?,
        ))
    }
}

/// The number `text` writes, when a removal would write it the same way.
fn number(text: &str) -> Option<u8> {
    text.parse::<u8>()
        .ok()
        .filter(|value| value.to_string() == text)
}

/// Reads the configured action rows of every schedule.
///
/// # Errors
///
/// Returns [`crate::DomainError::Rci`] when the router does not answer, and
/// [`crate::DomainError::UnreadableAnswer`] when a row does not decode.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
pub async fn read_actions(router: &RouterCtx) -> Result<Vec<ActionRow>> {
    let mut found = Vec::new();
    for schedule in configured::read(router).await? {
        found.extend(schedule.actions(router)?.into_iter().map(|row| {
            let (action, minute, hour, days) = row.words();
            ActionRow::new(schedule.name().to_owned(), action, (minute, hour, days))
        }));
    }
    Ok(found)
}
