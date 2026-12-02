//! Documented fail-safe timer state machine for the simulator.

use core::time::Duration;

use serde_json::{Value, json};

/// How the simulator's `show last-change` reports the fail-safe timer.
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub enum FailSafeShape {
    /// A 5.1.10 router's: `action` (empty while the timer is off), `unsaved`, `time-left`,
    /// `rollback` and `blocked`.
    #[default]
    Action,
    /// The shape of the firmware manuals before 5.1: a boolean `active` and `remaining`,
    /// no `action`.
    Active,
    /// This `fail-safe` value whatever the timer's state.
    Fixed(Value),
}

/// The timer commands the simulator acknowledges without carrying out.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Ignored {
    /// `fail-safe timer reboot <s>` answers success and arms nothing.
    arm: bool,
    /// `no fail-safe timer` answers success and disarms nothing.
    disarm: bool,
}

impl Ignored {
    /// The same set with the arm command ignored or not.
    pub(crate) const fn ignoring_arm(mut self, enabled: bool) -> Self {
        self.arm = enabled;
        self
    }

    /// The same set with the disarm command ignored or not.
    pub(crate) const fn ignoring_disarm(mut self, enabled: bool) -> Self {
        self.disarm = enabled;
        self
    }

    /// Whether the arm command is acknowledged without arming.
    pub(crate) const fn arm(self) -> bool {
        self.arm
    }

    /// Whether the disarm command is acknowledged without disarming.
    pub(crate) const fn disarm(self) -> bool {
        self.disarm
    }
}

/// Armed fail-safe timer state.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FailSafe {
    /// Configured full timer period.
    period: Option<Duration>,
    /// Monotonic time at which rollback occurs.
    deadline: Option<Duration>,
}

/// Armed scheduled-reboot timer state.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ScheduledReboot {
    /// Monotonic time at which reboot occurs.
    deadline: Option<Duration>,
}

impl FailSafe {
    /// Arms or re-arms the reboot timer.
    pub(crate) fn arm(&mut self, now: Duration, seconds: u64) -> bool {
        if !(60..=86_400).contains(&seconds) {
            return false;
        }
        let period = Duration::from_secs(seconds);
        self.period = Some(period);
        self.deadline = Some(now.saturating_add(period));
        true
    }

    /// Restarts an armed timer.
    pub(crate) const fn keep_alive(&mut self, now: Duration) -> bool {
        let Some(period) = self.period else {
            return false;
        };
        self.deadline = Some(now.saturating_add(period));
        true
    }

    /// Disarms the timer.
    pub(crate) const fn disarm(&mut self) {
        self.period = None;
        self.deadline = None;
    }

    /// Whether an armed timer has expired.
    pub(crate) fn take_expired(&mut self, now: Duration) -> bool {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            self.disarm();
            true
        } else {
            false
        }
    }

    /// Whether the timer is armed.
    pub(crate) const fn armed(self) -> bool {
        self.deadline.is_some()
    }

    /// RCI fail-safe object exposed by `show last-change` in `shape`; by default a 5.1.10
    /// router's: the armed timer's action (`reboot`) in `action`, empty when the timer is
    /// off, and the seconds left in `time-left`.
    pub(crate) fn as_json(self, now: Duration, shape: &FailSafeShape) -> Value {
        let remaining = self
            .deadline
            .map_or(0, |deadline| deadline.saturating_sub(now).as_secs());
        match shape {
            FailSafeShape::Action => json!({
                "action": if self.armed() { "reboot" } else { "" },
                "unsaved": false,
                "time-left": remaining,
                "rollback": false,
                "blocked": false,
            }),
            FailSafeShape::Active => json!({"active": self.armed(), "remaining": remaining}),
            FailSafeShape::Fixed(value) => value.clone(),
        }
    }
}

impl ScheduledReboot {
    /// Whether a scheduled recovery reboot remains pending.
    pub(crate) const fn active(&self) -> bool {
        self.deadline.is_some()
    }
    /// Arms or re-arms the reboot timer.
    pub(crate) const fn arm(&mut self, now: Duration, seconds: u64) -> bool {
        if seconds == 0 {
            return false;
        }
        self.deadline = Some(now.saturating_add(Duration::from_secs(seconds)));
        true
    }

    /// Disarms the timer.
    pub(crate) const fn disarm(&mut self) {
        self.deadline = None;
    }

    /// Whether an armed timer has expired.
    pub(crate) fn take_expired(&mut self, now: Duration) -> bool {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            self.disarm();
            true
        } else {
            false
        }
    }
}
