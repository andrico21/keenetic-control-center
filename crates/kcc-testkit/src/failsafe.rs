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
    /// Like [`Self::Action`], but `action` names `reboot` only while a countdown runs: a
    /// mode that is on and idle reads as off, and only the arm's `Bumped up` answer tells.
    ActionWhileCounting,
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

/// The fail-safe mode as the command reference describes it: a setting that survives a
/// reboot until `no system configuration fail-safe timer`, and a countdown.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FailSafe {
    /// The configured timer period; `None` while the mode is off. Survives a reboot.
    period: Option<Duration>,
    /// Monotonic time at which the running countdown reboots the router.
    deadline: Option<Duration>,
    /// Whether an explicit rollback left the rollback state, which refuses commit and
    /// timer reconfiguration until the timer is disabled.
    rolled_back: bool,
}

/// What an accepted arm did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Armed {
    /// The mode was off.
    Enabled,
    /// The mode was already on; its period is replaced.
    Bumped,
}

/// Armed scheduled-reboot timer state.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ScheduledReboot {
    /// Monotonic time at which reboot occurs.
    deadline: Option<Duration>,
}

impl FailSafe {
    /// The mode already on with `period`, idle.
    pub(crate) fn on(period: Option<u64>) -> Self {
        Self {
            period: period.map(Duration::from_secs),
            ..Self::default()
        }
    }

    /// Configures the reboot timer and starts its countdown; `None` when the period is out
    /// of range or the rollback state blocks it.
    pub(crate) fn arm(&mut self, now: Duration, seconds: u64) -> Option<Armed> {
        if self.rolled_back || !(60..=86_400).contains(&seconds) {
            return None;
        }
        let answer = if self.period.is_some() {
            Armed::Bumped
        } else {
            Armed::Enabled
        };
        let period = Duration::from_secs(seconds);
        self.period = Some(period);
        self.deadline = Some(now.saturating_add(period));
        Some(answer)
    }

    /// Restarts the countdown of a mode that is on.
    pub(crate) const fn keep_alive(&mut self, now: Duration) -> bool {
        let Some(period) = self.period else {
            return false;
        };
        self.deadline = Some(now.saturating_add(period));
        true
    }

    /// Stops the countdown and leaves the mode on; `false` in the rollback state.
    pub(crate) const fn commit(&mut self) -> bool {
        if self.rolled_back {
            return false;
        }
        self.deadline = None;
        true
    }

    /// Turns the mode off.
    pub(crate) const fn disarm(&mut self) {
        self.period = None;
        self.deadline = None;
        self.rolled_back = false;
    }

    /// Ends the countdown of a restarting router; the setting survives.
    pub(crate) const fn reboot(&mut self) {
        self.deadline = None;
    }

    /// Enters the rollback state after an explicit rollback of a mode that is on.
    pub(crate) const fn rolled_back(&mut self) {
        self.rolled_back = self.period.is_some();
    }

    /// Whether a running countdown has expired.
    pub(crate) fn take_expired(&mut self, now: Duration) -> bool {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            self.deadline = None;
            true
        } else {
            false
        }
    }

    /// The configured period in seconds; `None` while the mode is off.
    pub(crate) fn setting(self) -> Option<u64> {
        self.period.map(|period| period.as_secs())
    }

    /// RCI fail-safe object exposed by `show last-change` in `shape`; by default a 5.1.10
    /// router's: `reboot` in `action` while the mode is on, empty when it is off, and the
    /// seconds left of a running countdown in `time-left`.
    pub(crate) fn as_json(self, now: Duration, shape: &FailSafeShape) -> Value {
        let remaining = self
            .deadline
            .map_or(0, |deadline| deadline.saturating_sub(now).as_secs());
        let named = |on: bool| if on { "reboot" } else { "" };
        let object = |word: &str| {
            json!({
                "action": word,
                "unsaved": false,
                "time-left": remaining,
                "rollback": self.rolled_back,
                "blocked": self.rolled_back,
            })
        };
        match shape {
            FailSafeShape::Action => object(named(self.period.is_some())),
            FailSafeShape::ActionWhileCounting => object(named(self.deadline.is_some())),
            FailSafeShape::Active => {
                json!({"active": self.period.is_some(), "remaining": remaining})
            }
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
