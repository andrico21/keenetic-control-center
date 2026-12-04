//! What the target answered about the hardware a source line is bound to, as a type a
//! caller matches exhaustively.

use core::fmt;

use serde::Serialize;

/// What the target answered about the hardware a line is bound to.
///
/// Every variant is named by a caller's `match`, so a new answer fails its build instead of
/// reading as another. The key ([`Evidence::key`]) is the stable machine name in plans,
/// reports and tool results.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
#[expect(
    clippy::exhaustive_enums,
    reason = "callers must match every answer; a new one has to break their build"
)]
pub enum Evidence {
    /// The target has the hardware the line names: for a VLAN, the switch it hangs on.
    Matches,
    /// The target has it, but it is not the same: a radio on other frequency bands.
    Differs,
    /// The target does not have it.
    TargetLacks,
    /// No target answer exists for this kind of line, so none was asked: not the same as
    /// the target lacking it.
    NotAsked,
}

impl Evidence {
    /// The answer's stable machine name, such as `migration-evidence-target-lacks`.
    #[inline]
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Matches => "migration-evidence-matches",
            Self::Differs => "migration-evidence-differs",
            Self::TargetLacks => "migration-evidence-target-lacks",
            Self::NotAsked => "migration-evidence-not-asked",
        }
    }
}

impl fmt::Display for Evidence {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.key())
    }
}
