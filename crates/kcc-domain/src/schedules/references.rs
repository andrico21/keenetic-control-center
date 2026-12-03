//! Whether the running configuration still refers to a schedule by its name.
//!
//! Clients, access-list rules, port forwards and access points name a schedule inside their
//! own lines. The definition is the unindented line `schedule <name>`; any other line that
//! has the word `schedule` followed by the name refers to it. A line that merely mentions the
//! name after the word, such as a description, also counts: the check only ever refuses more.

use core::str::from_utf8;

use kcc_rci::ConfigKind;
use secrecy::ExposeSecret as _;

use crate::{DomainError, Result, RouterCtx};

/// Whether a line of `text` other than the definition of `name` has the word `schedule`
/// followed by `name`.
fn refers(text: &str, name: &str) -> bool {
    text.lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let defines = !line.starts_with(char::is_whitespace) && words == ["schedule", name];
        !defines && words.windows(2).any(|pair| pair == ["schedule", name])
    })
}

/// Refuses removing the schedule `name` while the running configuration refers to it.
///
/// # Errors
///
/// Returns [`DomainError::ScheduleInUse`] when a line refers to the schedule,
/// [`DomainError::InvalidResponse`] when the configuration is not text, and the download's
/// error ([`DomainError::Rci`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download; cancellation changes nothing on the router.
pub(super) async fn unused(router: &RouterCtx, name: &str) -> Result<()> {
    let bytes = router.client.download_config(ConfigKind::Running).await?;
    let text = from_utf8(bytes.expose_secret()).map_err(|_error| DomainError::InvalidResponse)?;
    if refers(text, name) {
        Err(DomainError::ScheduleInUse)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions report regressions"
)]
mod tests {
    use super::refers;

    /// Todo 36: the definition is not a reference; a client, a rule and an access point
    /// naming the schedule are, and a longer name is another schedule.
    #[test]
    fn only_a_line_naming_the_schedule_refers_to_it() {
        let text = "schedule night\n description text-1\n action start 0 7 1\n!\nip hotspot\n host 02:00:00:00:36:01 schedule night\n!\ninterface WifiMaster0/AccessPoint0\n schedule night\n!\n";
        assert!(refers(text, "night"));
        assert!(!refers("schedule night\n action stop 0 23 1\n!\n", "night"));
        assert!(!refers(text, "nigh"));
        assert!(!refers(
            "ip hotspot\n host 02:00:00:00:36:01 schedule night-2\n",
            "night"
        ));
    }
}
