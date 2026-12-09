//! The read-back of a member's update channel beyond its own line.

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use serde_json::json;

use super::MemberChannel;
use crate::cli_token;

/// How many other members the read-back of a channel change keeps an eye on: each
/// configuration check downloads the whole running configuration.
const NEIGHBOURS: usize = 4;

/// The read-back of a change of `member`'s channel to `wanted` (`None` removes it), beyond
/// the line itself.
///
/// The channel `member` held before is gone, and the first few other members keep the
/// channels they held.
pub(super) fn channel_checks(
    channels: &[MemberChannel],
    member: &str,
    wanted: Option<&str>,
) -> Vec<VerificationSpec> {
    let line = |other: &str, channel: &str| {
        let mut spec = VerificationSpec::presence(
            Vec::new(),
            "mws member update channel".to_owned(),
            PresencePredicate::ConfigCommand,
        );
        spec.expected = json!(["mws", "member", other, "update", "channel", channel]);
        spec
    };
    let stale = channels
        .iter()
        .find(|row| row.member == member)
        .and_then(|row| row.channel.as_deref())
        .filter(|held| Some(*held) != wanted)
        .filter(|_held| wanted.is_some())
        .map(|held| {
            let mut gone = line(member, held);
            gone.predicate = Some(PresencePredicate::ConfigCommandAbsent);
            gone
        });
    stale
        .into_iter()
        .chain(
            channels
                .iter()
                .filter(|row| row.member != member)
                .filter(|row| cli_token::validate(&row.member).is_ok())
                .filter_map(|row| Some((row, row.channel.as_deref()?)))
                .take(NEIGHBOURS)
                .map(|(row, channel)| line(&row.member, channel)),
        )
        .collect()
}
