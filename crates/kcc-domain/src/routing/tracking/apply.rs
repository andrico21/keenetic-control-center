//! Protected execution of a tracking change, read back from fresh `show rc` answers.

use kcc_app::workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError};
use serde_json::json;

use super::read::configured;
use crate::{ChangeOp, DomainError, Result, RouterCtx, verification};

/// What a line of a plan does, in the words the running configuration keeps.
struct Sent {
    /// The words the change adds, or whose key it removes.
    words: Vec<String>,
    /// Whether the line removes (it adds or replaces otherwise).
    removal: bool,
}

impl Sent {
    /// The words that name the item the line adds, replaces or removes: an object by its kind
    /// and id, an attachment by its group and object.
    fn key(&self) -> &[String] {
        let length = match self.words.as_slice() {
            [track, ..] if track == "track" => 3,
            _ => 7,
        };
        self.words.get(..length).unwrap_or(&self.words)
    }

    /// Whether the line `words` is the item the change touches, or a line that goes with it:
    /// the attachments of a removed object.
    fn touched(&self, words: &[String]) -> bool {
        let removes_object = self.removal && self.words.first().is_some_and(|word| word == "track");
        words.starts_with(self.key())
            || (removes_object
                && words.get(2).is_some_and(|word| word == "vrrp")
                && words.get(6) == self.words.get(2))
    }
}

/// Applies a plan of [`super::plan`] and reads it back.
///
/// The read-back is a fresh `show rc track` and `show rc interface`: an addition shows its
/// exact line (one the plan guarantees the router did not hold before), a removal shows no
/// line that begins with the item's key, and every other line the router kept before stays
/// (an object's removal may take the attachments of the object with it).
///
/// # Errors
///
/// Returns the change workflow's errors ([`DomainError::Workflow`]), a plan of another
/// shape ([`DomainError::InvalidResponse`]), and [`WorkflowError::VerificationFailed`]
/// naming `/track` or `/interface/vrrp` when the read-back does not show the change or shows a
/// neighbour gone.
// NOT cancel-safe: cancelled after the CLI request is sent, the router stays changed
// and the read-back verification never runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    operation: &ChangeOp,
) -> Result<CliChangeResult> {
    let sent = sent(operation)?;
    let before = configured(router).await?.lines();
    let request = verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({"domain": "tracking", "item": sent.key()}),
    ))?;
    let result = changes.apply_cli(request).await?;
    let after = configured(router).await?.lines();
    if shown(&sent, &before, &after) {
        Ok(result)
    } else {
        Err(WorkflowError::VerificationFailed {
            field: if sent.words.first().is_some_and(|word| word == "track") {
                "/track".to_owned()
            } else {
                "/interface/vrrp".to_owned()
            },
        }
        .into())
    }
}

/// Whether `after` shows the change of `sent` and every line of `before` it does not touch.
fn shown(sent: &Sent, before: &[Vec<String>], after: &[Vec<String>]) -> bool {
    let changed = if sent.removal {
        !after.iter().any(|words| words.starts_with(sent.key()))
    } else {
        after.contains(&sent.words)
    };
    changed
        && before
            .iter()
            .filter(|words| !sent.touched(words))
            .all(|words| after.contains(words))
}

/// The change the single command of `operation` sends.
///
/// # Errors
///
/// [`DomainError::InvalidResponse`] for a plan that is not one tracking line.
fn sent(operation: &ChangeOp) -> Result<Sent> {
    let [command] = operation.commands.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    let line = command
        .expose_for_send()
        .map_err(|_error| DomainError::InvalidResponse)?;
    let (removal, rest) = line
        .strip_prefix("no ")
        .map_or((false, line.as_str()), |positive| (true, positive));
    Ok(Sent {
        words: rest.split_whitespace().map(str::to_owned).collect(),
        removal,
    })
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::{Sent, shown};

    /// The words of a line given as text.
    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// The change of the line `line`, with or without its `no`.
    fn sent(line: &str) -> Sent {
        let (removal, rest) = line
            .strip_prefix("no ")
            .map_or((false, line), |positive| (true, positive));
        Sent {
            words: words(rest),
            removal,
        }
    }

    /// An addition needs its exact line and every line the router kept; an attachment's
    /// new decrement replaces the old line of the same key.
    #[test]
    fn an_addition_needs_its_line_and_every_neighbour() {
        let group = words("interface Bridge0 vrrp group 1");
        let old = words("interface Bridge0 vrrp group 1 track 1 decrement 10");
        let new = words("interface Bridge0 vrrp group 1 track 1 decrement 30");
        let other = words("track ip-routing 2 interface ISP");
        let before = vec![group.clone(), old, other.clone()];
        let change = sent("interface Bridge0 vrrp group 1 track 1 decrement 30");

        assert!(shown(
            &change,
            &before,
            &[group.clone(), new.clone(), other]
        ));
        assert!(
            !shown(&change, &before, &before),
            "the old decrement is not the change"
        );
        assert!(
            !shown(&change, &before, &[group, new]),
            "a neighbour object went"
        );
    }

    /// A removal needs the item's key gone, and every other line to stay, but the attachments
    /// of a removed object may go with it.
    #[test]
    fn a_removal_needs_the_key_gone_and_the_neighbours_kept() {
        let object = words("track ip-routing 1 interface ISP");
        let spare = words("track ip-routing 2 interface Bridge0");
        let attached = words("interface Bridge0 vrrp group 1 track 1 decrement 10");
        let group = words("interface Bridge0 vrrp group 1");
        let before = vec![object, spare.clone(), group.clone(), attached.clone()];
        let change = sent("no track ip-routing 1");

        assert!(
            shown(
                &change,
                &before,
                &[spare.clone(), group.clone(), attached.clone()]
            ),
            "a router may keep a dangling attachment"
        );
        assert!(
            shown(&change, &before, &[spare.clone(), group.clone()]),
            "or take it"
        );
        assert!(
            !shown(&change, &before, &before),
            "the object is still kept"
        );
        assert!(
            !shown(&change, &before, &[group, attached]),
            "the neighbour object went"
        );
        let detach = sent("no interface Bridge0 vrrp group 1 track 1");
        assert!(!shown(&detach, &before, &before));
        assert!(
            !shown(&detach, &before, &[spare]),
            "the group line went too"
        );
    }
}
