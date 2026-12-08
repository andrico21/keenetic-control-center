//! Undoing an IPv6 subnet addition that failed: the removal runs only for a subnet that the
//! addition made and that still holds what it set.

use kcc_app::workflow::{ChangeSet, WorkflowError};

use crate::{
    RouterCtx,
    interfaces::membership,
    segments::options::{error::OptionError, model::Ipv6Subnet, plan},
};

/// A failed addition, with what the compensation needs.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the failure is private to the subnet addition; its executor beside it builds it"
)]
pub(super) struct Failed<'subnet> {
    /// The subnet the addition was asked to make, bound to the row its segment resolved to.
    pub(super) subnet: &'subnet Ipv6Subnet,
    /// Whether the router listed a subnet of that name before the addition started.
    pub(super) existed: bool,
    /// Whether the bind line may have been sent: the failed change was the bind, and it was not
    /// refused before its first line went out. A bind found on the router is somebody else's
    /// otherwise.
    pub(super) binding: bool,
    /// Why the change failed.
    pub(super) source: WorkflowError,
}

/// Whether the configured `member` of the subnet (the words after its name) can be the
/// addition's.
///
/// A mode, prefix length, delegated prefix or number is the addition's when it holds the value
/// the addition sets, or the addition sets none. A bind is the addition's only when the failed
/// change was one that sent the bind, and it binds the subnet to the segment the addition
/// names. A member the addition did not set is not compared, so a subnet somebody else made
/// that holds exactly what the addition set cannot be told from the addition's.
fn holds(subnet: &Ipv6Subnet, member: &[String], binding: bool) -> bool {
    let number = |set: Option<u64>, held: &str| {
        set.is_none_or(|wanted| held.parse::<u64>().is_ok_and(|parsed| parsed == wanted))
    };
    match member {
        [word, mode] if word == "mode" => subnet
            .mode
            .is_none_or(|set| mode.eq_ignore_ascii_case(set.keyword())),
        [word, kind, held] if word == "prefix" && kind == "length" => {
            number(subnet.prefix_length.map(u64::from), held)
        }
        [word, kind, held] if word == "prefix" && kind == "delegate" => {
            number(subnet.delegate.map(u64::from), held)
        }
        [word, held] if word == "number" => number(subnet.number.map(u64::from), held),
        [word, segment] if word == "bind" => binding && segment == subnet.bind.as_str(),
        _ => true,
    }
}

/// Removes the subnet of a failed addition, when the addition made it and it still holds what
/// the addition set, and says what is left.
///
/// A subnet that was there before the call is never removed. The router's state is taken
/// first: the removal's own conflict check then refuses any change made after it. The running
/// configuration is read second, so the read sees every change made before the state was
/// taken. No line of a subnet of that name: nothing of the addition is there. One that holds
/// another value than the addition set, or is bound where the addition did not bind it, is not
/// the addition's or was changed after it was built: it is left alone. A router that cannot be
/// read leaves the question open, and nothing is removed.
///
/// What nobody can close is the round trip of the removal itself: RCI has no conditional
/// delete, so a change that lands while `no ipv6 subnet <name>` is on its way is removed with
/// the subnet.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the subnet.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    failed: Failed<'_>,
) -> OptionError {
    let Failed {
        subnet,
        existed,
        binding,
        source: failure,
    } = failed;
    let name = subnet.name.as_str().to_owned();
    let source = Box::new(failure);
    if existed {
        return OptionError::Existing { name, source };
    }
    // The failed change moved the state the conflict check compares: the removal would be
    // refused as a foreign change. Taking the state before the ownership is read makes the
    // proof the one the removal's own check holds; a change made after it is that check's to
    // refuse, and one made before it is the read's to see.
    let observed = match changes.adopt_current_state().await {
        Ok(()) => membership::configuration_lines(router).await.ok(),
        Err(_unread) => None,
    };
    let Some(lines) = observed else {
        return OptionError::Unread { name, source };
    };
    let members: Vec<&[String]> = lines
        .iter()
        .filter_map(|line| match line.as_slice() {
            [first, second, held, members @ ..]
                if first == "ipv6" && second == "subnet" && held == &name =>
            {
                Some(members)
            }
            _ => None,
        })
        .collect();
    if members.is_empty() {
        return OptionError::NotCreated { name, source };
    }
    if !members.iter().all(|member| holds(subnet, member, binding)) {
        return OptionError::NotOurs { name, source };
    }
    let removal = match plan::subnet_removal(router, &subnet.name)
        .and_then(|operation| plan::request(&operation))
    {
        Ok(request) => request,
        Err(refused) => {
            return OptionError::NotRemoved {
                name,
                source,
                removal: Box::new(refused.into()),
            };
        }
    };
    match changes.apply_cli(removal).await {
        Ok(_removed) => OptionError::Removed { name, source },
        Err(refused) => OptionError::NotRemoved {
            name,
            source,
            removal: Box::new(refused),
        },
    }
}
