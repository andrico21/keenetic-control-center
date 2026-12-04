//! What a removal of a forwarding rule or a translated interface may take, and what it took.
//!
//! A `no` line names its row by the row's words, and a router may remove every row whose words
//! start with them: the library fake does for `ip static`, and whether NDMS does is not known.
//! So a removal is sent only when exactly one listed row starts with the words it names, and the
//! rows read back afterwards must still hold every row it did not name.

use crate::{DomainError, Result};

/// Refuses the removal of the row with the words `tail` unless it is the only listed row whose
/// words start with them, so no other row can go with it.
///
/// # Errors
///
/// Returns [`DomainError::NatEntryAbsent`] when no listed row has the words `tail`, and
/// [`DomainError::ItemAmbiguous`] when another row has them too or its words extend them.
pub(super) fn resolve(rows: &[Vec<String>], tail: &[String]) -> Result<()> {
    if !rows.iter().any(|row| row == tail) {
        return Err(DomainError::NatEntryAbsent);
    }
    if rows
        .iter()
        .filter(|row| row.starts_with(tail))
        .nth(1)
        .is_some()
    {
        Err(DomainError::ItemAmbiguous)
    } else {
        Ok(())
    }
}

/// How many rows listed `before` the removal of the row with the words `tail` are not listed
/// `after` it, that row itself apart.
pub(super) fn others_lost(before: &[Vec<String>], after: &[Vec<String>], tail: &[String]) -> usize {
    let mut kept = after.to_vec();
    let mut named = false;
    let mut lost = 0_usize;
    for row in before {
        if !named && row == tail {
            named = true;
        } else if let Some(position) = kept.iter().position(|candidate| candidate == row) {
            drop(kept.swap_remove(position));
        } else {
            lost = lost.saturating_add(1);
        }
    }
    lost
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions are not rendered API documentation"
)]
mod tests {
    use super::others_lost;

    /// The words of a row, one per whitespace-separated word.
    fn row(text: &str) -> Vec<String> {
        text.split_whitespace().map(ToOwned::to_owned).collect()
    }

    /// Todo 36 (NAT-1): the rows are compared as a multiset, so a neighbour listed twice that
    /// the router keeps once counts as one lost row.
    #[test]
    fn a_duplicated_neighbour_that_loses_a_copy_counts() {
        let neighbour = row("udp ISP 5000 192.0.2.6");
        let target = row("tcp ISP 8080 192.0.2.5");
        let before = [neighbour.clone(), neighbour.clone(), target.clone()];
        let after = [neighbour.clone()];

        assert_eq!(others_lost(&before, &after, &target), 1);
        assert_eq!(
            others_lost(&before, &[neighbour.clone(), neighbour], &target),
            0
        );
    }
}
