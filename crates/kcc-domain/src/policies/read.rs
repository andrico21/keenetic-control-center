//! Connection-policy reads.

use serde_json::Value;

use super::model::PolicyState;
use crate::{Result, RouterCtx, decode, lenient, read_show};

/// The resource the policy list's decode errors name.
const POLICIES: &str = "show ip policy";

/// Reads all configured connection policies.
///
/// The router answers an object keyed by policy name, each key becoming the policy's
/// `name`; a list of named rows is read as well.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`],
/// [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn policies(router: &RouterCtx) -> Result<Vec<PolicyState>> {
    let answer: Value = read_show(&router.client, &["show", "ip", "policy"]).await?;
    policy_rows(router.client.log_id(), &answer)
}

/// The policies of `answer`, read as a list so that a decode error names a row's index
/// and never a policy name.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] when a policy does not fit.
fn policy_rows(router: &str, answer: &Value) -> Result<Vec<PolicyState>> {
    decode::value(router, POLICIES, &lenient::keyed_rows(answer, "name"))
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::policy_rows;

    /// Todo 16: the name-keyed object and the list of named rows read alike, and an
    /// empty object is no policy.
    #[test]
    fn the_keyed_object_and_the_named_list_read_the_same_policies() {
        let keyed = json!({"Policy3": {"description": "d", "table4": 7_u32}});
        let listed = json!([{"name": "Policy3", "description": "d", "table4": 7_u32}]);

        let from_keyed = policy_rows("r", &keyed).ok();
        let from_list = policy_rows("r", &listed).ok();

        assert_eq!(
            from_keyed
                .as_deref()
                .and_then(<[_]>::first)
                .and_then(|policy| policy.name.as_deref()),
            Some("Policy3")
        );
        assert_eq!(from_keyed, from_list);
        assert_eq!(policy_rows("r", &json!({})).ok(), Some(Vec::new()));
    }

    /// Todo 16: the mark and the table numbers read leniently.
    ///
    /// A table number given as text is a number, a mark given as a number is text.
    #[test]
    fn a_table_number_given_as_text_reads_as_a_number() {
        let answer = json!({"Policy3": {"table4": "42", "table6": 43_u32, "mark": 170_u32}});

        let policies = policy_rows("r", &answer).ok();

        let first = policies.as_deref().and_then(<[_]>::first);
        assert_eq!(first.and_then(|policy| policy.table4), Some(42));
        assert_eq!(first.and_then(|policy| policy.table6), Some(43));
        assert_eq!(first.and_then(|policy| policy.mark.as_deref()), Some("170"));
    }
}
