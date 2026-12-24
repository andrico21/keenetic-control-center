//! The custom filter profiles of the router (`dns-proxy filter profile`), and the
//! preconditions and read-backs of removing one.
//!
//! The capture holds no profile, so the shape of `filter.profile` in `show rc dns-proxy` is
//! assumed: a list of `{name, description}` rows, or an object keyed by the name.

use kcc_app::workflow::VerificationSpec;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{DnsChange, DnsConfiguration, configured::interface_filters, host_filters};
use crate::{DomainError, Result, RouterCtx, decode, lenient, verification::config_spec};

/// How many other profiles the read-back of a removal keeps an eye on.
const NEIGHBOURS: usize = 4;

/// One custom filter profile.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct CustomFilter {
    /// Profile name.
    #[serde(deserialize_with = "lenient::text")]
    pub name: String,
    /// Description, when set.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    pub description: Option<String>,
}

/// The custom filter profiles in the `dns-proxy` node of `show rc`, read from the router
/// logged as `router`; none when the node or the member is absent.
///
/// # Errors
///
/// Returns [`DomainError::UnreadableAnswer`] naming the first member that does not fit.
#[inline]
pub fn custom_filters(router: &str, dns_proxy: Option<&Value>) -> Result<Vec<CustomFilter>> {
    let Some(listed) = dns_proxy.and_then(|proxy| proxy.pointer("/filter/profile")) else {
        return Ok(Vec::new());
    };
    decode::value(
        router,
        "show rc dns-proxy filter profile",
        &lenient::rows(&lenient::keyed_rows(listed, "name")),
    )
}

/// Refuses the removal of the profile `name` that the router does not list, or that a client
/// or an interface is still assigned.
///
/// # Errors
///
/// Returns [`DomainError::DnsEntryAbsent`], [`DomainError::FilterProfileInUse`], and the
/// decode errors of the rows.
pub(super) fn removable(router: &str, held: &DnsConfiguration, name: &str) -> Result<()> {
    let proxy = held.dns_proxy.as_ref();
    if !custom_filters(router, proxy)?
        .iter()
        .any(|row| row.name == name)
    {
        return Err(DomainError::DnsEntryAbsent);
    }
    let by_host = host_filters::host_filters(router, held)?
        .iter()
        .any(|row| row.kind == host_filters::HostFilterKind::Profile && row.name == name);
    let by_interface = interface_filters(router, proxy)?
        .iter()
        .any(|row| row.kind.word() == "profile" && row.name == name);
    if by_host || by_interface {
        return Err(DomainError::FilterProfileInUse);
    }
    Ok(())
}

/// The read-back that the first few profiles other than the one `change` removes are still
/// configured. None for a change that removes no profile.
///
/// # Errors
///
/// Returns the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn neighbour_checks(
    router: &RouterCtx,
    change: &DnsChange,
) -> Result<Vec<VerificationSpec>> {
    let DnsChange::RemoveFilterProfile { name } = change else {
        return Ok(Vec::new());
    };
    let held = super::read_configuration(router).await?;
    Ok(
        custom_filters(router.client.log_id(), held.dns_proxy.as_ref())?
            .into_iter()
            .filter(|row| row.name != *name)
            .take(NEIGHBOURS)
            .map(|row| {
                config_spec(
                    ["dns-proxy", "filter", "profile", row.name.as_str()]
                        .into_iter()
                        .map(|word| json!(word))
                        .collect(),
                    4,
                    true,
                )
            })
            .collect(),
    )
}
