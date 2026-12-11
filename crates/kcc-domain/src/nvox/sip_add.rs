//! Adding a SIP line: its plan and its application as one or two changes, and its removal.
//!
//! The router runs every line of a batch whatever an earlier line did, and a SIP line that is not
//! disabled starts to register as soon as it has an account. A line is therefore built disabled
//! (its context, `disable`, then its name, account, password, domain, proxy and transport) as one
//! change, read back; only a built and verified line is enabled, as a second change that is read
//! back against everything the build set. A change that fails after it may have sent its lines is
//! followed by the removal of the line, but only when the router lists it holding the name,
//! account, domain, proxy and transport the addition set, and nothing changed on the router after
//! the compensation took its state; a line that holds another value is left alone.
//!
//! Three windows stay open, because RCI has no create-if-absent and no conditional delete: a line
//! somebody else creates under the id between the build's own conflict check and the router
//! running the build is overwritten by it, and removed with it when a line of the addition is
//! refused unless it holds another value; a change that reaches the router while the removal is on
//! its way is removed with the line; and a change made after the read-back of a line of the
//! enabling is not noticed.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError},
};
use kcc_i18n::{bundle::MessageKey, keys};
use secrecy::SecretString;

use super::{
    configured::{Held, Item},
    line,
};
use crate::{DomainError, Result, RouterCtx, workflow_error::raised_before_the_send};

pub(super) mod plan;
mod undo;

/// The longest id of a line, in characters.
const MAX_ID: usize = 32;

/// A SIP line to add.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct LineSpec {
    /// The line's id: letters, digits, `-` and `_`, at most 32 characters.
    pub id: String,
    /// The line's name, shown in the router's interface.
    pub name: Option<String>,
    /// The account name at the provider.
    pub login: String,
    /// The account's password, held only in protected storage.
    pub password: SecretString,
    /// The provider's domain.
    pub domain: String,
    /// The outbound proxy, when the provider needs one.
    pub proxy: Option<String>,
    /// The transport (`udp`, `tcp`, `tls`, ...), as the catalog spells it in any letter case.
    pub transport: Option<String>,
    /// Whether to enable the line once it is built, as a second change.
    pub enabled: bool,
}

impl LineSpec {
    /// A line `id` for the account `login` with `password` at `domain`, built disabled.
    #[inline]
    #[must_use]
    pub const fn new(id: String, login: String, password: SecretString, domain: String) -> Self {
        Self {
            id,
            name: None,
            login,
            password,
            domain,
            proxy: None,
            transport: None,
            enabled: false,
        }
    }

    /// The id, when it is one the router may be given.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Validation`] for an id that is empty, too long or holds anything
    /// but letters, digits, `-` and `_`.
    pub(super) fn checked_id(&self) -> Result<&str> {
        let plain = self
            .id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'));
        if self.id.is_empty() || self.id.len() > MAX_ID || !plain {
            return Err(line::invalid("id"));
        }
        Ok(&self.id)
    }

    /// Whether the router's `listed` line is not at odds with what this addition sets: its name,
    /// account, domain, proxy and transport are unset or the ones set, and a password is set only
    /// where the addition set one. Any other member is ignored: the router reports defaults of
    /// its own on a line it has just made.
    pub(super) fn describes(&self, listed: &Item) -> bool {
        let unset_or = |key: &str, set: Option<&str>| match listed.settings.get(key) {
            None | Some(Held::Flag(_) | Held::Rows(_)) => true,
            Some(Held::Values(held)) => match (held.as_slice(), set) {
                ([only], Some(wanted)) => only.eq_ignore_ascii_case(wanted),
                ([], _) | (_, None | Some(_)) => false,
            },
        };
        unset_or("sip.name", self.name.as_deref())
            && unset_or("sip.login", Some(&self.login))
            && unset_or("sip.domain", Some(&self.domain))
            && unset_or("sip.proxy", self.proxy.as_deref())
            && unset_or("sip.transport", self.transport.as_deref())
    }
}

/// How an addition that did not complete ended, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LineAddError {
    /// The addition was refused before anything was sent.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// No line of the addition is on the router: a failure raised before the first line was
    /// sent, or a change that failed and the router lists no line of that id.
    #[error("the line was not created")]
    NotCreated {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the line, and the line was removed again.
    #[error("the line was created and removed again")]
    Removed {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
    },
    /// A change failed after the router had created the line, and the removal failed too: the
    /// line stays.
    #[error("the line was created and could not be removed")]
    NotRemoved {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Why the removal failed.
        removal: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent: the line may be
        /// enabled and registering.
        may_be_enabled: bool,
    },
    /// A change failed and the router lists a line of that id that the addition did not make,
    /// or one that was changed after it was built: nothing was removed.
    #[error("a line of that id exists that this change did not make")]
    NotOurs {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent.
        may_be_enabled: bool,
    },
    /// A change failed and the router could not be read afterwards, so it is not known whether
    /// the line exists: nothing was removed.
    #[error("the router could not be read after the failure")]
    Unread {
        /// Why the change failed.
        #[source]
        source: Box<WorkflowError>,
        /// Whether the failed change was the enabling and may have been sent.
        may_be_enabled: bool,
    },
}

impl LineAddError {
    /// The message that says what the failure left on the router, taking the line's id as `name`;
    /// none for a refusal before anything was sent.
    #[inline]
    #[must_use]
    pub const fn left(&self) -> Option<MessageKey> {
        match self {
            Self::NotCreated { source: _ } => Some(keys::DOMAINS_NVOX_LINE_NOT_CREATED),
            Self::Removed { source: _ } => Some(keys::DOMAINS_NVOX_LINE_REMOVED),
            Self::NotRemoved {
                source: _,
                removal: _,
                may_be_enabled,
            } => Some(if *may_be_enabled {
                keys::DOMAINS_NVOX_LINE_NOT_REMOVED_ENABLED
            } else {
                keys::DOMAINS_NVOX_LINE_NOT_REMOVED
            }),
            Self::NotOurs {
                source: _,
                may_be_enabled,
            } => Some(if *may_be_enabled {
                keys::DOMAINS_NVOX_LINE_NOT_OURS_ENABLED
            } else {
                keys::DOMAINS_NVOX_LINE_NOT_OURS
            }),
            Self::Unread {
                source: _,
                may_be_enabled,
            } => Some(if *may_be_enabled {
                keys::DOMAINS_NVOX_LINE_UNREAD_ENABLED
            } else {
                keys::DOMAINS_NVOX_LINE_UNREAD
            }),
            Self::Domain(_) => None,
        }
    }
}

/// A change of an addition that failed, with what the compensation needs.
struct Failed<'plan> {
    /// The line the addition was asked to make.
    spec: &'plan LineSpec,
    /// The removal of the line.
    removal: CliChangeRequest,
    /// Whether the failed change was the one that enables it.
    enabling: bool,
    /// Why the change failed.
    source: WorkflowError,
}

/// Adds the line `spec` describes.
///
/// # Errors
///
/// As [`plan_whole`], as [`LineAddError::Domain`]; a build refused before it sent anything is
/// [`LineAddError::NotCreated`]; any other failure, the enabling's included, is followed by the
/// removal of the line when it still holds what the addition set, and ends as
/// [`LineAddError::NotCreated`], [`LineAddError::Removed`], [`LineAddError::NotRemoved`],
/// [`LineAddError::NotOurs`] or [`LineAddError::Unread`], saying what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
pub(super) async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &LineSpec,
) -> CoreResult<CliChangeResult, LineAddError> {
    let planned = plan::build(router, spec).await?;
    let first = line::request(&planned.build)?;
    let enable = planned.enable.as_ref().map(line::request).transpose()?;
    let removal = line::request(&planned.remove)?;
    // Nothing is sent yet: a refusal here is no line of ours.
    changes
        .prepare(Permission::Write)
        .await
        .map_err(|source| LineAddError::NotCreated {
            source: Box::new(source),
        })?;
    let built = changes.apply_cli(first).await;
    let result = match (built, enable) {
        (Ok(result), None) => return Ok(result),
        (Ok(_built), Some(enabling)) => changes
            .apply_cli(enabling)
            .await
            .map_err(|source| (source, true)),
        (Err(source), _) => {
            // The change prepares again before it sends: somebody else's change since the first
            // check is a conflict raised before a line went out.
            if raised_before_the_send(&source) {
                return Err(LineAddError::NotCreated {
                    source: Box::new(source),
                });
            }
            Err((source, false))
        }
    };
    match result {
        Ok(done) => Ok(done),
        Err((source, enabling)) => Err(Box::pin(undo::run(
            changes,
            router,
            Failed {
                spec,
                removal,
                enabling,
                source,
            },
        ))
        .await),
    }
}
