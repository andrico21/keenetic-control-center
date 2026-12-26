//! Router login accounts and service tags.

use alloc::{collections::BTreeMap, vec};
use core::result::Result as CoreResult;

pub mod protection;
mod verification;

use kcc_app::{
    permissions::Permission,
    workflow::{
        ChangeSet, CliChangeRequest, CliChangeResult, CliCommand as ValidatedCli, VerificationSpec,
        WorkflowError, write_cause::WriteCause,
    },
};
use kcc_catalog::{Risk, ValidatedRequest};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use self::protection::OwnLogins;
use crate::{
    ChangeOp, DomainDescriptor, DomainError, DomainId, OperationDescriptor, Result, RouterCtx,
    cli_token::validate as validate_token, decode, descriptor, lenient, planning::validate,
};

/// One secret-free router account returned by `show rc user`.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct RouterUser {
    /// Login name.
    pub name: Option<String>,
    /// Service-access tags.
    #[serde(rename = "tag")]
    pub tags: Vec<String>,
    /// Unmodelled non-secret fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Internal response shape that consumes password hashes before constructing the public model.
#[derive(Default, Deserialize)]
#[serde(default)]
struct RawRouterUser {
    /// Login name.
    name: Option<String>,
    /// Service-access tags.
    #[serde(rename = "tag")]
    tags: Vec<String>,
    /// Password material is deliberately discarded at the read boundary.
    password: Option<Value>,
    /// Unmodelled non-secret fields.
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

/// User branch beneath the runtime configuration projection.
#[derive(Default, Deserialize)]
#[serde(default)]
struct UserProjection {
    /// Configured accounts.
    user: Vec<RawRouterUser>,
}

/// Router-user read inventory.
const READS: &[OperationDescriptor] = &[descriptor::operation(
    "list",
    "user",
    Risk::Read,
    Permission::Read,
)];

/// Router-user write inventory.
const WRITES: &[OperationDescriptor] = &[
    descriptor::operation("create", "user", Risk::Management, Permission::ManageUsers),
    descriptor::operation(
        "set_tag",
        "user tag",
        Risk::Management,
        Permission::ManageUsers,
    ),
    descriptor::operation(
        "set_password",
        "user password plain",
        Risk::Management,
        Permission::ManageUsers,
    ),
    descriptor::operation("delete", "user", Risk::Management, Permission::ManageUsers),
];

/// Router-user domain metadata.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::RouterUsers,
    read_ops: READS,
    write_ops: WRITES,
    required_components: &[],
};

/// Reads router accounts while discarding password hashes at the response boundary.
///
/// `show rc user` on 5.1.10 is an object keyed by login name, which becomes each account's
/// `name`; the list of named rows of other firmware still reads. Decode paths carry the
/// row index, never the name.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]), or when a reply or a plan
/// does not have the expected shape ([`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_users(router: &RouterCtx) -> Result<Vec<RouterUser>> {
    let response = router.client.show_rc(json!({"user":{}})).await?;
    let users = response.configuration_tree().get("user").map_or_else(
        || json!({}),
        |found| json!({"user": lenient::keyed_rows(found, "name")}),
    );
    let projection: UserProjection = decode::value(router.client.log_id(), "show rc user", &users)?;
    Ok(projection
        .user
        .into_iter()
        .map(|raw| {
            let RawRouterUser {
                name,
                tags,
                password: _,
                extra,
            } = raw;
            RouterUser { name, tags, extra }
        })
        .collect())
}

/// Plans creation of a passwordless account and its initial tags.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_create(router: &RouterCtx, name: &str, tags: &[&str]) -> Result<ChangeOp> {
    validate_token(name)?;
    let mut requests = vec![validate(router, "user", &json!({"name":name}))?];
    for tag in tags {
        validate_token(tag)?;
        requests.push(validate(router, "user tag", &json!({"tag":tag}))?);
    }
    let mut operation = change(requests);
    operation.untimed = true;
    Ok(operation)
}

/// Adds the account `name` by sending `request`, its creation with a password, and removes
/// the account again when the router refuses a part of it or its read-back fails.
///
/// Only an account that was absent right before the request is removed: a half-made
/// account may be able to sign in without a password.
///
/// # Errors
///
/// Returns the failure of the change; [`WorkflowError::AccountIncomplete`] when the router
/// was left with the new account, which then was removed or could not be.
// NOT cancel-safe: cancelled after the request is sent, a half-made account may remain.
#[inline]
pub async fn create_account(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    name: &str,
    request: CliChangeRequest,
) -> CoreResult<CliChangeResult, WorkflowError> {
    let existed = exists(router, name).await?;
    let cause = match changes.apply_cli(request).await {
        Ok(applied) => return Ok(applied),
        Err(cause) => cause,
    };
    // A failure that is not the router's answer (audit, permission) says nothing of the
    // password, and an account that was there before is not this change's to remove.
    if existed || WriteCause::of(&cause).is_none() {
        return Err(cause);
    }
    let found = exists(router, name).await;
    if matches!(found, Ok(false)) {
        return Err(cause);
    }
    let removed = remove(changes, router, name).await.is_ok();
    Err(WorkflowError::AccountIncomplete {
        name: name.to_owned(),
        removed,
        cause: Box::new(cause),
    })
}

/// Whether the router has the account `name`.
///
/// # Errors
///
/// Returns [`WorkflowError::InvalidResponse`] when the accounts cannot be read.
// NOT cancel-safe: it may sign in first; apart from that, one read.
async fn exists(router: &RouterCtx, name: &str) -> CoreResult<bool, WorkflowError> {
    let users = read_users(router)
        .await
        .map_err(|_error| WorkflowError::InvalidResponse)?;
    Ok(users.iter().any(|user| user.name.as_deref() == Some(name)))
}

/// Removes the account `name` that the failed change of this set added.
///
/// # Errors
///
/// Returns the failure of the removal or of its read-back.
// NOT cancel-safe: the removal may reach the router before the caller receives its result.
async fn remove(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    name: &str,
) -> CoreResult<(), WorkflowError> {
    // The part that applied moved the state the conflict check compares.
    changes.adopt_current_state().await?;
    let deletion = validate(router, "user", &json!({"name":name,"no":true}))
        .map_err(|_error| WorkflowError::InvalidResponse)?;
    let request =
        change_request(&change(vec![deletion])).map_err(|_error| WorkflowError::InvalidResponse)?;
    changes.apply_cli(request).await.map(drop)
}

/// Plans adding or removing one account tag; removing a tag from an account kcc signs in
/// with is refused, as is removing `cli` from `admin`.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), when the change would cut kcc off from the router
/// ([`DomainError::ProtectedAccount`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_tag(
    router: &RouterCtx,
    name: &str,
    own: &OwnLogins,
    (tag, enabled): (&str, bool),
) -> Result<ChangeOp> {
    validate_token(name)?;
    validate_token(tag)?;
    if !enabled {
        own.guard(name)?;
    }
    if name == "admin" && tag == "cli" && !enabled {
        return Err(DomainError::ProtectedAccount);
    }
    let tag_body = if enabled {
        json!({"tag":tag})
    } else {
        json!({"tag":tag,"no":true})
    };
    Ok(change(vec![
        validate(router, "user", &json!({"name":name}))?,
        validate(router, "user tag", &tag_body)?,
    ]))
}

/// Plans a plaintext password write whose printable plan retains only a redacted projection.
///
/// Its read-back requires the account's stored password in the running configuration to
/// differ from the one before the write, so setting the same password again fails
/// verification. A router that reports no account password at all, as KeeneticOS 5.2.2,
/// cannot be read back: its acceptance stands, marked unverified
/// ([`ChangeSet::password_unverified`]).
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_password(
    router: &RouterCtx,
    name: &str,
    own: &OwnLogins,
    password: SecretString,
) -> Result<ChangeOp> {
    validate_token(name)?;
    own.guard(name)?;
    let user = validate(router, "user", &json!({"name":name}))?;
    let validated_password = router
        .catalog
        .validate_secret("user password plain", "password", password)
        .map_err(|issues| DomainError::Validation { issues })?;
    Ok(ChangeOp::new(
        vec![user, validated_password],
        vec![VerificationSpec::account_password(name)],
        Risk::Management,
        Permission::ManageUsers,
        false,
    ))
}

/// Plans deletion unless kcc signs in with the account.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_delete(router: &RouterCtx, name: &str, own: &OwnLogins) -> Result<ChangeOp> {
    validate_token(name)?;
    own.guard(name)?;
    Ok(change(vec![validate(
        router,
        "user",
        &json!({"name":name,"no":true}),
    )?]))
}

/// Converts a user plan into the only workflow request permitted to execute it.
///
/// # Errors
///
/// Returns an error when the plan holds no request, a request lacks its login name or tag,
/// the password request cannot be rendered, or its read-back cannot be built
/// ([`DomainError::InvalidResponse`]), or when a rendered line does not bind to its request
/// ([`DomainError::Workflow`]).
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let first = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let name = first
        .value()
        .get("name")
        .and_then(Value::as_str)
        .ok_or(DomainError::InvalidResponse)?;
    let deleting = first.value().get("no").and_then(Value::as_bool) == Some(true);
    let mut commands = vec![ValidatedCli::new(
        if deleting {
            format!("no user {name}")
        } else {
            format!("user {name}")
        },
        first.clone(),
    )?];
    for request in operation.requests.iter().skip(1) {
        if request.path == "user password plain" {
            commands.push(
                ValidatedCli::from_template(
                    request.clone(),
                    &format!("user {name} password plain {{/password}}"),
                )
                .map_err(|_error| DomainError::InvalidResponse)?,
            );
            continue;
        }
        let tag = request
            .value()
            .get("tag")
            .and_then(Value::as_str)
            .ok_or(DomainError::InvalidResponse)?;
        let prefix = if request.value().get("no").and_then(Value::as_bool) == Some(true) {
            "no "
        } else {
            ""
        };
        commands.push(ValidatedCli::new(
            format!("{prefix}user {name} tag {tag}"),
            request.clone(),
        )?);
    }
    Ok(CliChangeRequest::new(
        commands,
        verification::specs(operation, name)?,
        operation.permission,
        json!({"operation":"router_user","login":name}),
    ))
}

/// Constructs the shared account-management operation shape.
const fn change(requests: Vec<ValidatedRequest>) -> ChangeOp {
    ChangeOp::new(
        requests,
        Vec::new(),
        Risk::Management,
        Permission::ManageUsers,
        false,
    )
}
