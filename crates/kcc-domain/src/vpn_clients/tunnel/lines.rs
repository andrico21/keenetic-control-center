//! The lines of the build of a connection: each validated against the catalog and bound to the
//! words the router is given.

use core::net::Ipv4Addr;

use kcc_app::workflow::CliCommand as ValidatedCli;
use kcc_catalog::ValidationIssue;
use secrecy::SecretString;
use serde_json::{Value, json};

use super::spec::TunnelSpec;
use crate::{DomainError, Result, RouterCtx, cli_token, planning::validate};

/// Refuses a command this router's catalog lacks: the lines would be refused by the router
/// after the connection was made.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] naming the command.
fn available(router: &RouterCtx, path: &str) -> Result<()> {
    if router.catalog.lacks(path) {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::UnknownPath {
                path: path.to_owned(),
            }],
        });
    }
    Ok(())
}

/// A plain line of the connection `id`: the catalog request, and the line beneath the
/// connection's context.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a command the router lacks or a value the catalog
/// refuses.
pub(super) fn plain(
    router: &RouterCtx,
    id: &str,
    path: &str,
    body: &Value,
    tail: &str,
) -> Result<ValidatedCli> {
    available(router, path)?;
    let validated = validate(router, path, body)?;
    Ok(ValidatedCli::new(
        format!("interface {id}{tail}"),
        validated,
    )?)
}

/// A secret line of the connection `id` and the words the stored credential is read back
/// under.
///
/// # Errors
///
/// As [`plain`].
fn secret(
    router: &RouterCtx,
    id: &str,
    (path, argument): (&str, &str),
    value: SecretString,
) -> Result<(ValidatedCli, String)> {
    available(router, path)?;
    let validated = router
        .catalog
        .validate_secret(path, argument, value)
        .map_err(|issues| DomainError::Validation { issues })?;
    let words = path.trim_prefix("interface ");
    let prefix = format!("interface {id} {words}");
    let command = ValidatedCli::from_template(validated, &format!("{prefix} {{/{argument}}}"))
        .map_err(|_error| DomainError::InvalidCliToken)?;
    Ok((command, prefix))
}

/// The lines of the build of `spec`, in the order they are sent, each with the prefix its
/// credential is read back under when it is one.
///
/// An imported connection is one line, the action that has the router fetch the profile: the
/// router makes the interface from it, so a refused import leaves nothing behind that a second
/// line would have named. The line holds a URL no router stores, so it has no credential
/// prefix.
///
/// # Errors
///
/// As [`plain`].
pub(super) fn lines(
    router: &RouterCtx,
    spec: &TunnelSpec,
) -> Result<Vec<(ValidatedCli, Option<String>)>> {
    let id = spec.id.as_str();
    if spec.kind.imports() {
        let path = format!("interface {} import", spec.kind.word());
        let (import, _stored) = secret(router, id, (path.as_str(), "url"), spec.peer.clone())?;
        return Ok(vec![(import, None)]);
    }
    let mut lines = vec![(
        plain(router, id, "interface", &json!({"name": id}), "")?,
        None,
    )];
    if let Some(text) = &spec.description {
        let body = json!({"description": text});
        let tail = format!(" description {}", cli_token::quoted_text(text)?);
        lines.push((
            plain(router, id, "interface description", &body, &tail)?,
            None,
        ));
    }
    if spec.kind.is_ppp() {
        let (server, stored) = secret(router, id, ("interface peer", "peer"), spec.peer.clone())?;
        lines.push((server, Some(stored)));
        if let Some(login) = &spec.login {
            let body = json!({"identity": login});
            let tail = format!(" authentication identity {}", cli_token::quoted(login)?);
            lines.push((
                plain(
                    router,
                    id,
                    "interface authentication identity",
                    &body,
                    &tail,
                )?,
                None,
            ));
        }
        if let Some(password) = &spec.password {
            let (line, prefix) = secret(
                router,
                id,
                ("interface authentication password", "password"),
                password.clone(),
            )?;
            lines.push((line, Some(prefix)));
        }
        if let Some(via) = &spec.via {
            let tail = format!(" connect via {}", cli_token::token(via)?);
            lines.push((
                plain(router, id, "interface connect", &json!({"via": via}), &tail)?,
                None,
            ));
        }
        return Ok(lines);
    }
    if let Some(source) = &spec.source {
        let body = if source.parse::<Ipv4Addr>().is_ok() {
            json!({"address": source})
        } else {
            json!({"interface": source})
        };
        let tail = format!(" tunnel source {}", cli_token::token(source)?);
        lines.push((
            plain(router, id, "interface tunnel source", &body, &tail)?,
            None,
        ));
    }
    let (far, prefix) = secret(
        router,
        id,
        ("interface tunnel destination", "destination"),
        spec.peer.clone(),
    )?;
    lines.push((far, Some(prefix)));
    if let Some(number) = spec.eoip_id {
        let tail = format!(" tunnel eoip id {number}");
        lines.push((
            plain(
                router,
                id,
                "interface tunnel eoip id",
                &json!({"id": number}),
                &tail,
            )?,
            None,
        ));
    }
    if let Some((address, mask)) = &spec.address {
        let body = json!({"address": address, "mask": mask});
        let tail = format!(" ip address {address} {mask}");
        lines.push((
            plain(router, id, "interface ip address", &body, &tail)?,
            None,
        ));
    }
    Ok(lines)
}
