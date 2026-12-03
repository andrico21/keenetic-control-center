//! Reading step 1's form, for both wizards.
//!
//! The multipart fields, the 1 MiB size limit, and the source each kind reads (the
//! uploaded file, a stored backup, a router's startup configuration), checked to parse as
//! a router configuration.

use askama::Template;
use axum::{
    extract::{Multipart, Request, multipart::MultipartError},
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::Response,
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use kcc_migrate::{
    refusal::{PathKind, RefusalClass},
    source::SourceConfig,
};
use kcc_rci::{ConfigKind, RciError};
use secrecy::{ExposeSecret as _, SecretString};

use super::{
    refused::{Refused, parsed},
    services::Services,
    source::{Field, Source},
};
use crate::{authz::CurrentUser, errors, page::Shell, page_kit::context::fragment_shell};

/// What the form sent.
#[derive(Default)]
pub(crate) struct Submitted {
    /// `router`, `file` or `backup`.
    kind: String,
    /// The router select.
    router: String,
    /// The backup select, `<router>/<name>`.
    backup: String,
    /// The file's name and text, when one was chosen.
    file: Option<(String, Vec<u8>)>,
}

/// A source the form chose and read.
pub(crate) struct Chosen {
    /// Where it came from.
    source: Source,
    /// Its text.
    text: SecretString,
}

/// Answers a body over the route's limit with the size error beside the file input.
// NOT cancel-safe: it awaits the rest of the request, whose handler may change the router or local
// state, or queue an audit entry, before the future is dropped.
pub(crate) async fn limit(request: Request, next: Next) -> Response {
    let locale = request
        .extensions()
        .get::<CurrentUser>()
        .map(CurrentUser::locale);
    let response = next.run(request).await;
    match (response.status() == StatusCode::PAYLOAD_TOO_LARGE, locale) {
        (true, Some(found)) => {
            RefusalClass::TooLarge.warn(PathKind::Upload, None);
            too_large(found)
        }
        (_, _) => response,
    }
}

/// The size error, swapped into the feedback slot of the file input.
fn too_large(locale: Locale) -> Response {
    let mut response = errors::render(&Feedback {
        shell: fragment_shell(locale),
        message: tr(locale, keys::WEB_MIGRATE_SOURCE_ERROR_LARGE, None),
    });
    *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
    let headers = response.headers_mut();
    drop(headers.insert(
        "hx-retarget",
        HeaderValue::from_static("#source-file-feedback"),
    ));
    drop(headers.insert("hx-reswap", HeaderValue::from_static("innerHTML")));
    response
}

/// The size error beside the file input.
#[derive(Template)]
#[template(
    ext = "html",
    source = "<p class=\"field__error\" id=\"source-file-error\">{{ message }}</p>"
)]
struct Feedback {
    /// Locale carrier.
    shell: Shell,
    /// The message.
    message: String,
}

localized!(Feedback);

/// The fields of the form.
///
/// # Errors
///
/// Returns the message of an unreadable or too large body.
// cancel-safe: reads the request body only.
pub(crate) async fn read(mut fields: Multipart) -> Result<Submitted, MessageKey> {
    let mut found = Submitted::default();
    while let Some(field) = fields.next_field().await.map_err(|error| unread(&error))? {
        let name = field.name().map(str::to_owned);
        match name.as_deref() {
            Some("kind") => found.kind = field.text().await.map_err(|error| unread(&error))?,
            Some("router") => found.router = field.text().await.map_err(|error| unread(&error))?,
            Some("backup") => found.backup = field.text().await.map_err(|error| unread(&error))?,
            Some("file") => {
                let file_name = field.file_name().map_or_default(display_name);
                let bytes = field.bytes().await.map_err(|error| unread(&error))?;
                if !bytes.is_empty() {
                    found.file = Some((file_name, bytes.to_vec()));
                }
            }
            Some(_) | None => {}
        }
    }
    Ok(found)
}

/// The message of a multipart failure.
fn unread(error: &MultipartError) -> MessageKey {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        RefusalClass::TooLarge.warn(PathKind::Upload, None);
        keys::WEB_MIGRATE_SOURCE_ERROR_LARGE
    } else {
        keys::WEB_MIGRATE_SOURCE_ERROR_FILE
    }
}

/// A file name the browser sent, cut to safe characters for display.
fn display_name(name: &str) -> String {
    let kept = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
        .take(64)
        .collect::<String>();
    if kept.is_empty() {
        "startup-config.txt".to_owned()
    } else {
        kept
    }
}

/// The configuration `bytes` of `source`, as text and parsed.
///
/// # Errors
///
/// Returns the refusal naming the cause class (logged once at WARN) for bytes that are
/// not UTF-8, do not parse as a configuration, or whose checksum does not match.
pub(crate) fn checked(
    bytes: Vec<u8>,
    source: &Source,
) -> Result<(SecretString, SourceConfig), Refused> {
    let config = parsed(&bytes, source)?;
    let text = String::from_utf8(bytes)
        .map(SecretString::from)
        .map_err(|_error| Refused::of(RefusalClass::NotUtf8, source.path()))?;
    Ok((text, config))
}

/// The uploaded file as the source.
///
/// # Errors
///
/// Returns the file field and its message when no file came or it is no configuration.
fn from_file(file: Option<(String, Vec<u8>)>) -> Result<Chosen, (Field, Refused)> {
    let (name, bytes) =
        file.ok_or_else(|| (Field::File, keys::WEB_MIGRATE_SOURCE_ERROR_FILE.into()))?;
    let source = Source::File { name };
    let (text, _config) = checked(bytes, &source).map_err(|refused| (Field::File, refused))?;
    Ok(Chosen { source, text })
}

/// The stored backup `value` (`<router>/<name>`) as the source.
///
/// # Errors
///
/// Returns the backup field and its message for a backup the user may not use or that
/// does not parse.
// cancel-safe: reads only.
async fn from_backup(services: Services<'_>, value: &str) -> Result<Chosen, (Field, Refused)> {
    let refused = (Field::Backup, keys::WEB_MIGRATE_SOURCE_ERROR_BACKUP.into());
    let (router, name) = value.split_once('/').ok_or(refused)?;
    if !services.permits(router).await {
        return Err(refused);
    }
    let text = services
        .fleet()
        .workflow()
        .backups()
        .get(router, name)
        .map_err(|_error| refused)?;
    let source = Source::Backup {
        router: router.to_owned(),
        name: name.to_owned(),
    };
    let _config = parsed(text.expose_secret().as_bytes(), &source)
        .map_err(|message| (Field::Backup, message))?;
    Ok(Chosen { source, text })
}

/// The startup configuration of `router` as the source.
///
/// # Errors
///
/// Returns the router field and its message for a router the user may not migrate, that
/// does not answer, or whose configuration does not parse.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn from_router(services: Services<'_>, router: &str) -> Result<Chosen, (Field, Refused)> {
    if !services.permits(router).await {
        return Err((Field::Router, keys::WEB_MIGRATE_SOURCE_ERROR_ROUTER.into()));
    }
    let (text, _config) = router_config(services, router)
        .await
        .map_err(|refused| (Field::Router, refused))?;
    let source = Source::Router {
        router: router.to_owned(),
    };
    Ok(Chosen { source, text })
}

/// The startup configuration `router` saved, as text and parsed; the caller has checked
/// that the user may read it.
///
/// # Errors
///
/// Returns the refusal for a router that does not answer (logged with its error) or
/// whose configuration is too large, is not UTF-8, does not parse or fails its
/// checksum (logged once with its cause class).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn router_config(
    services: Services<'_>,
    router: &str,
) -> Result<(SecretString, SourceConfig), Refused> {
    let unread = Refused::from(keys::WEB_MIGRATE_SOURCE_ERROR_READ);
    let client = services
        .fleet()
        .registry()
        .client(router)
        .await
        .map_err(|_error| unread)?;
    let bytes = client
        .download_config(ConfigKind::Startup)
        .await
        .map_err(|error| {
            if matches!(error, RciError::BodyTooLarge) {
                RefusalClass::TooLarge.warn(PathKind::Router, Some(router));
                Refused::of(RefusalClass::TooLarge, PathKind::Router)
            } else {
                tracing::warn!(%error, router, "migration source: startup configuration not read");
                unread
            }
        })?;
    let source = Source::Router {
        router: router.to_owned(),
    };
    checked(bytes.expose_secret().to_vec(), &source)
}

impl Chosen {
    /// Where the source came from and its text.
    pub(crate) fn into_parts(self) -> (Source, SecretString) {
        (self.source, self.text)
    }
}

/// The kind `form` chose and the source it read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn choose(
    services: Services<'_>,
    form: Submitted,
) -> (&'static str, Result<Chosen, (Field, Refused)>) {
    match form.kind.as_str() {
        "file" => ("file", from_file(form.file)),
        "backup" => ("backup", from_backup(services, &form.backup).await),
        "router" => ("router", from_router(services, &form.router).await),
        _ => (
            "router",
            Err((Field::Kind, keys::WEB_MIGRATE_SOURCE_ERROR_KIND.into())),
        ),
    }
}
