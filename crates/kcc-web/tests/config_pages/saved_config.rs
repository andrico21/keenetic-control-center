//! The backups of the file a real router sends (CRLF endings, a checksum over the raw body).
//!
//! Uploaded and created from the router, they are kept byte for byte, and a refused upload
//! names its own cause with one WARN that holds no value.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_rci::ConfigKind;
use kcc_testkit::{
    log_capture,
    saved_config::{self, digest, real_shape, split, with_checksum},
};
use secrecy::ExposeSecret as _;

use crate::{
    PAGE,
    support::{
        outcome::TestResult,
        page::{en, text},
        web::{Fixture, ROUTER},
    },
    upload,
};

/// Todo 42: an uploaded real-shape file and a backup made from the router are both stored
/// exactly as they came, CRLF endings and checksum included.
#[tokio::test]
async fn a_real_shape_file_is_stored_and_read_back_exactly() -> TestResult {
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let file = saved_config::committed()?;
    let stored = upload(&fixture, &operator, ("real.txt", file.as_bytes())).await?;
    assert_eq!(stored.status(), StatusCode::OK, "the upload is stored");
    let created = fixture
        .post(&format!("{PAGE}/backups"), &operator, "")
        .await?;
    assert_eq!(created.status(), StatusCode::OK, "the backup is created");

    let sent = fixture
        .registry()
        .client(ROUTER)
        .await?
        .download_config(ConfigKind::Startup)
        .await?;
    let store = fixture.backup_store()?;
    let listed = store.list(ROUTER)?;
    assert_eq!(listed.len(), 2, "two backups: {listed:?}");
    for info in listed {
        let kept = store.get(ROUTER, &info.name)?;
        let expected = if info.reason.starts_with("upload") {
            file.as_bytes()
        } else {
            sent.expose_secret()
        };
        assert_eq!(
            kept.expose_secret().as_bytes(),
            expected,
            "{} keeps its exact bytes",
            info.reason
        );
        let admin = fixture.login("admin").await?;
        let download = format!("{PAGE}/backups/download?name={}&full=yes", info.name);
        assert_eq!(
            text(fixture.get(&download, &admin).await?)
                .await?
                .as_bytes(),
            expected,
            "{} downloads in full as it was stored",
            info.reason
        );
    }
    Ok(())
}

/// Todo 42: an LF file with the digest of its own bytes is stored, other files are refused.
///
/// A wrong digest, a digest of LF-normalised text, a missing final newline, bytes that are
/// not text and a file over 1 MiB are each refused, with one WARN naming the cause.
#[tokio::test]
async fn each_refused_upload_names_its_cause_and_is_logged_once() -> TestResult {
    let (captured, _guard) = log_capture::start();
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let file = saved_config::committed()?;
    let (header, body) = split(&file);
    let lf_body = body.replace("\r\n", "\n");

    let lf = format!(
        "{}{lf_body}",
        with_checksum(header, &digest(lf_body.as_bytes()))
    );
    let accepted = upload(&fixture, &operator, ("lf.txt", lf.as_bytes())).await?;
    assert_eq!(
        accepted.status(),
        StatusCode::OK,
        "an LF file with its own digest"
    );

    let normalised = with_checksum(&file, &digest(lf_body.as_bytes()));
    let short = file.trim_end_matches("\r\n").to_owned();
    let mut binary = file.clone().into_bytes();
    binary.push(0xff);
    let filler = "! filler line of a long file\n".repeat(70_000);
    let big = real_shape(
        &saved_config::header("Keenetic Ultra", "5.1.10"),
        &format!("{filler}{lf_body}"),
    );
    assert!(big.len() > 2 * 1024 * 1024, "2 MB and more");
    let (checksum, not_text, too_large) = (
        en(keys::WEB_CONFIG_UPLOAD_CHECKSUM),
        en(keys::WEB_CONFIG_UPLOAD_NOT_TEXT),
        en(keys::WEB_CONFIG_UPLOAD_TOO_LARGE),
    );
    let cases: [(&str, Vec<u8>, StatusCode, &str); 5] = [
        (
            "wrong.txt",
            with_checksum(&file, &"0".repeat(32)).into_bytes(),
            StatusCode::UNPROCESSABLE_ENTITY,
            &checksum,
        ),
        (
            "normalised.txt",
            normalised.into_bytes(),
            StatusCode::UNPROCESSABLE_ENTITY,
            &checksum,
        ),
        (
            "short.txt",
            short.into_bytes(),
            StatusCode::UNPROCESSABLE_ENTITY,
            &checksum,
        ),
        (
            "binary.txt",
            binary,
            StatusCode::UNPROCESSABLE_ENTITY,
            &not_text,
        ),
        (
            "big.txt",
            big.into_bytes(),
            StatusCode::PAYLOAD_TOO_LARGE,
            &too_large,
        ),
    ];
    for (name, bytes, status, message) in cases {
        let refused = upload(&fixture, &operator, (name, &bytes)).await?;
        assert_eq!(refused.status(), status, "{name}");
        let shown = text(refused).await?;
        assert!(shown.contains(message), "{name} says why: {shown}");
    }
    let warned: Vec<String> = captured
        .lines_at("WARN")
        .into_iter()
        .filter(|line| line.contains("configuration refused"))
        .collect();
    assert_eq!(warned.len(), 5, "one WARN per refusal: {warned:?}");
    for (line, cause) in warned.iter().zip([
        "digest_differs",
        "digest_differs",
        "digest_differs",
        "not_utf8",
        "too_large",
    ]) {
        assert!(
            line.contains(&format!("cause=\"{cause}\""))
                && line.contains("path=\"upload\"")
                && line.contains(&format!("router=\"{ROUTER}\"")),
            "{line}"
        );
    }
    let all = captured.text();
    assert!(
        !all.contains(&"0".repeat(32)) && !all.contains("dns-proxy") && !all.contains("filler"),
        "no digest and no text in the log"
    );
    assert_eq!(fixture.backups()?, 1, "only the LF file was stored");
    Ok(())
}
