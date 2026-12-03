//! `kcc preset capture` reads the file a real router sends (CRLF endings, a checksum).
//!
//! It takes the file from a path, a stored backup and a router, and refuses a file whose
//! digest differs naming that cause.

use core::error::Error;

use kcc_app::{backups::BackupStore, persist::StateStore, secrets::MasterKey};
use kcc_testkit::{
    model::Profile,
    saved_config::{committed, with_checksum},
};
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::Value;

use super::{
    fixture::Pair,
    spawning,
    support::{Run, TestResult, finish},
};

/// Runs `kcc preset capture --from <from> --groups dns-secure --name <name>`.
fn capture(pair: &Pair, from: &str, name: &str) -> Result<Run, Box<dyn Error>> {
    pair.env.kcc(&[
        "preset",
        "capture",
        "--from",
        from,
        "--groups",
        "dns-secure",
        "--name",
        name,
    ])
}

/// Todo 42: the file a real router sends is captured from a file, a stored backup and the
/// router itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_shape_file_is_captured_from_a_file_a_backup_and_a_router() -> TestResult {
    let pair = Pair::start(Profile::default()).await?;
    let file = committed()?;
    let path = pair.env.write("saved.txt", &file)?;
    let from_file = capture(&pair, &format!("file:{}", path.display()), "from-file")?;
    assert_eq!(from_file.code, 0_i32, "{from_file:?}");

    let store = BackupStore::new(
        StateStore::open(&pair.env.state_dir())?,
        MasterKey::from_bytes([17_u8; 32]),
    );
    let info = store.create("fake-a", "real-shape", &SecretString::from(file))?;
    let from_backup = capture(
        &pair,
        &format!("backup:fake-a/{}", info.name),
        "from-backup",
    )?;
    assert_eq!(from_backup.code, 0_i32, "{from_backup:?}");

    let from_router = capture(&pair, "fake-a", "from-router")?;
    assert_eq!(from_router.code, 0_i32, "{from_router:?}");
    pair.stop().await
}

/// Todo 42: a file whose digest differs is refused with exit 4 and the cause in plain
/// words, and with `RUST_LOG` set it leaves one WARN with the cause class and no digest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_with_another_digest_is_refused_naming_the_cause() -> TestResult {
    let pair = Pair::start(Profile::default()).await?;
    let wrong = with_checksum(&committed()?, &"0".repeat(32));
    let path = pair.env.write("wrong.txt", &wrong)?;
    let from = format!("file:{}", path.display());
    let config = pair.env.path("kcc.toml");
    let mut command = pair.env.command(&[
        "--config",
        config.to_str().ok_or("non-UTF-8 path")?,
        "preset",
        "capture",
        "--from",
        &from,
        "--groups",
        "dns-secure",
        "--name",
        "refused",
    ]);
    let _: &mut _ = command.env("RUST_LOG", "kcc_migrate=warn");
    let run = finish(spawning::spawn(&mut command)?)?;

    assert_eq!(run.code, 4_i32, "{run:?}");
    assert!(
        run.stderr.contains("checksum does not match its text"),
        "the cause in plain words: {}",
        run.stderr
    );
    let warned: Vec<&str> = run
        .stderr
        .lines()
        .filter(|line| line.contains("configuration refused"))
        .collect();
    assert_eq!(warned.len(), 1_usize, "one WARN: {}", run.stderr);
    assert!(
        warned.iter().all(|line| line.contains("digest_differs")
            && line.contains("upload")
            && !line.contains(&"0".repeat(32))),
        "{warned:?}"
    );
    pair.stop().await
}

/// Todo 42: a backup made by `kcc backup create` keeps the saved file the router sent byte
/// for byte (CRLF endings, its checksum header).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_made_by_the_cli_keeps_the_saved_file_exactly() -> TestResult {
    let pair = Pair::start(Profile::default()).await?;
    let created = pair
        .env
        .kcc(&["--router", "fake-a", "--json", "backup", "create"])?;
    assert_eq!(created.code, 0_i32, "{created:?}");
    let name = serde_json::from_str::<Value>(&created.stdout)?
        .get("name")
        .and_then(Value::as_str)
        .ok_or("no backup name")?
        .to_owned();
    let sent = pair.source.startup_config_text();
    assert!(sent.contains("\r\n"), "the router sends CRLF endings");
    let store = BackupStore::new(
        StateStore::open(&pair.env.state_dir())?,
        MasterKey::from_bytes([17_u8; 32]),
    );
    assert_eq!(store.get("fake-a", &name)?.expose_secret(), &sent);
    pair.stop().await
}
