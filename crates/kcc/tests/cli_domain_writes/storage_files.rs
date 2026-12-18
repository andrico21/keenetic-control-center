//! The file manager commands of `kcc storage`: the paths are parsed before the router is
//! contacted, `erase` and `copy` need the destructive confirmation, and each change is read
//! back from the router's listing.

use core::error::Error;

use super::lab::Lab;

/// The file manager lines the router heard.
fn heard(lab: &Lab) -> Vec<String> {
    lab.fake
        .request_log()
        .iter()
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .filter(|line| {
            ["mkdir ", "erase ", "copy ", "access ", "no access "]
                .iter()
                .any(|word| line.starts_with(word))
        })
        .collect()
}

/// A directory is listed as JSON, made and removed again, each change exiting zero and read
/// back from the listing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_is_listed_made_and_removed() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let listing = lab.json(&["--router", "lab-1", "storage", "files", "Media0:/"])?;
    assert_eq!(
        listing.pointer("/entries/0/name"),
        Some(&serde_json::json!("docs"))
    );
    for words in [["mkdir", "Media0:/new"], ["rmdir", "Media0:/new"]] {
        let run = lab.run(&["--router", "lab-1", "storage", words[0], words[1]])?;
        assert_eq!(run.code, 0_i32, "{words:?}: {run:?}");
    }
    assert_eq!(heard(&lab), ["mkdir Media0:/new", "erase Media0:/new"]);
    lab.shutdown().await?;
    Ok(())
}

/// A path that is not safe exits 4 and the router hears no file line and is not asked for a
/// listing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostile_path_is_refused_before_the_router_is_contacted() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = lab.fake.request_count();
    for path in ["Media0:/../etc", "Media0:/a b", "Media0:/a;b", "nothing"] {
        for command in ["files", "view", "mkdir", "rmdir", "erase"] {
            let run = lab.run(&["--router", "lab-1", "storage", command, path])?;
            assert_eq!(run.code, 4_i32, "{command} {path}: {run:?}");
        }
    }
    assert_eq!(heard(&lab), Vec::<String>::new());
    assert_eq!(lab.fake.request_count(), before);
    lab.shutdown().await?;
    Ok(())
}

/// System storage is refused by `erase` and `copy` with exit 10 (policy) and no file line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn system_storage_is_refused_by_erase_and_copy() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for path in [
        "flash:/startup-config",
        "Media0:/Startup-Config.",
        "MEDIA0:/notes.txt",
    ] {
        for words in [
            vec!["storage", "erase", path],
            vec!["storage", "copy", "Media0:/notes.txt", path],
        ] {
            let mut args = vec!["--confirm-destructive", "lab-1"];
            args.extend(&words);
            let run = lab.run(&args)?;
            assert_eq!(run.code, 10_i32, "{words:?}: {run:?}");
        }
    }
    assert_eq!(heard(&lab), Vec::<String>::new());
    lab.shutdown().await?;
    Ok(())
}

/// `erase` and `copy` need the destructive confirmation; with it they run and are read back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn erase_and_copy_need_the_destructive_confirmation() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for words in [
        vec!["storage", "erase", "Media0:/notes.txt"],
        vec!["storage", "copy", "Media0:/notes.txt", "Media0:/copy.txt"],
    ] {
        let mut args = vec!["--router", "lab-1"];
        args.extend(&words);
        let refused = lab.run(&args)?;
        assert_eq!(refused.code, 10_i32, "{words:?}: {refused:?}");
    }
    assert_eq!(heard(&lab), Vec::<String>::new());
    for words in [
        vec!["storage", "copy", "Media0:/notes.txt", "Media0:/copy.txt"],
        vec!["storage", "erase", "Media0:/notes.txt"],
    ] {
        let mut args = vec!["--confirm-destructive", "lab-1"];
        args.extend(&words);
        let run = lab.run(&args)?;
        assert_eq!(run.code, 0_i32, "{words:?}: {run:?}");
    }
    assert_eq!(
        heard(&lab),
        [
            "copy Media0:/notes.txt Media0:/copy.txt",
            "erase Media0:/notes.txt"
        ]
    );
    lab.shutdown().await?;
    Ok(())
}

/// An unlisted file, a case variant and a directory are refused with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlisted_names_are_refused_with_nothing_sent() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for path in ["Media0:/NOTES.txt", "Media0:/absent.txt", "Media0:/docs"] {
        let run = lab.run(&["--confirm-destructive", "lab-1", "storage", "erase", path])?;
        assert_eq!(run.code, 4_i32, "{path}: {run:?}");
    }
    assert_eq!(heard(&lab), Vec::<String>::new());
    lab.shutdown().await?;
    Ok(())
}

/// A permission row is set (the mode without case), read and removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_row_is_set_read_and_removed() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    assert!(lab.fake.configure("user user-1"));
    let set = lab.run(&[
        "--router",
        "lab-1",
        "storage",
        "access-set",
        "Media0:/docs",
        "user-1",
        "READ/WRITE",
    ])?;
    assert_eq!(set.code, 0_i32, "{set:?}");
    let rows = lab.json(&["--router", "lab-1", "storage", "access"])?;
    assert_eq!(
        rows.pointer("/0/mode"),
        Some(&serde_json::json!("read/write"))
    );
    let removed = lab.run(&[
        "--router",
        "lab-1",
        "storage",
        "access-remove",
        "Media0:/docs",
        "user-1",
    ])?;
    assert_eq!(removed.code, 0_i32, "{removed:?}");
    assert_eq!(
        heard(&lab),
        [
            "access Media0:/docs user-1 read/write",
            "no access Media0:/docs user-1"
        ]
    );
    lab.shutdown().await?;
    Ok(())
}

/// An operator (it may write but not destroy) may make a directory and set a permission row,
/// but `erase` and `copy` are refused before the router is contacted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operator_cannot_erase_or_copy_and_the_router_is_not_contacted()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("role = \"operator\"").await?;
    for words in [
        vec!["storage", "erase", "Media0:/notes.txt"],
        vec!["storage", "copy", "Media0:/notes.txt", "Media0:/copy.txt"],
    ] {
        let mut args = vec!["--confirm-destructive", "lab-1"];
        args.extend(&words);
        let run = lab.run(&args)?;
        assert_eq!(run.code, 10_i32, "{words:?}: {run:?}");
    }
    assert_eq!(lab.fake.request_count(), 0);
    let made = lab.run(&["--router", "lab-1", "storage", "mkdir", "Media0:/new"])?;
    assert_eq!(made.code, 0_i32, "{made:?}");
    lab.shutdown().await?;
    Ok(())
}

/// The text of a file needs the destructive permission: an operator is refused with exit 10
/// before the router is contacted, and an administrator reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_files_text_needs_the_destructive_permission() -> Result<(), Box<dyn Error>> {
    let args = ["--router", "lab-1", "storage", "view", "Media0:/notes.txt"];
    let operator = Lab::spawn("role = \"operator\"").await?;
    let refused = operator.run(&args)?;
    assert_eq!(refused.code, 10_i32, "{refused:?}");
    assert_eq!(operator.fake.request_count(), 0);
    operator.shutdown().await?;
    let admin = Lab::spawn("role = \"admin\"").await?;
    let shown = admin.run(&args)?;
    assert_eq!(shown.code, 0_i32, "{shown:?}");
    admin.shutdown().await?;
    Ok(())
}
