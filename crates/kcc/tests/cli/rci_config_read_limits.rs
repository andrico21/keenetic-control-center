//! `kcc rci get show rc <path>`: a word with an underscore reads in the path form, and an
//! error does not echo a pasted key in full.

use kcc_app::permissions::Permission;
use serde_json::json;

use super::{
    rci_config_read::{env_for, plants, serve},
    rci_read_class::get,
    support::TestResult,
};

/// Todo 43a follow-up: a word of the configuration tree may hold an underscore: the path form
/// reads it like the nested form.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_word_with_an_underscore_reads_in_the_path_form() -> TestResult {
    let (address, handle) = serve(&plants()).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    let nested = get(
        &env,
        "show rc interface tx-queue scheduler",
        &json!({"fq_codel": {}}),
    )?;
    assert_eq!(nested.code, 0_i32, "{nested:?}");
    for command in [
        "show rc interface tx-queue scheduler fq_codel",
        "show sc interface tx-queue scheduler fq_codel",
    ] {
        let by_path = get(&env, command, &json!({}))?;
        assert_eq!(by_path.code, 0_i32, "{command}: {by_path:?}");
    }
    handle.shutdown().await?;
    Ok(())
}

/// Todo 43a follow-up: a refused body names an unknown key cut to 64 characters, so the error
/// text stays short however long the pasted key is.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_does_not_echo_a_long_key_in_full() -> TestResult {
    let (address, handle) = serve(&plants()).await?;
    let env = env_for(address, &[Permission::Read, Permission::RawRci])?;
    let key = "k".repeat(100 * 1024);
    let body = env.write("body.json", &json!({key: {}}).to_string())?;
    let data = format!("@{}", body.display());
    for command in [&["show", "rc", "ip", "http"][..], &["show", "version"][..]] {
        let mut args = vec!["rci", "get"];
        args.extend(command);
        args.extend(["--data", data.as_str()]);
        let run = env.kcc(&args)?;
        assert_eq!(
            run.code,
            4_i32,
            "{command:?}: {} bytes of stderr",
            run.stderr.len()
        );
        assert!(
            run.stderr.len() < 1024,
            "{command:?}: {} bytes of stderr",
            run.stderr.len()
        );
    }
    handle.shutdown().await?;
    Ok(())
}
