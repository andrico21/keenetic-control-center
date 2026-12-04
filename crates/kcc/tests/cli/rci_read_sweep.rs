//! Every command of the 5.1 catalog meets the class gate of `kcc rci get`.

use core::iter::repeat_with;
use std::{collections::HashSet, thread};

use kcc_catalog::Risk;
use serde_json::json;

use super::{
    rci_read_class::{catalog, class_of, get, raw_reader_env, refusals, serve},
    support::TestResult,
};

/// Processes run side by side, each against its own state directory.
const SHARDS: usize = 4;

/// A role that holds raw RCI and read is refused a GET of every command whose class is above
/// a read, and none of them reaches the router.
// NOT cancel-safe: the fixture owns the router task until explicit shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_reader_is_refused_every_command_classed_above_read() -> TestResult {
    let catalog = catalog()?;
    let commands = catalog
        .commands()
        .filter(|command| {
            class_of(&catalog, &command.path, &json!({})).is_some_and(|risk| risk > Risk::Read)
        })
        .map(|command| command.path.clone())
        .collect::<Vec<_>>();
    assert!(
        !commands.is_empty(),
        "the catalog has no command above a read"
    );
    let (address, handle) = serve().await?;
    let envs = repeat_with(|| raw_reader_env(address))
        .take(SHARDS)
        .collect::<TestResult<Vec<_>>>()?;
    let shards = thread::scope(|scope| {
        let mut workers = Vec::new();
        for (chunk, env) in commands.chunks(commands.len().div_ceil(SHARDS)).zip(&envs) {
            workers.push(scope.spawn(move || {
                chunk
                    .iter()
                    .map(|command| {
                        get(env, command, &json!({}))
                            .map(|run| (command.clone(), run.code))
                            .map_err(|error| error.to_string())
                    })
                    .collect::<Result<Vec<_>, String>>()
            }));
        }
        workers
            .into_iter()
            .map(|worker| {
                worker
                    .join()
                    .map_err(|_panic| "a worker panicked".to_owned())?
            })
            .collect::<Result<Vec<_>, String>>()
    })?;
    let exits = shards.concat();
    let unrefused = exits
        .iter()
        .filter(|(_command, code)| *code != 10_i32)
        .collect::<Vec<_>>();
    assert!(!exits.is_empty(), "the sweep ran nothing");
    assert!(
        unrefused.is_empty(),
        "{} of {} commands above a read were not refused: {:?}",
        unrefused.len(),
        exits.len(),
        unrefused.iter().take(5).collect::<Vec<_>>()
    );
    let seen = handle
        .request_log()
        .iter()
        .map(|request| request.path().to_owned())
        .collect::<HashSet<_>>();
    let sent = exits
        .iter()
        .filter(|(command, _code)| seen.contains(&format!("/rci/{}", command.replace(' ', "/"))))
        .collect::<Vec<_>>();
    assert!(sent.is_empty(), "refused commands were sent: {sent:?}");
    let audited = envs.iter().map(refusals).sum::<TestResult<usize>>()?;
    assert_eq!(audited, exits.len(), "every refusal is audited");
    handle.shutdown().await?;
    Ok(())
}
