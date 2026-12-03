//! The router's command completion read (`help`) over the fake router: one request per call,
//! never a command, bounded, and answered from every profile's own tree (todo 41).

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::tests_outside_test_module,
    reason = "this integration-test crate contains only tests"
)]

use core::{error::Error, iter::repeat_with, net::SocketAddr, str::FromStr as _};

use kcc_rci::{
    RciError, RouterUrl,
    auth::Credentials,
    engine::{RciClient, RciClientOptions},
    help::{MAX_PREFIX_BYTES, MAX_PREFIXES, Prefix},
    outbound::OutboundPolicy,
};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle,
    model::{Model, Profile},
};
use secrecy::SecretString;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

async fn serve(
    faults: FaultInjection,
) -> Result<(SocketAddr, Handle), Box<dyn Error + Send + Sync>> {
    Ok(FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?
        .serve(([127, 0, 0, 1], 0).into())
        .await?)
}

async fn client(address: SocketAddr) -> Result<RciClient, RciError> {
    let router =
        RouterUrl::from_str(&format!("http://{address}")).map_err(|_error| RciError::Validation)?;
    let credentials = Credentials::new(
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
    );
    let options =
        RciClientOptions::default().with_outbound(OutboundPolicy::default().with_loopback(true));
    RciClient::connect_with(router, credentials, options).await
}

fn prefix(text: &str) -> Result<Prefix, Box<dyn Error + Send + Sync>> {
    Ok(Prefix::new(text)?)
}

/// A batch of prefixes is one request, runs no command and is answered from the tree.
#[tokio::test]
async fn help_is_one_request_and_never_a_command() -> TestResult {
    let (address, handle) = serve(FaultInjection::default()).await?;
    let client = client(address).await?;
    let answers = client
        .help(&[prefix("show")?, prefix("show ")?, prefix("show i")?])
        .await?;
    assert_eq!(answers.len(), 3, "one answer per prefix");
    let helps = handle
        .request_log()
        .iter()
        .filter(|record| record.help_prefixes().next().is_some())
        .map(|record| {
            record
                .help_prefixes()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        helps,
        [["show", "show ", "show i"]],
        "one request carries all three prefixes"
    );
    assert!(
        handle
            .request_log()
            .iter()
            .all(|record| record.commands().next().is_none()),
        "no parser line was executed"
    );
    let next = answers.get(1).ok_or("the answer of `show `")?;
    assert!(next.command.contains_key("version"), "{:?}", next.command);
    assert!(
        next.command
            .values()
            .all(|description| !description.is_empty()),
        "every keyword has its description"
    );
    let partial = answers.get(2).ok_or("the answer of `show i`")?;
    assert!(
        !partial.command.is_empty() && partial.command.keys().all(|word| word.starts_with('i')),
        "only the words starting with the typed letter: {:?}",
        partial.command
    );
    handle.shutdown().await?;
    Ok(())
}

/// A prefix that no command starts with is answered with an empty dictionary, not an error.
#[tokio::test]
async fn an_unknown_prefix_answers_an_empty_dictionary() -> TestResult {
    let (address, handle) = serve(FaultInjection::default()).await?;
    let answers = client(address)
        .await?
        .help(&[prefix("nosuchword ")?])
        .await?;
    assert_eq!(
        answers.first().map(|answer| answer.command.len()),
        Some(0),
        "an unknown prefix lists nothing"
    );
    handle.shutdown().await?;
    Ok(())
}

/// A router that has no `help` command answers an error status, which is a typed error.
#[tokio::test]
async fn a_router_without_help_is_a_typed_error() -> TestResult {
    let (address, handle) = serve(FaultInjection::default().help_unknown()).await?;
    let result = client(address).await?.help(&[prefix("show ")?]).await;
    assert!(
        matches!(
            result,
            Err(RciError::Rci {
                pointer: _,
                code: _,
                ident: _,
                message: _
            })
        ),
        "{result:?}"
    );
    handle.shutdown().await?;
    Ok(())
}

/// The prefix is bounded in length and holds no control character; the batch is bounded
/// in count and a refused call sends nothing.
#[tokio::test]
async fn prefix_and_batch_are_bounded() -> TestResult {
    assert!(
        Prefix::new("").is_ok(),
        "the empty prefix lists the top level"
    );
    assert!(
        Prefix::new(&"a".repeat(MAX_PREFIX_BYTES)).is_ok(),
        "the longest prefix is accepted"
    );
    assert!(
        Prefix::new(&"a".repeat(MAX_PREFIX_BYTES + 1)).is_err(),
        "one byte more is refused"
    );
    for text in [
        "show\n",
        "show\tinterface",
        "show\0",
        "show\u{7f}",
        "sh\u{1b}[0mow",
    ] {
        assert!(Prefix::new(text).is_err(), "{text:?}");
    }
    let (address, handle) = serve(FaultInjection::default()).await?;
    let client = client(address).await?;
    let none: [Prefix; 0] = [];
    assert!(
        matches!(client.help(&none).await, Err(RciError::Validation)),
        "no prefix is refused without a request"
    );
    let many = repeat_with(|| prefix("show "))
        .take(MAX_PREFIXES + 1)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        matches!(client.help(&many).await, Err(RciError::Validation)),
        "too many prefixes are refused without a request"
    );
    assert!(
        handle
            .request_log()
            .iter()
            .all(|record| record.help_prefixes().next().is_none()),
        "a refused call sends no request"
    );
    handle.shutdown().await?;
    Ok(())
}

/// Every simulated model on every firmware line it supports answers `help` from its own
/// command tree, and the keyword list of a line the catalog knows (`show `) is not empty.
#[tokio::test]
async fn every_profile_answers_help_from_its_tree() -> TestResult {
    for model in Model::ALL {
        for firmware in model.firmware_lines() {
            let profile = Profile::new(model, *firmware)?;
            let (address, handle) = FakeRouter::builder(profile)
                .build()?
                .serve(([127, 0, 0, 1], 0).into())
                .await?;
            let answers = client(address).await?.help(&[prefix("show ")?]).await?;
            let keywords = answers.first().map_or(0, |answer| answer.command.len());
            assert!(
                keywords > 5,
                "{model} {}: {keywords} keywords",
                firmware.line()
            );
            handle.shutdown().await?;
        }
    }
    Ok(())
}
