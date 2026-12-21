//! What the backup suites share: a router reporting 5.2.2, a credential built at run time, the
//! backup lines the router heard and a file path.

use kcc_domain::storage::path::FilePath;
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Model, Profile},
};
use secrecy::SecretString;

use crate::support::{Fixture, TestResult};

/// A KN-1811 reporting firmware 5.2.2, the line that has the backup commands.
pub(crate) async fn on_5_2(faults: FaultInjection) -> TestResult<Fixture> {
    Fixture::spawn_builder(
        FakeRouter::builder(Profile::latest(Model::Kn1811))
            .firmware("5.2.2", "5.02.C.2.0-0")
            .faults(faults),
        None,
    )
    .await
}

/// A credential built at run time.
pub(crate) fn password() -> SecretString {
    SecretString::from(format!("bk{}z{}", 7_u16.pow(3), 11_u16.pow(2)))
}

/// Every backup line the router heard.
pub(crate) fn heard(fixture: &Fixture) -> Vec<String> {
    fixture
        .commands_sent()
        .into_iter()
        .filter(|line| line.contains("backup") || line.starts_with("copy "))
        .collect()
}

/// The path `text`.
pub(crate) fn at(text: &str) -> TestResult<FilePath> {
    Ok(FilePath::parse(text)?)
}
