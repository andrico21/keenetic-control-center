//! A captured router, or the committed real-shape fixtures, replayed through the fake.
//!
//! [`Replay::load`] reads a `kcc-capture` directory through its `manifest.json`,
//! [`Replay::fixtures`] every `.json` and `.txt` file of a fixture directory by file stem,
//! and [`Replay::from_captured`] the items of a live read held in memory only.
//! [`Replay::builder`] seeds a [`FakeRouter`] in
//! [`replayed`](crate::FakeRouterBuilder::replayed) mode with every item.

mod files;
mod listed;

use alloc::collections::{BTreeMap, BTreeSet};
use core::{error::Error, fmt};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde_json::{Map, Value, json};

use self::files::{fill, merge, read_body, refusal};
use super::{Captured, Raw, Request, downloads::NOT_REQUESTED, items};
use crate::{
    FakeRouter, FakeRouterBuilder, FaultInjection,
    model::{Firmware, Model, Profile, UnsupportedProfile},
};

/// The item holding the router's whole configuration tree (`GET /rci/`).
const ROOT_ITEM: &str = "rci-root";

/// The item holding the running configuration text.
const RUNNING_CONFIG: &str = "running-config";

/// The item holding the saved configuration, in the shape the router sends it.
const STARTUP_CONFIG: &str = "startup-config";

/// The file-stem prefix of a `show rc` item or fixture.
const RC_PREFIX: &str = "show-rc-";

/// One item as read: JSON, or text.
#[derive(Clone)]
enum Body {
    /// A JSON answer.
    Json(Value),
    /// A text answer (a `.txt` file, the running configuration).
    Text(String),
}

/// Every item of one replay source, and the router's refusals.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Replay {
    /// Items by name.
    items: BTreeMap<String, Body>,
    /// The `(ident, code)` of each item the router refused with an error status.
    refused: BTreeMap<String, (String, String)>,
    /// The items the capture was told not to request.
    unrequested: BTreeSet<String>,
}

impl fmt::Debug for Replay {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replay")
            .field("items", &self.items.keys().collect::<Vec<_>>())
            .field("refused", &self.refused.keys().collect::<Vec<_>>())
            .field("unrequested", &self.unrequested)
            .finish()
    }
}

/// A replay source that cannot be read.
#[derive(Debug)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the error of a replay source reads as one name where it is used"
)]
pub enum ReplayError {
    /// A file could not be read.
    Io(io::Error),
    /// The named item or the manifest is not valid JSON.
    Json(String, serde_json::Error),
    /// The manifest lists no items.
    Manifest,
    /// The replayed profile does not exist.
    Profile(UnsupportedProfile),
}

impl fmt::Display for ReplayError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "replay source unreadable: {error}"),
            Self::Json(name, error) => write!(f, "{name} is not JSON: {error}"),
            Self::Manifest => f.write_str("manifest.json lists no items"),
            Self::Profile(error) => write!(f, "{error}"),
        }
    }
}

impl Error for ReplayError {}

impl From<io::Error> for ReplayError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl Replay {
    /// Loads every item `manifest.json` lists with a file; skipped items stay absent, a skip
    /// that records a router error status is kept as that item's refusal and a skip that
    /// records [`NOT_REQUESTED`] as an item the capture did not request.
    ///
    /// # Errors
    ///
    /// I/O errors, or a manifest or `.json` item that does not parse.
    #[inline]
    pub fn load(directory: &Path) -> Result<Self, ReplayError> {
        let text = fs::read_to_string(directory.join("manifest.json"))?;
        let manifest: Value = serde_json::from_str(&text)
            .map_err(|error| ReplayError::Json("manifest".to_owned(), error))?;
        let listed = manifest
            .get("items")
            .and_then(Value::as_array)
            .ok_or(ReplayError::Manifest)?;
        let mut replay = Self::default();
        for entry in listed {
            let Some(name) = entry.get("name").and_then(Value::as_str) else {
                continue;
            };
            if let Some(found) = entry
                .get("skipped")
                .and_then(Value::as_str)
                .and_then(refusal)
            {
                drop(replay.refused.insert(name.to_owned(), found));
            }
            if entry.get("skipped").and_then(Value::as_str) == Some(NOT_REQUESTED) {
                let _new: bool = replay.unrequested.insert(name.to_owned());
            }
            if let Some(file) = entry.get("file").and_then(Value::as_str) {
                let body = read_body(name, &directory.join(file))?;
                drop(replay.items.insert(name.to_owned(), body));
            }
        }
        Ok(replay)
    }

    /// Loads every `.json` and `.txt` file of `directory` as the item named by its stem.
    ///
    /// # Errors
    ///
    /// I/O errors, or a `.json` file that does not parse.
    #[inline]
    pub fn fixtures(directory: &Path) -> Result<Self, ReplayError> {
        let mut replay = Self::default();
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            let Some(name) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            if path
                .extension()
                .is_some_and(|extension| extension == "json" || extension == "txt")
            {
                let body = read_body(name, &path)?;
                drop(replay.items.insert(name.to_owned(), body));
            }
        }
        Ok(replay)
    }

    /// The committed real-shape fixtures of KN-1811 on 5.1.10: real key paths and kinds,
    /// synthetic values.
    ///
    /// # Errors
    ///
    /// As [`Self::fixtures`].
    #[inline]
    pub fn committed() -> Result<Self, ReplayError> {
        Self::fixtures(&committed_directory())
    }

    /// The items of a live read, held in memory only: JSON answers, text answers and the
    /// configuration text; a read the router refused with an error status is kept as that
    /// item's refusal, any other failed read stays absent.
    #[inline]
    #[must_use]
    pub fn from_captured(captured: &[Captured]) -> Self {
        let mut replay = Self::default();
        for (item, outcome) in captured {
            match outcome {
                Ok(raw) => {
                    let body = match &raw.0 {
                        Raw::Json(value) => Body::Json(value.clone()),
                        Raw::Text(text) | Raw::Config(text) => Body::Text(text.to_string()),
                    };
                    drop(replay.items.insert(item.name.clone(), body));
                }
                Err(kcc_rci::RciError::Rci {
                    ident,
                    code,
                    pointer: _,
                    message: _,
                }) => {
                    drop(
                        replay
                            .refused
                            .insert(item.name.clone(), (ident.clone(), code.clone())),
                    );
                }
                Err(_) => {}
            }
        }
        replay
    }

    /// This source with the JSON item `name` set to `value`, replacing the item of that name.
    #[inline]
    #[must_use]
    pub fn with_json(mut self, name: &str, value: Value) -> Self {
        drop(self.items.insert(name.to_owned(), Body::Json(value)));
        self
    }

    /// The names of every item this source holds.
    #[inline]
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.items.keys().map(String::as_str)
    }

    /// The `(ident, code)` the router refused the item `name` with, if it did.
    #[inline]
    #[must_use]
    pub fn refusal(&self, name: &str) -> Option<&(String, String)> {
        self.refused.get(name)
    }

    /// Whether the capture was told not to request the item `name`, as opposed to the router
    /// not having it or refusing it.
    #[inline]
    #[must_use]
    pub fn not_requested(&self, name: &str) -> bool {
        self.unrequested.contains(name)
    }

    /// The JSON item `name`, if read as JSON.
    #[inline]
    #[must_use]
    pub fn json(&self, name: &str) -> Option<&Value> {
        match self.items.get(name) {
            Some(Body::Json(value)) => Some(value),
            Some(Body::Text(_)) | None => None,
        }
    }

    /// The running configuration text, if this source has one.
    #[inline]
    #[must_use]
    pub fn running_config(&self) -> Option<&str> {
        match self.items.get(RUNNING_CONFIG) {
            Some(Body::Text(text)) => Some(text),
            Some(Body::Json(_)) | None => None,
        }
    }

    /// The saved configuration as the router sent it (CRLF endings, its header lines, its
    /// checksum over the exact bytes), if this source has it.
    #[inline]
    #[must_use]
    pub fn startup_config(&self) -> Option<&str> {
        match self.items.get(STARTUP_CONFIG) {
            Some(Body::Text(text)) => Some(text),
            Some(Body::Json(_)) | None => None,
        }
    }

    /// The `{root: ..}` tree of `rci-root` for an item named `show-rc-<root>` that this
    /// source does not hold; `None` for another name or a root `rci-root` lacks.
    #[inline]
    #[must_use]
    pub fn rooted(&self, name: &str) -> Option<Value> {
        let root = name.strip_prefix(RC_PREFIX)?;
        let tree = self.json(ROOT_ITEM)?.get(root)?;
        Some(json!({ root: tree }))
    }

    /// The configuration tree `show rc` answers from: every `show rc` item (and every
    /// `show-rc-*` fixture) merged, the nodes they lack filled from `rci-root`, and each
    /// single root the router refused replaced by its error status.
    #[inline]
    #[must_use]
    pub fn rc_tree(&self) -> Value {
        let mut rc = Value::Object(Map::new());
        for (name, body) in &self.items {
            if let (true, Body::Json(tree)) = (name.starts_with(RC_PREFIX), body) {
                merge(&mut rc, tree);
            }
        }
        if let Some(root) = self.json(ROOT_ITEM) {
            fill(&mut rc, root);
        }
        for item in items() {
            if let (Request::ShowRc([root]), Some((ident, code)), Value::Object(tree)) =
                (&item.request, self.refused.get(&item.name), &mut rc)
                && !root.contains(' ')
            {
                let status = json!({"status": [{"status": "error", "code": code,
                    "ident": ident, "message": "captured refusal"}]});
                drop(tree.insert((*root).to_owned(), status));
            }
        }
        rc
    }

    /// A KN-1811 5.1 fake that answers kcc's reads with this source's bodies only.
    ///
    /// `show` items become `show` fixtures (a text answer is served as text), the
    /// [`rc_tree`](Self::rc_tree) roots `show rc` fixtures, `running-config` the running
    /// configuration, `startup-config` the saved one, and each continued item its
    /// continued exchange. The one-shot
    /// `show-log` item answers a `show log` read with `once: true`, `show-log-stream` a
    /// read without `once`.
    ///
    /// # Errors
    ///
    /// [`ReplayError::Profile`] when the KN-1811 5.1 profile is missing.
    #[inline]
    pub fn builder(&self) -> Result<FakeRouterBuilder, ReplayError> {
        let profile = Profile::new(Model::Kn1811, Firmware::V5_1).map_err(ReplayError::Profile)?;
        let mut builder = FakeRouter::builder(profile).replayed();
        let mut faults = FaultInjection::default();
        for item in items() {
            let Some(body) = self.items.get(&item.name) else {
                continue;
            };
            match (&item.request, body) {
                (Request::Show(path), Body::Json(value)) => {
                    let below = path.strip_prefix("show/").unwrap_or(path);
                    builder = builder.show_fixture(below, value.clone());
                }
                (Request::Show(path), Body::Text(text)) => {
                    faults = faults.show_answers_text(*path, text.clone());
                }
                (Request::ShowLog, Body::Json(value)) => {
                    builder = builder.show_fixture("log", value.clone());
                }
                (Request::ShowLog, Body::Text(text)) => {
                    builder = builder.show_fixture("log", Value::String(text.clone()));
                }
                (Request::RunningConfig, Body::Text(text)) => {
                    faults = faults.config_answers_text("running-config.txt", text.clone());
                }
                (Request::StartupConfig, Body::Text(text)) => {
                    faults = faults.config_answers_text("startup-config.txt", text.clone());
                }
                (Request::Continued(path, _, _), Body::Json(Value::Array(answers))) => {
                    builder = builder.continued_fixture(*path, answers.clone());
                }
                // `show rc` items replay through the merged tree; no other item is served.
                _ => {}
            }
        }
        builder = listed::serve(builder, &self.items);
        for (root, tree) in self.rc_tree().as_object().into_iter().flatten() {
            builder = builder.rc_fixture(format!("/{root}"), tree.clone());
        }
        Ok(builder.faults(faults))
    }
}

/// The committed real-shape fixture directory of KN-1811 on 5.1.10.
#[inline]
#[must_use]
pub fn committed_directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/KN-1811/real-5.1.10")
}
