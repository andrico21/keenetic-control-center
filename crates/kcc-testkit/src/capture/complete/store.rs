//! The crawl's two files: the owner-only checkpoint (nodes, the lines still to ask with
//! their sample values, the request count) and the value-free command tree.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use std::{fs, io, path::Path};

use serde_json::{Map, Value, json};

use super::{
    CompleteError,
    walk::{Piece, hint_words},
    wire::Reply,
};

/// What the tree keeps of one answered line: structure and the router's description of each
/// child keyword. No argument value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Node {
    /// Words in the line, argument slots included.
    pub depth: usize,
    /// The router's syntax hint.
    pub hint: String,
    /// The line is executable as it stands.
    pub cr: bool,
    /// Child keywords with the router's description of each.
    pub children: BTreeMap<String, String>,
    /// How many values the next slot accepts (the values themselves are not kept).
    pub choice_n: usize,
    /// The next slot's values when there are few and every one is a word of the hint itself:
    /// vocabulary of the syntax, not a router value.
    pub choice_enum: Option<BTreeSet<String>>,
}

impl Node {
    /// Builds the node of an answered line of `depth` words.
    pub(super) fn of(depth: usize, reply: &Reply) -> Self {
        let words = hint_words(&reply.hint);
        let vocabulary = !reply.choices.is_empty()
            && reply.choices.len() <= 12
            && reply.choices.iter().all(|choice| words.contains(choice));
        Self {
            depth,
            hint: reply.hint.clone(),
            cr: reply.cr,
            children: reply.children.clone(),
            choice_n: reply.choices.len(),
            choice_enum: vocabulary.then(|| reply.choices.iter().cloned().collect()),
        }
    }

    /// The node as the tree file writes it.
    fn to_value(&self) -> Value {
        let mut node = Map::new();
        for (name, value) in [
            ("depth", json!(self.depth)),
            ("hint", json!(self.hint)),
            ("cr", json!(self.cr)),
            ("children", json!(self.children)),
            ("choice_n", json!(self.choice_n)),
        ] {
            drop(node.insert(name.to_owned(), value));
        }
        if let Some(words) = &self.choice_enum {
            drop(node.insert("choice_enum".to_owned(), json!(words)));
        }
        Value::Object(node)
    }

    /// Reads a node written by [`Node::to_value`].
    fn from_value(value: &Value) -> Option<Self> {
        let text = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
        let children = value
            .get("children")?
            .as_object()?
            .iter()
            .map(|(word, described)| Some((word.clone(), described.as_str()?.to_owned())))
            .collect::<Option<_>>()?;
        let words = |name: &str| {
            value.get(name).and_then(Value::as_array).map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
        };
        Some(Self {
            depth: usize::try_from(value.get("depth")?.as_u64()?).ok()?,
            hint: text("hint")?,
            cr: value.get("cr")?.as_bool()?,
            children,
            choice_n: usize::try_from(value.get("choice_n")?.as_u64()?).ok()?,
            choice_enum: words("choice_enum"),
        })
    }
}

/// Where a crawl stands: the answered nodes and the lines still to ask.
#[derive(Debug, Default)]
pub(super) struct State {
    /// Answered lines by key.
    pub nodes: BTreeMap<String, Node>,
    /// Lines still to ask, in breadth-first order.
    pub queue: VecDeque<Vec<Piece>>,
    /// Requests sent so far, across resumed runs.
    pub requests: usize,
}

impl State {
    /// A fresh crawl that starts at the empty line.
    pub(super) fn start() -> Self {
        Self {
            nodes: BTreeMap::new(),
            queue: VecDeque::from([Vec::new()]),
            requests: 0,
        }
    }

    /// The checkpoint document: it keeps the sample values of the queued lines, so it is
    /// owner-only.
    fn checkpoint(&self) -> Value {
        json!({
            "requests": self.requests,
            "nodes": self.nodes.iter().map(|(key, node)| (key.clone(), node.to_value())).collect::<Map<_, _>>(),
            "queue": self.queue.iter().map(|line| line.iter().map(|piece| json!([piece.word, piece.label])).collect::<Vec<_>>()).collect::<Vec<_>>(),
        })
    }

    /// Reads a checkpoint written by [`State::checkpoint`].
    fn from_checkpoint(value: &Value) -> Option<Self> {
        let nodes = value
            .get("nodes")?
            .as_object()?
            .iter()
            .map(|(key, node)| Some((key.clone(), Node::from_value(node)?)))
            .collect::<Option<_>>()?;
        let queue = value
            .get("queue")?
            .as_array()?
            .iter()
            .map(|line| {
                line.as_array()?
                    .iter()
                    .map(|piece| {
                        let pair = piece.as_array()?;
                        Some(Piece {
                            word: pair.first()?.as_str()?.to_owned(),
                            label: pair.get(1)?.as_str()?.to_owned(),
                        })
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .collect::<Option<_>>()?;
        Some(Self {
            nodes,
            queue,
            requests: usize::try_from(value.get("requests")?.as_u64()?).ok()?,
        })
    }

    /// Loads the checkpoint at `path`, or starts afresh when there is none.
    ///
    /// # Errors
    ///
    /// An unreadable file, or one that is not a checkpoint of this tool.
    pub(super) fn load(path: &Path) -> Result<Self, CompleteError> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|value| Self::from_checkpoint(&value))
                .ok_or(CompleteError::BadCheckpoint),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::start()),
            Err(error) => Err(error.into()),
        }
    }

    /// Writes the checkpoint to `path`, owner-only.
    ///
    /// # Errors
    ///
    /// A failed write.
    pub(super) fn save(&self, path: &Path) -> Result<(), CompleteError> {
        write_private(path, &self.checkpoint())
    }

    /// Writes the value-free command tree (keyword descriptions included) to `path`, owner-only: the nodes, the crawled
    /// model and firmware title, and the counts.
    ///
    /// # Errors
    ///
    /// A failed write.
    pub(super) fn write_tree(
        &self,
        path: &Path,
        model: &str,
        firmware: &str,
    ) -> Result<(), CompleteError> {
        let tree = json!({
            "meta": {
                "model": model,
                "firmware": firmware,
                "requests": self.requests,
                "nodes": self.nodes.len(),
                "note": "value-free: keyword paths, argument placeholder names, syntax hints, executable flags, the router's keyword descriptions; no argument value",
            },
            "nodes": self.nodes.iter().map(|(key, node)| (key.clone(), node.to_value())).collect::<Map<_, _>>(),
        });
        write_private(path, &tree)
    }
}

/// Writes `value` as JSON to `path` through a fresh sibling file with mode 0600, then
/// renames.
///
/// A sibling that is already there (a stale file, or a link planted at its name) is removed
/// first and the new one is created exclusively, so no earlier mode is kept and no link is
/// followed.
///
/// # Errors
///
/// A failed write or rename.
fn write_private(path: &Path, value: &Value) -> Result<(), CompleteError> {
    use io::Write as _;

    let sibling = path.with_extension("part");
    match fs::remove_file(&sibling) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut options = fs::OpenOptions::new();
    let _: &mut fs::OpenOptions = options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _: &mut fs::OpenOptions = options.mode(0o600);
    }
    let mut file = options.open(&sibling)?;
    file.write_all(&serde_json::to_vec(value).map_err(io::Error::other)?)?;
    file.flush()?;
    fs::rename(&sibling, path)?;
    Ok(())
}
