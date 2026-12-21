//! The simulated file system of `ls`, `more`, `mkdir`, `erase` and `copy` (every shape
//! assumed: marked in BEHAVIOUR.md).
//!
//! Paths read `<volume>:/<name>/<name>`. A listing answers `{"entry":[{"name","type",
//! "size"}]}` with `type` `file` or `directory`; `more` answers `{"text":"..."}`; a refused
//! command answers an error status. The router's `erase` removes a file, or an empty directory.

use alloc::collections::BTreeMap;

use serde_json::{Value, json};

use crate::tree;

/// The router's source of the configuration backup image.
const BACKUP_IMAGE: &str = "flash:/backup";

/// One node of the simulated file system.
#[derive(Clone, Debug)]
enum Node {
    /// A directory.
    Directory,
    /// A file with its text.
    File(String),
}

/// The simulated file system, keyed by the full path (`Media0:/docs/readme.txt`); a volume
/// root is `Media0:`.
#[derive(Debug)]
pub(super) struct Files {
    /// Every node by path.
    nodes: BTreeMap<String, Node>,
}

impl Default for Files {
    fn default() -> Self {
        let nodes = [
            ("Media0:", Node::Directory),
            ("Media0:/docs", Node::Directory),
            ("Media0:/docs/readme.txt", Node::File("hello\n".to_owned())),
            ("Media0:/notes.txt", Node::File("notes\n".to_owned())),
        ]
        .into_iter()
        .map(|(path, node)| (path.to_owned(), node))
        .collect();
        Self { nodes }
    }
}

/// `path` without a trailing slash (`Media0:/` is the volume root `Media0:`).
fn canonical(path: &str) -> &str {
    path.trim_end_matches('/')
}

/// The directory that holds `path`, none for a volume root.
fn parent(path: &str) -> Option<&str> {
    canonical(path).rsplit_once('/').map(|(head, _name)| head)
}

impl Files {
    /// The listing of the directory `directory`, or an error status.
    pub(super) fn list(&self, at: &str) -> Value {
        let directory = canonical(at);
        if !matches!(self.nodes.get(directory), Some(Node::Directory)) {
            return tree::status("error", "no such directory.");
        }
        let entries = self
            .nodes
            .iter()
            .filter(|(path, _node)| parent(path) == Some(directory))
            .map(|(path, node)| {
                let name = path
                    .rsplit_once('/')
                    .map_or(path.as_str(), |(_, name)| name);
                match node {
                    Node::Directory => json!({"name": name, "type": "directory"}),
                    Node::File(text) => json!({"name": name, "type": "file", "size": text.len()}),
                }
            })
            .collect::<Vec<_>>();
        if entries.is_empty() {
            json!({})
        } else {
            json!({"entry": entries})
        }
    }

    /// The text of the file `file`, or an error status.
    pub(super) fn view(&self, file: &str) -> Value {
        match self.nodes.get(canonical(file)) {
            Some(Node::File(text)) => json!({"text": text}),
            Some(Node::Directory) | None => tree::status("error", "no such file."),
        }
    }

    /// The text of the file `file`, none when it is not a file.
    pub(super) fn text(&self, file: &str) -> Option<String> {
        match self.nodes.get(canonical(file)) {
            Some(Node::File(text)) => Some(text.clone()),
            Some(Node::Directory) | None => None,
        }
    }

    /// Whether `path` is a file or a directory of the simulated file system.
    pub(super) fn holds(&self, path: &str) -> bool {
        self.nodes.contains_key(canonical(path))
    }

    /// Plants the file `path` with `text`, with its directory (a test seam).
    pub(super) fn plant(&mut self, path: &str, text: &str) {
        let mut at = String::new();
        for (index, segment) in canonical(path).split('/').enumerate() {
            if index > 0 {
                at.push('/');
            }
            at.push_str(segment);
            if !self.nodes.contains_key(&at) {
                drop(self.nodes.insert(at.clone(), Node::Directory));
            }
        }
        drop(
            self.nodes
                .insert(canonical(path).to_owned(), Node::File(text.to_owned())),
        );
    }

    /// Applies `mkdir`, `erase` or `copy` as `words`; none for another command.
    pub(super) fn apply(&mut self, words: &[&str]) -> Option<Value> {
        match words {
            ["mkdir", directory] => Some(self.mkdir(canonical(directory))),
            ["erase", file] => Some(self.erase(canonical(file))),
            ["copy", BACKUP_IMAGE, destination] => Some(self.copy_backup(canonical(destination))),
            ["copy", source, destination] => {
                Some(self.copy(canonical(source), canonical(destination)))
            }
            _ => None,
        }
    }

    /// Creates the directory `directory` below an existing one.
    fn mkdir(&mut self, directory: &str) -> Value {
        let Some(above) = parent(directory) else {
            return tree::status("error", "cannot create a volume.");
        };
        if !matches!(self.nodes.get(above), Some(Node::Directory)) {
            return tree::status("error", "no such directory.");
        }
        if self.nodes.contains_key(directory) {
            return tree::status("error", "already exists.");
        }
        drop(self.nodes.insert(directory.to_owned(), Node::Directory));
        tree::status("message", "directory created.")
    }

    /// Removes the file `path`, or the empty directory `path`.
    fn erase(&mut self, path: &str) -> Value {
        let busy = self.nodes.keys().any(|other| parent(other) == Some(path));
        match self.nodes.get(path) {
            None => tree::status("error", "no such file."),
            Some(Node::Directory) if busy || parent(path).is_none() => {
                tree::status("error", "directory is not empty.")
            }
            Some(Node::Directory | Node::File(_)) => {
                drop(self.nodes.remove(path));
                tree::status("message", "erased.")
            }
        }
    }

    /// Writes the backup image to `destination`, a new name in an existing directory.
    fn copy_backup(&mut self, destination: &str) -> Value {
        let held = parent(destination).and_then(|above| self.nodes.get(above));
        if !matches!(held, Some(Node::Directory)) || self.nodes.contains_key(destination) {
            return tree::status("error", "cannot copy there.");
        }
        drop(self.nodes.insert(
            destination.to_owned(),
            Node::File("synthetic backup image".to_owned()),
        ));
        tree::status("message", "backup image created.")
    }

    /// Copies the file `source` to `destination`, replacing a file there.
    fn copy(&mut self, source: &str, destination: &str) -> Value {
        let Some(Node::File(text)) = self.nodes.get(source).cloned() else {
            return tree::status("error", "no such file.");
        };
        let held = parent(destination).and_then(|above| self.nodes.get(above));
        if !matches!(held, Some(Node::Directory))
            || matches!(self.nodes.get(destination), Some(Node::Directory))
        {
            return tree::status("error", "cannot copy there.");
        }
        drop(self.nodes.insert(destination.to_owned(), Node::File(text)));
        tree::status("message", "copied.")
    }
}
