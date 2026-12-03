//! Which nodes of the router's tree are commands the catalog lacks, and what each one's
//! synopsis and argument types are.
//!
//! A node is a command when the syntax hint it answers starts at the node's own words
//! (`rate-limit {interface}` for `ip policy rate-limit`), or when it is an executable
//! keyword line with no hint and no children. A node whose last word is a keyword
//! alternative of the nearest command above it (`slaac` under `mode (slaac | dhcp)`) is
//! that command's syntax, not another command; a node with neither is a namespace, which a
//! request prefix covers by itself.

use alloc::collections::{BTreeMap, BTreeSet};
use core::mem::take;

use super::{
    super::{Command, Grammar, ValueType},
    draft::Draft,
    hint::{self as syntax, Evidence},
    input::{Group, Token, tokens},
};

/// What selection reads: the tree, the manual commands and what they say about argument names.
#[derive(Debug)]
pub(super) struct Context<'input> {
    /// The tree's nodes grouped by keyword path.
    pub groups: &'input BTreeMap<String, Group>,
    /// The commands the manuals document.
    pub manual: &'input BTreeMap<String, Command>,
    /// Argument types the manual commands agree on.
    pub evidence: &'input Evidence,
    /// Nodes of the RCI layer: listed by the router, not commands of the grammar.
    pub rci_layer: &'input BTreeSet<String>,
}

/// A word of a hint: letters, digits, `-`, `_` and `.`, starting with a letter or digit.
fn is_word(token: &str) -> bool {
    token
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric())
        && token
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

/// The plain words a hint starts with, up to the first bracket, argument or bar.
fn leading_words(hint: &str) -> Vec<&str> {
    hint.split(' ').take_while(|token| is_word(token)).collect()
}

/// Moves a finished word into `found`.
fn flush(current: &mut String, found: &mut BTreeSet<String>) {
    if !current.is_empty() {
        let _inserted = found.insert(take(current));
    }
}

/// Every plain word of a hint outside its `{argument}` placeholders.
fn hint_words(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut current = String::new();
    let mut inside = false;
    for ch in text.chars() {
        match ch {
            '{' => {
                flush(&mut current, &mut found);
                inside = true;
            }
            '}' => inside = false,
            _ if inside => {}
            _ if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') => current.push(ch),
            _ => flush(&mut current, &mut found),
        }
    }
    flush(&mut current, &mut found);
    found
}

/// The index of the word of `words` where `hint` starts spelling the command, when its
/// leading words spell every word from there to the end.
fn hint_start(words: &[&str], hint: &str) -> Option<usize> {
    let lead = leading_words(hint);
    (0..words.len()).find(|start| {
        words
            .get(*start..)
            .is_some_and(|suffix| lead.get(..suffix.len()).is_some_and(|head| head == suffix))
    })
}

/// Adds every keyword literal of a manual synopsis.
fn keywords(grammar: &Grammar, out: &mut BTreeSet<String>) {
    match grammar {
        Grammar::Sequence(nodes) | Grammar::Alternative(nodes) => {
            for node in nodes {
                keywords(node, out);
            }
        }
        Grammar::Optional(node) | Grammar::Group(node) => keywords(node, out),
        Grammar::Keyword(word) => {
            let _inserted = out.insert(word.clone());
        }
        Grammar::Argument(_) => {}
    }
}

impl Context<'_> {
    /// The keyword literals the command at `path` spells besides its own words, when it
    /// is a manual command or a tree node with a hint.
    fn literals(&self, path: &str) -> Option<BTreeSet<String>> {
        let mut found = BTreeSet::new();
        if let Some(command) = self.manual.get(path) {
            if let Some(synopsis) = &command.synopsis {
                keywords(synopsis, &mut found);
            }
            for argument in command.arguments.values() {
                if let ValueType::Keyword(values) = argument {
                    found.extend(values.iter().cloned());
                }
            }
        } else {
            let group = self
                .groups
                .get(path)
                .filter(|group| !group.hints.is_empty())?;
            found.extend(group.hints.iter().flat_map(|hint| hint_words(hint)));
        }
        for word in path.split(' ') {
            let _removed = found.remove(word);
        }
        Some(found)
    }

    /// Whether the last of `words` is a keyword alternative of the nearest command above.
    fn covered(&self, words: &[&str]) -> bool {
        let Some((last, above)) = words.split_last() else {
            return false;
        };
        (1..=above.len())
            .rev()
            .find_map(|len| self.literals(&above.get(..len)?.join(" ")))
            .is_some_and(|found| found.contains(*last))
    }

    /// Whether the manual commands include a synopsis the context of a child can name.
    fn manual_synopsis(&self, path: &str) -> bool {
        self.manual
            .get(path)
            .is_some_and(|command| command.synopsis.is_some() && command.parse_warnings.is_empty())
    }
}

/// How many leading words of `words` belong to the command whose argument slot sits inside
/// them: the last word that a slot follows before the hint starts at `start`.
fn context_len(key: &str, start: usize) -> usize {
    let mut seen = 0_usize;
    let mut context = 0_usize;
    for token in tokens(key) {
        match token {
            Token::Word(_) => seen = seen.saturating_add(1),
            Token::Slot => {
                if (1..=start).contains(&seen) {
                    context = seen;
                }
            }
        }
    }
    context
}

/// The drafts of every router-only command, shortest paths first so a context command is
/// known before the commands inside it.
pub(super) fn drafts(ctx: &Context<'_>) -> Vec<Draft> {
    let mut ordered = ctx
        .groups
        .iter()
        .filter(|(path, _group)| {
            !ctx.manual.contains_key(path.as_str()) && !ctx.rci_layer.contains(path.as_str())
        })
        .collect::<Vec<_>>();
    ordered.sort_by(|(left, _first), (right, _second)| {
        (left.split(' ').count(), left.as_str()).cmp(&(right.split(' ').count(), right.as_str()))
    });
    let mut ready = BTreeSet::<String>::new();
    let mut found = Vec::new();
    for (path, group) in ordered {
        if let Some(draft) = draft(ctx, &ready, path, group) {
            if draft.synopsis.is_some() {
                let _inserted = ready.insert(draft.path.clone());
            }
            found.push(draft);
        }
    }
    found
}

/// How a keyword path's nodes read.
enum Verdict<'group> {
    /// A namespace or a keyword alternative of the command above.
    Skip,
    /// Variants whose hints differ: no synopsis can be trusted.
    Conflict,
    /// An executable keyword line with no hint.
    Keyword,
    /// A hint that starts at word `start`.
    Hint(&'group str, usize),
}

/// Reads a keyword path's nodes.
fn verdict<'group>(ctx: &Context<'_>, words: &[&str], group: &'group Group) -> Verdict<'group> {
    if ctx.covered(words) {
        return Verdict::Skip;
    }
    let owned = group
        .hints
        .iter()
        .filter_map(|text| Some((text.as_str(), hint_start(words, text)?)))
        .collect::<Vec<_>>();
    match owned.as_slice() {
        [] if group.hints.is_empty() && group.cr && !group.has_children => Verdict::Keyword,
        [(text, start)] => Verdict::Hint(text, *start),
        [] => Verdict::Skip,
        [_, _, ..] => Verdict::Conflict,
    }
}

/// The draft of one keyword path, or `None` for a namespace or a keyword alternative.
fn draft(ctx: &Context<'_>, ready: &BTreeSet<String>, path: &str, group: &Group) -> Option<Draft> {
    let words = path.split(' ').collect::<Vec<_>>();
    let mut result = Draft {
        path: path.to_owned(),
        executable: group.cr,
        hidden: false,
        synopsis: None,
        arguments: BTreeMap::new(),
        warnings: Vec::new(),
    };
    let (start, parsed) = match verdict(ctx, &words, group) {
        Verdict::Skip => return None,
        Verdict::Conflict => {
            result
                .warnings
                .push("router hints differ between variants".to_owned());
            return Some(result);
        }
        Verdict::Keyword => (words.len().saturating_sub(1), None),
        Verdict::Hint(text, start) => (start, Some(syntax::grammar(text))),
    };
    let key = group.keys.first().map_or("", String::as_str);
    let context = context_len(key, start);
    let spelled = words
        .get(context..start)
        .unwrap_or_default()
        .iter()
        .map(|word| Grammar::Keyword((*word).to_owned()));
    match parsed {
        Some(Ok(grammar)) => {
            result.arguments = syntax::argument_names(&grammar)
                .into_iter()
                .map(|name| {
                    let kind = ctx.evidence.type_of(&name);
                    (name, kind)
                })
                .collect();
            let nodes = match grammar {
                Grammar::Sequence(nodes) => nodes,
                other @ (Grammar::Optional(_)
                | Grammar::Group(_)
                | Grammar::Alternative(_)
                | Grammar::Argument(_)
                | Grammar::Keyword(_)) => vec![other],
            };
            result.synopsis = Some(sequence(spelled.chain(nodes).collect()));
        }
        Some(Err(problem)) => result.warnings.push(problem.warning().to_owned()),
        None => {
            let tail = words
                .get(start..)
                .unwrap_or_default()
                .iter()
                .map(|word| Grammar::Keyword((*word).to_owned()));
            result.synopsis = Some(sequence(spelled.chain(tail).collect()));
        }
    }
    let above = words.get(..context).unwrap_or_default().join(" ");
    if context > 0 && !ready.contains(&above) && !ctx.manual_synopsis(&above) {
        result.synopsis = None;
        result
            .warnings
            .push("the command above has no synopsis to enter".to_owned());
    }
    Some(result)
}

/// One node for a single grammar node, a sequence otherwise.
fn sequence(mut nodes: Vec<Grammar>) -> Grammar {
    if nodes.len() == 1
        && let Some(only) = nodes.pop()
    {
        only
    } else {
        Grammar::Sequence(nodes)
    }
}
