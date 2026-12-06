//! How the fidelity check reads a JSON key: as itself or as `*`, on the raw answer and on the
//! written file, so that a key the anonymizer aliased reads alike on both sides.

use alloc::collections::BTreeSet;

use crate::anonymize::{
    is_synthetic,
    vocabulary::{Probe, Vocabulary},
};

/// Which side of the comparison a schema describes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Side {
    /// The raw answer.
    Raw,
    /// The written file.
    Written,
}

/// What the schema of one side needs besides the value.
pub(super) struct Reading<'run> {
    /// The side.
    side: Side,
    /// The run's vocabulary: a name equal to one of its words is kept.
    vocabulary: &'run Vocabulary,
    /// The learned names: the anonymizer aliases a key that is exactly one.
    names: &'run BTreeSet<&'run str>,
    /// Asks whether a key is a plain word.
    probe: Probe,
}

impl<'run> Reading<'run> {
    /// The reading of `side` of a run with `vocabulary` and the learned `names`.
    pub(super) fn new(
        side: Side,
        vocabulary: &'run Vocabulary,
        names: &'run BTreeSet<&'run str>,
    ) -> Self {
        Self {
            side,
            vocabulary,
            names,
            probe: Probe::new(),
        }
    }

    /// Whether this is the written side.
    pub(super) const fn is_written(&self) -> bool {
        matches!(self.side, Side::Written)
    }

    /// The path segment of `key`, a key of a name-keyed map when `named`.
    pub(super) fn segment<'key>(&mut self, key: &'key str, named: bool) -> &'key str {
        let shown = match (named, self.side) {
            (true, Side::Raw) => key.is_empty() || self.vocabulary.holds(key),
            (true, Side::Written) => key.is_empty() || !is_synthetic(key),
            (false, Side::Raw) => !self.names.contains(key) && self.probe.plain(key),
            (false, Side::Written) => self.probe.plain(key),
        };
        if shown { key } else { "*" }
    }
}
