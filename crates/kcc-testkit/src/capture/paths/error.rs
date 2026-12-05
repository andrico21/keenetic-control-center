//! Why a paths file was refused or a listed read stopped the run.

use core::{error::Error, fmt};

use kcc_catalog::Risk;
use kcc_rci::RciError;

use super::MAX_PATHS;

/// Why a paths file was refused or a listed read stopped the run.
///
/// A refusal names the line of the file and never its text: the file holds command words
/// only, but nothing a router answered or a person typed is echoed.
#[derive(Debug)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "callers import the error by name next to other crates' errors"
)]
pub enum PathsError {
    /// The file lists no path.
    Empty,
    /// The file lists more than [`MAX_PATHS`] paths.
    TooMany,
    /// A line is longer than the crawler's line limit or holds a character no command path has.
    UnsafeLine {
        /// The line, counted from 1.
        line: usize,
    },
    /// A line is a `no` form.
    NoForm {
        /// The line, counted from 1.
        line: usize,
    },
    /// A line repeats an earlier path.
    Duplicate {
        /// The line, counted from 1.
        line: usize,
        /// The earlier line.
        first: usize,
    },
    /// The path is a read of the catalog that a capture under the read-only protocol never
    /// sends: the whole configuration, a radio scan or an active test.
    Denied {
        /// The line, counted from 1.
        line: usize,
    },
    /// The catalog of the router's firmware and model does not know the path: a made-up or
    /// action word, a value, an instance name, a bare `show rc`.
    Unknown {
        /// The line, counted from 1.
        line: usize,
    },
    /// The catalog classes the path above a read.
    NotRead {
        /// The line, counted from 1.
        line: usize,
        /// The class the catalog gives it.
        class: Risk,
    },
    /// The item name of the path is one of the fixed list's or of an earlier path.
    NameTaken {
        /// The line, counted from 1.
        line: usize,
    },
    /// A listed read failed in a way that is not the router refusing that one read.
    Read {
        /// The item, named by the path's words.
        item: String,
        /// What failed.
        error: RciError,
    },
}

impl fmt::Display for PathsError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the paths file lists no path"),
            Self::TooMany => write!(f, "the paths file lists more than {MAX_PATHS} paths"),
            Self::UnsafeLine { line } => write!(
                f,
                "line {line} is too long or holds a character no command path has"
            ),
            Self::NoForm { line } => write!(f, "line {line} is a `no` form"),
            Self::Duplicate { line, first } => write!(f, "line {line} repeats line {first}"),
            Self::Denied { line } => write!(
                f,
                "line {line} is a read a capture never sends (the whole configuration, a radio \
                 scan or an active test)"
            ),
            Self::Unknown { line } => write!(
                f,
                "line {line} is not a path of the router's catalog (command words only: no \
                 value, no instance, no action)"
            ),
            Self::NotRead { line, class: _ } => {
                write!(f, "line {line} is classed above a read")
            }
            Self::NameTaken { line } => {
                write!(f, "line {line} gives an item name that is already taken")
            }
            Self::Read { item, error } => {
                write!(f, "the read of {item} stopped the run: {error}")
            }
        }
    }
}

impl Error for PathsError {
    #[inline]
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { item: _, error } => Some(error),
            Self::Empty
            | Self::TooMany
            | Self::UnsafeLine { line: _ }
            | Self::NoForm { line: _ }
            | Self::Duplicate { line: _, first: _ }
            | Self::Denied { line: _ }
            | Self::Unknown { line: _ }
            | Self::NotRead { line: _, class: _ }
            | Self::NameTaken { line: _ } => None,
        }
    }
}
