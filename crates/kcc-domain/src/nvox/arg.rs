//! One argument of an option's line: what it may hold.

/// One argument of an option's line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Arg {
    /// A whole number between `min` and `max`.
    Number {
        /// The catalog's name of the argument.
        name: &'static str,
        /// The least value.
        min: u32,
        /// The greatest value.
        max: u32,
    },
    /// One plain word of at most `max` bytes: a number, a code, a host name or an object name.
    Token {
        /// The catalog's name of the argument.
        name: &'static str,
        /// The longest value, in bytes.
        max: usize,
    },
    /// Free text of at most `max` bytes, sent as one quoted word.
    Text {
        /// The catalog's name of the argument.
        name: &'static str,
        /// The longest value, in bytes.
        max: usize,
    },
    /// A keyword of the catalog.
    Word {
        /// The catalog's name of the argument.
        name: &'static str,
    },
    /// A credential: held only in protected storage, never read back.
    Secret {
        /// The catalog's name of the argument.
        name: &'static str,
    },
    /// A fixed word the line carries between arguments.
    Literal(&'static str),
}

impl Arg {
    /// A whole number between `min` and `max`.
    pub(super) const fn num(name: &'static str, min: u32, max: u32) -> Self {
        Self::Number { name, min, max }
    }

    /// One plain word of at most `max` bytes.
    pub(super) const fn tok(name: &'static str, max: usize) -> Self {
        Self::Token { name, max }
    }

    /// Free text of at most `max` bytes.
    pub(super) const fn txt(name: &'static str, max: usize) -> Self {
        Self::Text { name, max }
    }

    /// A keyword of the catalog.
    pub(super) const fn word(name: &'static str) -> Self {
        Self::Word { name }
    }

    /// A credential.
    pub(super) const fn secret(name: &'static str) -> Self {
        Self::Secret { name }
    }

    /// The catalog's name of the argument; none for a fixed word.
    #[inline]
    #[must_use]
    pub const fn name(&self) -> Option<&'static str> {
        match self {
            Self::Number {
                name,
                min: _,
                max: _,
            }
            | Self::Token { name, max: _ }
            | Self::Text { name, max: _ }
            | Self::Word { name }
            | Self::Secret { name } => Some(name),
            Self::Literal(_) => None,
        }
    }
}
