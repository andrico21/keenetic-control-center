//! Log masking: the writer every kcc log line passes through.
//!
//! [`LogWriter`] wraps the destination of a `tracing` formatter and hides the secrets of each
//! record it writes (see [`mask_record`]) unless the operator revealed them. The masking is by
//! name and by the configuration registry, as [`crate::mask`] does for a router answer: a
//! member whose name [`is_secret_name`](crate::mask::is_secret_name) knows, an `ns3` payload,
//! a configuration line with a registered secret, and every member typed into an MCP request's
//! `arguments` except [`SHOWN_ARGUMENTS`].

use alloc::borrow::Cow;
use std::io;

use crate::log_scan;

/// The members of an MCP request's `arguments` that stay readable in a log line.
///
/// They are the router the call names and the operation it asks for. Any other member that is
/// not a number or a flag is hidden, so a typed command line, query or body never reaches a
/// log.
pub const SHOWN_ARGUMENTS: [&str; 2] = ["host", "op"];

/// `record`, the text of one log event, with every secret value in it replaced by
/// `<redacted>`.
///
/// Nothing is parsed with a pattern compiled at run time: one pass over the text finds the
/// member names, so a record without a secret is returned as it is, without a copy.
#[must_use]
#[inline]
pub fn mask_record(record: &str) -> Cow<'_, str> {
    log_scan::mask(record)
}

/// A writer that hides the secrets of what it writes, unless it was told to reveal them.
///
/// Each call of [`write`](io::Write::write) is one record. A `tracing` formatter writes each
/// event as one record, in one call, so a secret never straddles two. A record that is not
/// valid UTF-8 is written with the replacement character for the bad bytes.
#[derive(Debug)]
#[non_exhaustive]
pub struct LogWriter<W> {
    /// Where the masked records go.
    inner: W,
    /// Whether records are written as they are.
    reveal: bool,
}

impl<W: io::Write> LogWriter<W> {
    /// A writer to `inner` that masks every record, or writes it as it is when `reveal`.
    #[must_use]
    #[inline]
    pub const fn new(inner: W, reveal: bool) -> Self {
        Self { inner, reveal }
    }
}

impl<W: io::Write> io::Write for LogWriter<W> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.reveal {
            return self.inner.write(buf);
        }
        let record = String::from_utf8_lossy(buf);
        self.inner.write_all(mask_record(&record).as_bytes())?;
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
#[path = "log_mask_hostile_tests.rs"]
mod hostile_tests;
#[cfg(test)]
#[path = "log_mask_members_tests.rs"]
mod members_tests;
#[cfg(test)]
#[path = "log_mask_tests.rs"]
mod tests;
