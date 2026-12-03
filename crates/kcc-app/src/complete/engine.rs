//! Completing a line: following the typed words through the router's answers, the cache
//! and the rate limit, and the catalog when the router does not answer.

extern crate alloc;

use alloc::sync::Arc;

use kcc_rci::help::Prefix;

use super::{
    Completer, Completion, Level, Limits, MAX_LINE_BYTES, Refusal, Source, Target, Walk,
    memory::{Found, Key, Store},
    offline,
};
use crate::accounts::Clock;

impl Completer {
    /// A completer counting on `clock` within `limits`.
    #[inline]
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, limits: Limits) -> Self {
        Self {
            clock,
            store: Store::new(limits),
        }
    }

    /// Whether `line` may be completed at all, so a caller can refuse it before it contacts
    /// a router.
    ///
    /// # Errors
    ///
    /// Returns [`Refusal::TooLong`] for a line over [`MAX_LINE_BYTES`] and
    /// [`Refusal::Control`] for one with a control character other than a tab.
    #[inline]
    pub fn check(line: &str) -> Result<(), Refusal> {
        if line.len() > MAX_LINE_BYTES {
            return Err(Refusal::TooLong);
        }
        if line
            .chars()
            .any(|character| character.is_control() && character != '\t')
        {
            return Err(Refusal::Control);
        }
        Ok(())
    }

    /// What may follow `line` on `target`.
    ///
    /// # Errors
    ///
    /// Returns [`Refusal`] for a line that is too long or has a control character,
    /// and when the router was asked too often. A router that cannot answer is not an
    /// error: the catalog answers, and [`Completion::source`] says so.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, it only reads, and the cache is updated whole.
    #[inline]
    pub async fn complete(&self, target: Target<'_>, line: &str) -> Result<Completion, Refusal> {
        Self::check(line)?;
        let words = line.split_whitespace().collect::<Vec<_>>();
        let (typed, partial) = match words.split_last() {
            Some((last, head)) if !line.ends_with(char::is_whitespace) => (head, *last),
            _ => (words.as_slice(), ""),
        };
        match self.walk(target, typed).await? {
            Some(walk) => Ok(Completion::new(
                Source::Router,
                walk.words,
                &walk.level,
                partial,
                walk.value,
            )),
            None => Ok(offline::complete(target.catalog, typed, partial)),
        }
    }

    /// Follows `typed` through the router's answers while each word is a keyword it
    /// listed: the confirmed words, the last answer and whether a value ended the walk;
    /// `None` when the router did not answer.
    ///
    /// # Errors
    ///
    /// Returns [`Refusal::Limited`] when a level had to be asked for beyond the rate.
    // NOT cancel-safe: see `complete`.
    async fn walk(&self, target: Target<'_>, typed: &[&str]) -> Result<Option<Walk>, Refusal> {
        let mut words: Vec<String> = Vec::new();
        loop {
            let Some(level) = self.level(target, &words).await? else {
                return Ok(None);
            };
            match typed.get(words.len()) {
                Some(word) if level.command.contains_key(*word) => {
                    words.push((*word).to_owned());
                }
                Some(_) => {
                    return Ok(Some(Walk {
                        words,
                        level,
                        value: true,
                    }));
                }
                None => {
                    return Ok(Some(Walk {
                        words,
                        level,
                        value: false,
                    }));
                }
            }
        }
    }

    /// What the router lists after the confirmed `words`: kept, or asked for; `None`
    /// when it does not answer.
    ///
    /// # Errors
    ///
    /// Returns [`Refusal::Limited`] when the router was asked as often as the rate allows,
    /// and [`Refusal::TooLong`] for words that make a prefix over the bound.
    // NOT cancel-safe: see `complete`.
    async fn level(
        &self,
        target: Target<'_>,
        words: &[String],
    ) -> Result<Option<Arc<Level>>, Refusal> {
        let version = target.catalog.version().as_str();
        let key: Key = (target.router.to_owned(), version, words.join(" "));
        let now = self.clock.unix_seconds();
        match self.store.find(&key, now) {
            Found::Answer(level) => return Ok(Some(level)),
            Found::Silent => return Ok(None),
            Found::Nothing => {}
        }
        let sentence = if words.is_empty() {
            String::new()
        } else {
            format!("{} ", key.2)
        };
        let prefix = Prefix::new(&sentence).map_err(|_error| Refusal::TooLong)?;
        self.store.take_request(target.router, now)?;
        let reply = target
            .client
            .help(&[prefix])
            .await
            .ok()
            .and_then(|mut answers| answers.pop());
        let Some(answer) = reply else {
            tracing::debug!(
                router = target.router,
                "command completion: the router did not answer help, using the catalog"
            );
            self.store.silence(target.router, version, now);
            return Ok(None);
        };
        let level = Level {
            hint: answer.hint,
            command: answer.command,
        };
        Ok(Some(self.store.keep(key, level, now)))
    }
}
