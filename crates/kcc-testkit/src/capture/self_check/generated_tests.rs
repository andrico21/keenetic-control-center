//! Generated strings through the real anonymizer and the real self-check.
//!
//! Strings built from the pieces of URLs, templates, keys, markers, secret shapes and, for
//! half of the cases, the names a run learned, are written as a member value, an object key
//! or a line of text. Whatever the anonymizer writes is accepted by the self-check, and
//! anonymizing what it wrote changes nothing. A failure names the case and its recipe,
//! never a value.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, iter};
use std::thread;

use serde_json::{Value, json};

use self::pieces::{Planted, next, pieces};
use super::agreement_tests::accepted;
use crate::anonymize::{Anonymizer, Identifier};

mod hostile;
mod pieces;

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// Generated strings.
const CASES: u32 = 50_000;

/// Most pieces of a generated string.
const MAX_PIECES: u64 = 16;

/// Written strings per kind that go to the self-check together.
const BATCH: usize = 2_000;

/// The seed of the generator, so a failing case reproduces.
const SEED: u64 = 0x6b63_635f_6361_7036;

/// How a generated string is written.
#[derive(Clone, Copy)]
enum Form {
    /// As the string member of an object.
    Member,
    /// As an object key.
    Key,
    /// Inside a line of text.
    Line,
}

/// One written string: the case, the pieces it was made of and what the anonymizer wrote.
///
/// A key is checked with the member `0`: a key spelled like a credential holds a secret,
/// which the anonymizer writes as `0`.
type Written = (u32, Vec<usize>, String);

/// A case that the self-check refuses: its number and its pieces.
type Culprit = (u32, Vec<usize>);

/// One anonymizer and what it wrote so far.
struct Run {
    /// The anonymizer.
    anonymizer: Anonymizer,
    /// The strings written as members.
    members: Vec<Written>,
    /// The strings written as keys.
    keys: Vec<Written>,
    /// The strings written as lines.
    lines: Vec<Written>,
}

impl Run {
    /// A run with `anonymizer` and nothing written.
    const fn new(anonymizer: Anonymizer) -> Self {
        Self {
            anonymizer,
            members: Vec::new(),
            keys: Vec::new(),
            lines: Vec::new(),
        }
    }

    /// Anonymizes `input` in `form`.
    fn write(&mut self, form: Form, input: &str) -> Result<String, Box<dyn Error>> {
        match form {
            Form::Member => {
                let written = self.anonymizer.json(&json!({"note": input}))?;
                written
                    .get("note")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| "a member is no string".into())
            }
            Form::Key => {
                let written = self.anonymizer.json(&json!({ input: 1_u8 }))?;
                written
                    .as_object()
                    .and_then(|object| object.keys().next().cloned())
                    .ok_or_else(|| "a key is missing".into())
            }
            Form::Line => Ok(self.anonymizer.text(input)?),
        }
    }

    /// Anonymizes `input` twice in `form`, keeps what was written first and checks that the
    /// second pass changed nothing.
    ///
    /// # Panics
    ///
    /// Panics when the second pass changes what was written.
    fn record(&mut self, form: Form, case: u32, recipe: &[usize], input: &str) -> TestResult {
        let text = match form {
            Form::Line => format!("log: {input} end"),
            Form::Member | Form::Key => input.to_owned(),
        };
        let once = self.write(form, &text)?;
        let twice = self.write(form, &once)?;
        assert!(
            once == twice,
            "case {case}, pieces {recipe:?}: a second pass changed what was written"
        );
        let list = match form {
            Form::Member => &mut self.members,
            Form::Key => &mut self.keys,
            Form::Line => &mut self.lines,
        };
        list.push((case, recipe.to_vec(), once));
        Ok(())
    }

    /// The first case among `written` that the self-check refuses, as the file `form` of its
    /// own, with the run's `identifiers`.
    fn refused(
        form: Form,
        written: &[Written],
        identifiers: &[Identifier],
    ) -> Result<Option<Culprit>, Box<dyn Error>> {
        for (case, recipe, text) in written {
            let (json, lines) = match form {
                Form::Member => (json!([{"note": text}]), String::new()),
                Form::Key => (json!([{ text.as_str(): 0_u8 }]), String::new()),
                Form::Line => (json!([]), text.clone()),
            };
            let known = if matches!(form, Form::Key) {
                &[]
            } else {
                identifiers
            };
            if !accepted(&json, &lines, known)? {
                return Ok(Some((*case, recipe.clone())));
            }
        }
        Ok(None)
    }

    /// Hands what was written to the self-check, as one capture per kind, and empties the
    /// lists. A refusal names the first case of the list the self-check refuses.
    fn flush(&mut self) -> TestResult {
        let identifiers = self.anonymizer.identifiers();
        let members: Vec<Value> = self
            .members
            .iter()
            .map(|(_, _, text)| json!({"note": text}))
            .collect();
        let lines: Vec<&str> = self
            .lines
            .iter()
            .map(|(_, _, text)| text.as_str())
            .collect();
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|(_, _, text)| json!({ text.as_str(): 0_u8 }))
            .collect();
        let together = accepted(&Value::Array(members), &lines.join("\n"), &identifiers)?;
        let keyed = accepted(&Value::Array(keys), "", &[])?;
        if !together || !keyed {
            for (form, written) in [
                (Form::Member, &self.members),
                (Form::Line, &self.lines),
                (Form::Key, &self.keys),
            ] {
                if let Some((case, recipe)) = Self::refused(form, written, &identifiers)? {
                    return Err(format!(
                        "case {case}, pieces {recipe:?}: the anonymizer wrote what the self-check refuses"
                    )
                    .into());
                }
            }
            return Err("the self-check refused a batch no single case explains".into());
        }
        self.members.clear();
        self.keys.clear();
        self.lines.clear();
        Ok(())
    }
}

/// One generated string: the case, the pieces it was made of and the text.
struct Case {
    /// The number of the case.
    number: u32,
    /// The indices of its pieces.
    recipe: Vec<usize>,
    /// The text.
    input: String,
}

/// The generated cases, from the fixed seed.
fn generate(pieces: &[String], total: u32) -> Result<Vec<Case>, Box<dyn Error>> {
    let count = u64::try_from(pieces.len())?;
    let mut state = SEED;
    let mut cases = Vec::new();
    for number in 0..total {
        let length = 1_u64.saturating_add(next(&mut state).rem_euclid(MAX_PIECES));
        let recipe: Vec<usize> = iter::repeat_with(|| {
            usize::try_from(next(&mut state).rem_euclid(count)).unwrap_or_default()
        })
        .take(usize::try_from(length)?)
        .collect();
        let input = recipe
            .iter()
            .filter_map(|index| pieces.get(*index).map(String::as_str))
            .collect();
        cases.push(Case {
            number,
            recipe,
            input,
        });
    }
    Ok(cases)
}

/// Writes `cases` with `run`, each in the form its number gives, and hands what it wrote to
/// the self-check.
fn drive(mut run: Run, cases: &[&Case]) -> Result<(), String> {
    for case in cases {
        let form = match case.number.div_euclid(2).rem_euclid(3) {
            0 => Form::Member,
            1 => Form::Key,
            _ => Form::Line,
        };
        run.record(form, case.number, &case.recipe, &case.input)
            .map_err(|error| error.to_string())?;
        if run.members.len() >= BATCH || run.keys.len() >= BATCH || run.lines.len() >= BATCH {
            run.flush().map_err(|error| error.to_string())?;
        }
    }
    run.flush().map_err(|error| error.to_string())
}

/// Generated strings are accepted by the self-check and settle.
///
/// With and without learned names, they are written as a member value, an object key and a
/// line of text; the self-check accepts what the anonymizer wrote, and anonymizing that again
/// changes nothing.
///
/// # Panics
///
/// Panics when a second pass changes what was written.
#[test]
fn generated_strings_are_accepted_by_the_self_check_and_settle() -> TestResult {
    let planted = Planted::new();
    let cases = generate(&pieces(&planted), CASES)?;
    let (fresh, taught): (Vec<&Case>, Vec<&Case>) = cases
        .iter()
        .partition(|case| case.number.rem_euclid(2) == 0);
    let answer = planted.answer();
    let outcomes = thread::scope(|scope| {
        let first = scope.spawn(|| drive(Run::new(Anonymizer::new()), &fresh));
        let second = scope.spawn(|| {
            let mut run = Run::new(Anonymizer::new());
            drop(
                run.anonymizer
                    .json(&answer)
                    .map_err(|error| error.to_string())?,
            );
            drive(run, &taught)
        });
        [first.join(), second.join()]
    });
    for outcome in outcomes {
        let Ok(finished) = outcome else {
            return Err("a generated run panicked".into());
        };
        finished?;
    }
    Ok(())
}
