//! The one request the crawler sends, and the strict reading of its answer.
//!
//! A request is `POST /rci/ [{"help": ["<line>"]}]`: a single `help` item whose line holds
//! only the characters the router's own completion sends. `help` is a pure completion and
//! syntax query; it never runs the line. Nothing else is ever built here.

use alloc::collections::BTreeMap;

use serde_json::{Value, json};

use super::CompleteError;

/// Longest line a `help` item may carry.
const MAX_LINE: usize = 120;

/// Most child keywords an answer may list. A real router lists at most 51 under one node.
const MAX_CHILDREN: usize = 500;

/// Most values an answer may offer for its next argument slot. The values are never kept,
/// and the largest list of a real router's tree has 3,657.
const MAX_CHOICES: usize = 20_000;

/// Longest text member of an answer (the hint, a description), in bytes. A real router's
/// longest has 548.
const MAX_TEXT: usize = 1024;

/// Whether `line` is a line the crawler may ask about: at most 120 characters out of
/// letters, digits, space and `_ . / : -`.
pub(in crate::capture) fn is_safe_line(line: &str) -> bool {
    line.len() <= MAX_LINE
        && line
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '_' | '.' | '/' | ':' | '-'))
}

/// The request body asking what completes `line`; the caller has checked [`is_safe_line`].
pub(super) fn request(line: &str) -> Value {
    json!([{ "help": [line] }])
}

/// What the router answered for one line.
#[derive(Debug, Default)]
pub(super) struct Reply {
    /// The router's syntax hint of the line.
    pub hint: String,
    /// The line is executable as it stands.
    pub cr: bool,
    /// Child keywords, each with the router's description (empty when it gives none).
    pub children: BTreeMap<String, String>,
    /// The values the next argument slot accepts. They can be real names: they feed the
    /// walk and are never written to the tree.
    pub choices: Vec<String>,
}

/// Whether `word` is a keyword the walk may extend a line with.
fn is_keyword(word: &str) -> bool {
    word.chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric())
        && word
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

/// Reads the answer of a one-line request: an array of one `{"help": [<answer>]}` whose
/// answer is `{"help": {completion, hint, command, choice, cr}}`.
///
/// # Errors
///
/// [`CompleteError::UnexpectedShape`] for any other structure or member kind, and
/// [`CompleteError::TooLarge`] for more children or choices, or a longer text, than a router
/// sends. The errors carry no part of the answer.
pub(super) fn decode(body: &Value) -> Result<Reply, CompleteError> {
    let answer = body
        .as_array()
        .filter(|items| items.len() == 1)
        .and_then(|items| items.first())
        .and_then(|item| item.as_object().filter(|members| members.len() == 1))
        .and_then(|item| item.get("help"))
        .and_then(Value::as_array)
        .filter(|answers| answers.len() == 1)
        .and_then(|answers| answers.first())
        .and_then(|answer| answer.as_object().filter(|members| members.len() == 1))
        .and_then(|answer| answer.get("help"))
        .and_then(Value::as_object)
        .ok_or(CompleteError::UnexpectedShape)?;
    let text = |name: &str| match answer.get(name) {
        None => Ok(String::new()),
        Some(Value::String(text)) if text.len() > MAX_TEXT => Err(CompleteError::TooLarge),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(CompleteError::UnexpectedShape),
    };
    let children = match answer.get("command") {
        None => BTreeMap::new(),
        Some(Value::Object(commands)) if commands.len() > MAX_CHILDREN => {
            return Err(CompleteError::TooLarge);
        }
        Some(Value::Object(commands)) if commands.values().all(Value::is_object) => commands
            .iter()
            .filter(|(word, _record)| is_keyword(word))
            .map(|(word, record)| match record.get("description") {
                None => Ok((word.clone(), String::new())),
                Some(Value::String(line)) if line.len() > MAX_TEXT => Err(CompleteError::TooLarge),
                Some(Value::String(line)) => Ok((word.clone(), line.clone())),
                Some(_) => Err(CompleteError::UnexpectedShape),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(CompleteError::UnexpectedShape),
    };
    let choices = match answer.get("choice") {
        None => Vec::new(),
        Some(Value::Array(items)) if items.len() > MAX_CHOICES => {
            return Err(CompleteError::TooLarge);
        }
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or(CompleteError::UnexpectedShape)?,
        Some(_) => return Err(CompleteError::UnexpectedShape),
    };
    let cr = match answer.get("cr") {
        None => false,
        Some(Value::Object(_)) => true,
        Some(_) => return Err(CompleteError::UnexpectedShape),
    };
    drop(text("completion")?);
    Ok(Reply {
        hint: text("hint")?,
        cr,
        children,
        choices,
    })
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use serde_json::{Value, json};

    use super::{CompleteError, decode, is_safe_line, request};

    /// A synthetic answer in the shape the router's `help` has.
    fn answer(reply: &Value) -> Value {
        json!([{ "help": [{ "help": reply }] }])
    }

    /// Todo 43: the request is exactly one `help` item with one line, and only the
    /// characters of the router's own completion are admitted.
    #[test]
    fn the_request_is_one_help_item_with_a_safe_line() {
        assert_eq!(request("show "), json!([{"help": ["show "]}]));
        assert_eq!(request(""), json!([{"help": [""]}]));
        for line in ["", "show ", "interface Bridge0 ip address ", "a/b:c_d.e-f"] {
            assert!(is_safe_line(line), "{line:?}");
        }
        for line in [
            "show;",
            "a\"b",
            "{x}",
            "a\nb",
            "a\tb",
            "x|y",
            "$x",
            &"a".repeat(121),
        ] {
            assert!(!is_safe_line(line), "{line:?}");
        }
        assert!(is_safe_line(&"a".repeat(120)));
    }

    /// Todo 43: the router's answer decodes to the hint, the child keywords with their
    /// descriptions, the values of the next slot and the executable flag.
    #[test]
    fn the_real_shape_decodes() -> Result<(), CompleteError> {
        let reply = decode(&answer(&json!({
            "completion": "", "hint": "name {name}",
            "command": {"up": {"description": "d"}, "ip": {"description": "e"}},
            "choice": ["Bridge0", "Bridge1"], "cr": {},
        })))?;
        assert_eq!(reply.hint, "name {name}");
        assert_eq!(
            reply
                .children
                .iter()
                .map(|(word, text)| (word.as_str(), text.as_str()))
                .collect::<Vec<_>>(),
            [("ip", "e"), ("up", "d")]
        );
        assert_eq!(reply.choices, ["Bridge0", "Bridge1"]);
        assert!(reply.cr);
        let empty = decode(&answer(&json!({"completion": "", "hint": ""})))?;
        assert!(empty.children.is_empty() && empty.choices.is_empty() && !empty.cr);
        Ok(())
    }

    /// An answer is read up to the size a router sends (500 children, 20,000 choices, a hint of
    /// 1,024 bytes, far above its real tree's 51, 3,657 and 548) and refused beyond it.
    #[test]
    fn an_answer_larger_than_a_routers_is_refused() -> Result<(), CompleteError> {
        let children = |count: usize| {
            let listed = (0..count)
                .map(|n| (format!("k{n}"), json!({"description": "d"})))
                .collect::<serde_json::Map<_, _>>();
            json!({"command": listed})
        };
        let choices = |count: usize| json!({"choice": vec!["v "; count]});
        let hint = |bytes: usize| json!({"hint": "h".repeat(bytes)});
        assert_eq!(decode(&answer(&children(500)))?.children.len(), 500);
        assert_eq!(decode(&answer(&choices(3_657)))?.choices.len(), 3_657);
        assert_eq!(decode(&answer(&hint(1024)))?.hint.len(), 1024);
        for (member, body) in [
            ("children", children(501)),
            ("choices", choices(20_001)),
            ("hint", hint(1025)),
        ] {
            assert!(
                matches!(decode(&answer(&body)), Err(CompleteError::TooLarge)),
                "{member}"
            );
        }
        Ok(())
    }

    /// Todo 43: any other structure is an unexpected shape, and the error holds no part of
    /// the answer.
    #[test]
    fn any_other_shape_is_refused() {
        let marker = "planted-marker";
        for body in [
            json!({"help": []}),
            json!([]),
            json!([{"status": [{"status": "error", "message": marker}]}]),
            json!([{"help": []}]),
            json!([{"help": [{"help": {}}, {"help": {}}]}]),
            json!([{"help": [{"help": {}}], "extra": marker}]),
            json!([{"help": [{"help": {"command": [marker]}}]}]),
            json!([{"help": [{"help": {"command": {"a": marker}}}]}]),
            json!([{"help": [{"help": {"choice": [1_u8]}}]}]),
            json!([{"help": [{"help": {"cr": true}}]}]),
            json!([{"help": [{"help": {"hint": 3_u8}}]}]),
            json!([{"help": [marker]}]),
            json!(marker),
        ] {
            let refused = decode(&body).err();
            assert!(
                matches!(refused, Some(CompleteError::UnexpectedShape)),
                "{body}"
            );
            assert!(!format!("{refused:?}").contains(marker));
        }
    }
}
