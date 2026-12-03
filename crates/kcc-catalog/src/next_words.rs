//! What the generated grammar lets follow a run of CLI keywords: the offline answer to a
//! command completion.

use alloc::collections::BTreeMap;

use crate::{
    Catalog, NextWords,
    cli_grammar::{Synopsis, command_forms},
};

/// The words that may follow `words`, every one a keyword, in `catalog`'s view.
///
/// `no` first selects the negative forms. A word that is not the next keyword of a form
/// ends that form, so a typed value never continues a line.
pub(crate) fn of(
    catalog: &Catalog,
    synopses: &BTreeMap<String, Synopsis>,
    words: &[&str],
) -> NextWords {
    let negative = words.first() == Some(&"no");
    let typed = words.strip_prefix(&["no"]).unwrap_or(words);
    let mut next = NextWords::default();
    if words.is_empty() && catalog.commands().any(|command| command.prefix_no) {
        let _inserted: bool = next.keywords.insert("no".to_owned());
    }
    for command in catalog.commands() {
        if negative && !command.prefix_no {
            continue;
        }
        if typed
            .first()
            .is_some_and(|first| command.path.split(' ').next() != Some(*first))
        {
            continue;
        }
        let Some(forms) = command_forms(synopses, &command.path, negative) else {
            continue;
        };
        for form in forms {
            let spelled = typed.iter().enumerate().all(|(index, word)| {
                matches!(form.get(index), Some((_, Synopsis::Keyword(keyword))) if keyword == word)
            });
            if !spelled {
                continue;
            }
            match form.get(typed.len()) {
                Some((_, Synopsis::Keyword(keyword))) => {
                    let _inserted: bool = next.keywords.insert(keyword.clone());
                }
                Some((_, Synopsis::Argument(name))) => {
                    let _inserted: bool = next.arguments.insert(name.clone());
                }
                Some((
                    _,
                    Synopsis::Sequence(_)
                    | Synopsis::Optional(_)
                    | Synopsis::Group(_)
                    | Synopsis::Alternative(_),
                ))
                | None => {}
            }
        }
    }
    next
}
