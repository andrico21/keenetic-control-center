//! Todo 47: the realm a saved configuration's password hashes are bound to.
//!
//! A saved configuration says nothing about its router but the `Model` of its header, and
//! the planner reads that model as the realm the file's `user ... password md5|nt` hashes
//! were made for. A hash is copied only when that realm is the target's own; any other
//! realm, and a file or a target that names none, holds the line until a password is typed.

extern crate alloc;

#[cfg(test)]
mod tests {
    #![expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::panic_in_result_fn,
        reason = "integration-test assertions define the task contract"
    )]

    use alloc::collections::{BTreeMap, BTreeSet};
    use core::error::Error;

    use kcc_config::config_text::parse;
    use kcc_migrate::{
        maps::{InterfaceMap, PortMap, RadioMap},
        rules::{
            self, ClassificationChoices, ClassificationTarget, ClassifiedItem, Disposition,
            InterfaceInventory,
            reason::{NeededInput, Reason},
        },
    };
    use secrecy::{ExposeSecret as _, SecretString};

    /// The hash of a user, built at run time.
    fn hash() -> String {
        format!("{:x}", u64::from(u32::MAX).wrapping_mul(0x9e37_79b9))
    }

    /// Classifies a source with the header `model` (`None`: no `Model` line) and one user
    /// line of `kind` onto a target of realm `target_realm`, with the typed `password`.
    fn classify(
        model: Option<&str>,
        kind: &str,
        target_realm: Option<&str>,
        password: Option<&str>,
    ) -> Result<ClassifiedItem, Box<dyn Error>> {
        let header = model.map_or_default(|name| format!("! $$$ Model: {name}\n"));
        let source = parse(&format!("{header}user admin password {kind} {}\n", hash()))?;
        let target = parse("")?;
        let installed = BTreeSet::new();
        let (ports, radios, interfaces) = (
            PortMap::default(),
            RadioMap::default(),
            InterfaceMap::default(),
        );
        let overwrites = BTreeSet::new();
        let mut passwords = BTreeMap::new();
        if let Some(typed) = password {
            drop(passwords.insert("admin".to_owned(), SecretString::from(typed.to_owned())));
        }
        let choices =
            ClassificationChoices::new(&ports, &radios, &interfaces, &passwords, &overwrites);
        let view = ClassificationTarget::new(
            None,
            &target,
            &installed,
            target_realm,
            InterfaceInventory::Unavailable,
        );
        let mut items = rules::classify(&source, view, &choices)?;
        Ok(items.remove(0))
    }

    /// No place a hash can leak through: the redacted line, its replacement, the words that
    /// name the missing input, and the Debug text.
    fn assert_hidden(item: &ClassifiedItem) {
        let secret = hash();
        let after = item.after.clone().unwrap_or_default();
        let needed = item.needed_input.clone().unwrap_or_default();
        for shown in [item.before.clone(), after, needed, format!("{item:?}")] {
            assert!(!shown.contains(&secret), "the hash is shown: {shown}");
        }
    }

    /// Todo 47: a hash made for the target's own realm is copied as it is.
    ///
    /// The line keeps the registered-secret rule, its output is the line with its hash, and
    /// no shown text holds the hash.
    #[test]
    fn a_hash_of_the_targets_own_realm_is_copied() -> Result<(), Box<dyn Error>> {
        for kind in ["md5", "nt"] {
            let item = classify(Some("Keenetic Ultra"), kind, Some("Keenetic Ultra"), None)?;
            assert_eq!(item.disposition, Disposition::Copy, "{kind}");
            assert_eq!(item.rule_id, "copy-registered-secret", "{kind}");
            assert_eq!(
                item.output
                    .as_ref()
                    .map(|line| line.expose_secret().to_owned()),
                Some(format!("user admin password {kind} {}", hash())),
                "{kind}"
            );
            assert_hidden(&item);
        }
        Ok(())
    }

    /// Todo 47: a hash made for another realm, or for a realm nobody names, is held.
    ///
    /// A source of another model, a file with no `Model` line, a target that reports no realm
    /// and neither of the two all hold the line for a typed password: no output, the realm
    /// rule's reason, the user named as the missing input, and the hash shown nowhere.
    #[test]
    fn a_hash_of_another_or_an_unknown_realm_is_held() -> Result<(), Box<dyn Error>> {
        let cases = [
            (Some("Keenetic Giga"), Some("Keenetic Ultra")),
            (None, Some("Keenetic Ultra")),
            (Some("Keenetic Ultra"), None),
            (None, None),
        ];
        for kind in ["md5", "nt"] {
            for (model, realm) in cases {
                let item = classify(model, kind, realm, None)?;
                let case = format!("{kind} {model:?} {realm:?}");
                assert_eq!(item.disposition, Disposition::NeedsInput, "{case}");
                assert_eq!(item.reason, Reason::PasswordRealm, "{case}");
                assert!(item.output.is_none(), "{case}");
                assert_eq!(
                    item.input,
                    Some(NeededInput::Password {
                        user: "admin".to_owned()
                    }),
                    "{case}"
                );
                assert_hidden(&item);
            }
        }
        Ok(())
    }

    /// Todo 47: a password typed for the user replaces the hash of the target's own realm too.
    ///
    /// The line is sent as `password plain` with the typed word, and the hash is gone from
    /// the output and from every shown text.
    #[test]
    fn a_typed_password_replaces_a_hash_of_the_targets_own_realm() -> Result<(), Box<dyn Error>> {
        let typed = format!("typed-{}", hash().chars().rev().collect::<String>());
        let item = classify(
            Some("Keenetic Ultra"),
            "md5",
            Some("Keenetic Ultra"),
            Some(&typed),
        )?;
        assert_eq!(item.disposition, Disposition::Remap);
        assert_eq!(
            item.output
                .as_ref()
                .map(|line| line.expose_secret().to_owned()),
            Some(format!("user admin password plain {typed}"))
        );
        assert_hidden(&item);
        let shown = format!("{} {item:?}", item.after.clone().unwrap_or_default());
        assert!(!shown.contains(&typed), "the typed password is shown");
        Ok(())
    }

    /// A hash is tied to the exact realm: `md5(login:realm:password)` over its bytes.
    ///
    /// A saved model and a target realm that differ only in letter case are two realms, so
    /// the line is held for a typed password like any other realm difference, and the hash
    /// is shown nowhere.
    #[test]
    fn a_realm_that_differs_only_in_case_is_held() -> Result<(), Box<dyn Error>> {
        let cases = [
            ("Keenetic Ultra", "keenetic ultra"),
            ("keenetic ultra", "Keenetic Ultra"),
            ("KEENETIC ULTRA", "Keenetic Ultra"),
        ];
        for kind in ["md5", "nt"] {
            for (model, realm) in cases {
                let item = classify(Some(model), kind, Some(realm), None)?;
                let case = format!("{kind} {model:?} {realm:?}");
                assert_eq!(item.disposition, Disposition::NeedsInput, "{case}");
                assert_eq!(item.reason, Reason::PasswordRealm, "{case}");
                assert!(item.output.is_none(), "{case}");
                assert_eq!(
                    item.input,
                    Some(NeededInput::Password {
                        user: "admin".to_owned()
                    }),
                    "{case}"
                );
                assert_hidden(&item);
            }
        }
        Ok(())
    }

    /// A password typed for the user is taken for a realm that differs only in case.
    ///
    /// The line is sent as `password plain`, as for any other realm, and no hash is left.
    #[test]
    fn a_typed_password_is_taken_for_a_realm_that_differs_in_case() -> Result<(), Box<dyn Error>> {
        let typed = format!("typed-{}", hash().chars().rev().collect::<String>());
        let item = classify(
            Some("Keenetic Ultra"),
            "md5",
            Some("keenetic ultra"),
            Some(&typed),
        )?;
        assert_eq!(item.disposition, Disposition::Remap);
        assert_eq!(
            item.output
                .as_ref()
                .map(|line| line.expose_secret().to_owned()),
            Some(format!("user admin password plain {typed}"))
        );
        assert_hidden(&item);
        Ok(())
    }
}
