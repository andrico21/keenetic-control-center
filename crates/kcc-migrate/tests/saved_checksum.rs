//! A router's saved configuration is verified over the exact bytes it sent.
//!
//! The file is built in the test in the real shape of a KN-1811 on 5.1.10 (CRLF endings,
//! six header lines in the router's order, an `Md5 checksum` computed over the raw body),
//! from the committed real-shape running configuration, so its digest cannot drift.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use kcc_migrate::{
        refusal::RefusalClass,
        source::{SourceConfig, SourceError},
    };
    use kcc_testkit::saved_config::{self, crlf, digest, real_shape, split, stated, with_checksum};

    /// The result of a test.
    type TestResult = Result<(), Box<dyn Error>>;

    /// The file a real router sends: the committed real-shape configuration in its shape.
    fn real_file() -> Result<String, Box<dyn Error>> {
        Ok(saved_config::committed()?)
    }

    /// `file` with `body` as its body, stating `digest` over whatever bytes the caller chose.
    fn with(file: &str, body: &str, digest: &str) -> String {
        let (header, _) = split(file);
        format!("{}{body}", with_checksum(header, digest))
    }

    /// `Ok` when `text` is accepted as a configuration.
    fn accepted(text: &str) -> TestResult {
        SourceConfig::from_bytes(text.as_bytes()).map(drop)?;
        Ok(())
    }

    /// Whether `bytes` are refused for their digest.
    fn digest_differs(bytes: &str) -> bool {
        matches!(
            SourceConfig::from_bytes(bytes.as_bytes()),
            Err(SourceError::ChecksumMismatch)
        )
    }

    /// Todo 42: the file a real router sends verifies, and so does the same file with LF
    /// endings and the digest of its own bytes.
    #[test]
    fn a_real_shape_file_with_crlf_endings_verifies() -> TestResult {
        let file = real_file()?;
        let (_, body) = split(&file);
        assert!(body.contains("\r\n"), "the file has CRLF endings");
        assert!(!body.replace("\r\n", "").contains('\n'), "and no bare LF");
        let source = SourceConfig::from_bytes(file.as_bytes())?;
        assert_eq!(
            source.header.md5.as_deref(),
            stated(&file),
            "the header's digest was read"
        );
        assert!(!source.ast.nodes.is_empty(), "the commands parsed");
        let lf_body = body.replace("\r\n", "\n");
        let lf = with(&file, &lf_body, &digest(lf_body.as_bytes()));
        accepted(&lf)?;
        Ok(())
    }

    /// Todo 42: the digest covers the raw bytes, so a CRLF file carrying the digest of its
    /// LF-normalised text is refused, and so is a file whose body changed after the digest.
    #[test]
    fn a_digest_of_other_bytes_is_refused() -> TestResult {
        let file = real_file()?;
        let (_, body) = split(&file);
        let lf_digest = digest(body.replace("\r\n", "\n").as_bytes());
        assert!(
            digest_differs(&with(&file, body, &lf_digest)),
            "the digest of LF-normalised text"
        );
        assert!(
            digest_differs(&format!("{file}system description later\r\n")),
            "a body that changed after the digest"
        );
        assert!(
            digest_differs(&with(&file, body, &"0".repeat(32))),
            "a wrong digest"
        );
        Ok(())
    }

    /// Todo 42: the endings are part of the bytes: mixed endings verify against the digest
    /// of the raw bytes, and a final newline that went missing does not.
    #[test]
    fn endings_are_hashed_as_they_are() -> TestResult {
        let file = real_file()?;
        let (_, body) = split(&file);
        let mixed = body.replacen("\r\n", "\n", 3);
        accepted(&with(&file, &mixed, &digest(mixed.as_bytes())))?;
        let short = body.trim_end_matches("\r\n");
        assert!(
            digest_differs(&with(&file, short, stated(&file).ok_or("no checksum")?)),
            "the final newline is covered"
        );
        accepted(&with(&file, short, &digest(short.as_bytes())))?;
        Ok(())
    }

    /// Todo 42: header order is not significant, a file without a checksum header is not
    /// checked, and a file of more than 2 MB verifies.
    #[test]
    fn header_order_a_missing_checksum_and_size_do_not_matter() -> TestResult {
        let file = real_file()?;
        let (header, body) = split(&file);
        let mut lines: Vec<&str> = header.split_inclusive("\r\n").collect();
        lines.reverse();
        accepted(&format!("{}{body}", lines.concat()))?;
        lines.retain(|line| !line.contains("Md5 checksum"));
        let unchecked = SourceConfig::from_bytes(format!("{}{body}", lines.concat()).as_bytes())?;
        assert_eq!(unchecked.header.md5, None, "no digest to check");
        let filler = "! filler line of a long file\n".repeat(70_000);
        let big = real_shape(
            &saved_config::header("Keenetic Ultra", "5.1.10"),
            &format!("{filler}{}", body.replace("\r\n", "\n")),
        );
        assert!(big.len() > 2 * 1024 * 1024, "2 MB and more");
        accepted(&big)?;
        assert_eq!(crlf("a\nb"), "a\r\nb", "the helper writes CRLF");
        Ok(())
    }

    /// The class a refused `text` is logged under, `None` when it is accepted.
    fn refusal_of(text: &str) -> Option<RefusalClass> {
        SourceConfig::from_bytes(text.as_bytes()).err()?.class()
    }

    /// Todo 42: a file with bare CR endings is refused as text that does not parse.
    ///
    /// The refusal names the first line holding a bare CR, with or without a header and a
    /// digest: such a file is never an accepted empty source and never one long command.
    #[test]
    fn bare_cr_endings_are_refused() -> TestResult {
        let file = real_file()?;
        let (header, body) = split(&file);
        let whole = file.replace("\r\n", "\r");
        assert_eq!(
            refusal_of(&whole),
            Some(RefusalClass::DoesNotParse { line: 1 }),
            "the whole file with CR endings"
        );
        let cr_body = body.replace("\r\n", "\r");
        let first_body_line = header.matches('\n').count().saturating_add(1);
        assert_eq!(
            refusal_of(&with(&file, &cr_body, &digest(cr_body.as_bytes()))),
            Some(RefusalClass::DoesNotParse {
                line: first_body_line
            }),
            "a CR-only body behind a CRLF header whose digest was recomputed"
        );
        let lf_then_cr = "interface Bridge0\n description x\r up\r\n";
        assert_eq!(
            refusal_of(&with(&file, lf_then_cr, &digest(lf_then_cr.as_bytes()))),
            Some(RefusalClass::DoesNotParse {
                line: first_body_line.saturating_add(1)
            }),
            "a bare CR inside a line of a body with LF endings"
        );
        Ok(())
    }

    /// Todo 42: the digest covers every byte after the leading header lines.
    ///
    /// A `! $$$ ` line at the end of the body is hashed like any other, so its digest
    /// verifies and the digest of the body without it does not.
    #[test]
    fn a_header_looking_line_inside_the_body_is_hashed() -> TestResult {
        let file = real_file()?;
        let (_, body) = split(&file);
        let late = format!("{body}! $$$ Version: 1.0.0\r\n");
        accepted(&with(&file, &late, &digest(late.as_bytes())))?;
        assert!(
            digest_differs(&with(&file, &late, &digest(body.as_bytes()))),
            "the digest of the body without the late line"
        );
        Ok(())
    }

    /// Todo 42: the header block is the whole leading run of `! $$$ ` lines, however many:
    /// an extra one directly after the six of a router is not hashed.
    #[test]
    fn every_line_of_the_leading_header_run_is_left_out_of_the_digest() -> TestResult {
        let file = real_file()?;
        let (header, body) = split(&file);
        let extra = format!("{header}! $$$ Username: admin\r\n{body}");
        accepted(&extra)?;
        Ok(())
    }

    /// Todo 42: bytes that are not UTF-8 are refused whatever they claim.
    #[test]
    fn bytes_that_are_not_text_are_refused() -> TestResult {
        let mut file = real_file()?.into_bytes();
        file.push(0xff);
        assert!(
            matches!(
                SourceConfig::from_bytes(&file),
                Err(SourceError::InvalidUtf8)
            ),
            "not UTF-8"
        );
        Ok(())
    }
}
