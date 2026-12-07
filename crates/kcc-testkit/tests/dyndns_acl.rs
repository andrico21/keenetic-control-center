//! The fake router's dynamic DNS profiles and wireless access lists.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;

    use kcc_testkit::{FakeRouter, Handle, model::Profile};

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    /// A served default router.
    async fn router() -> TestResult<Handle> {
        let (_address, handle) = FakeRouter::builder(Profile::default())
            .build()?
            .serve(([127, 0, 0, 1], 0).into())
            .await?;
        Ok(handle)
    }

    /// A profile's options are lines of its context, a password is stored encoded, an option
    /// is replaced by the same word and cleared by `no`, and `no` on the context removes the
    /// profile with everything in it.
    #[tokio::test]
    async fn a_profile_keeps_its_options_and_stores_the_password_encoded() -> TestResult {
        let handle = router().await?;
        for line in [
            "dyndns profile alpha domain a.example.invalid",
            "dyndns profile alpha type noip",
            "dyndns profile alpha password planted-secret-1",
            "dyndns profile alpha domain b.example.invalid",
            "dyndns profile beta domain c.example.invalid",
        ] {
            assert!(handle.configure(line), "{line}");
        }
        let running = handle.running_config_text();
        assert!(
            running.contains(" domain b.example.invalid") && !running.contains("a.example.invalid")
        );
        assert!(running.contains(" password ns3 ") && !running.contains("planted-secret-1"));

        assert!(handle.configure("no dyndns profile alpha type"));
        assert!(!handle.running_config_text().contains(" type noip"));
        assert!(handle.configure("no dyndns profile alpha"));
        let after = handle.running_config_text();
        assert!(!after.contains("dyndns profile alpha") && after.contains("dyndns profile beta"));
        handle.shutdown().await?;
        Ok(())
    }

    /// An access list keeps its type while its addresses change, an address is removed by
    /// itself and only under its own interface.
    #[tokio::test]
    async fn an_access_list_keeps_its_type_and_removes_one_address_of_one_interface() -> TestResult
    {
        let handle = router().await?;
        for line in [
            "interface Bridge0 mac access-list type permit",
            "interface Bridge0 mac access-list address 02:00:00:00:00:01",
            "interface Bridge0 mac access-list address 02:00:00:00:00:02",
            "interface WifiMaster0/AccessPoint0 mac access-list address 02:00:00:00:00:01",
        ] {
            assert!(handle.configure(line), "{line}");
        }
        assert!(handle.configure("no interface Bridge0 mac access-list address 02:00:00:00:00:01"));

        let running = handle.running_config_text();
        assert!(
            running.contains(" mac access-list type permit"),
            "{running}"
        );
        assert!(
            running.contains(" mac access-list address 02:00:00:00:00:02"),
            "{running}"
        );
        assert_eq!(
            running.matches("address 02:00:00:00:00:01").count(),
            1,
            "only the access point keeps it: {running}"
        );
        handle.shutdown().await?;
        Ok(())
    }
}
