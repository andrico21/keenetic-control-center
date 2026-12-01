//! The result type the included whole-configuration check modules use.

use core::error::Error;

/// Integration-test result.
pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
