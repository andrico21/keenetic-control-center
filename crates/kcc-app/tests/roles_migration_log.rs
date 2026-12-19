//! The `roles.json` schema 1 -> 2 upgrade is logged with the roles it widened.

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::missing_errors_doc,
    reason = "test assertions deliberately panic and are not rendered API documentation"
)]
mod tests {
    extern crate alloc;

    use alloc::sync::Arc;
    use core::error::Error;
    use std::{
        fs, io,
        path::Path,
        sync::{Mutex, PoisonError},
    };

    use kcc_app::{permissions::migration::migrate_roles, persist::StateStore};
    use serde_json::json;
    use tempfile::TempDir;
    use tracing::{Level, subscriber::set_default};
    use tracing_subscriber::fmt::MakeWriter;

    type TestResult = Result<(), Box<dyn Error>>;

    /// Everything the subscriber writes.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl MakeWriter<'_> for Captured {
        type Writer = Self;

        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    /// Roles named `writer` and `solo` hold `write`; `reader` and `saver` do not.
    fn plant(dir: &Path) -> TestResult {
        let scope = json!(["*"]);
        let document = json!({
            "schema": 1_u32,
            "roles": [
                {"name": "reader", "permissions": ["read"], "router_scope": scope},
                {"name": "writer", "permissions": ["read", "write"], "router_scope": scope},
                {"name": "solo", "permissions": ["write"], "router_scope": scope},
                {"name": "saver", "permissions": ["save"], "router_scope": scope},
            ],
        });
        fs::create_dir_all(dir)?;
        fs::write(
            dir.join("roles.json"),
            serde_json::to_vec_pretty(&document)?,
        )?;
        Ok(())
    }

    /// The upgrade logs one info event naming exactly the widened roles.
    #[test]
    fn the_upgrade_logs_which_roles_were_widened() -> TestResult {
        let temp = TempDir::new()?;
        let dir = temp.path().join("state");
        plant(&dir)?;
        let store = StateStore::open(&dir)?;
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(Level::TRACE)
            .with_writer(captured.clone())
            .finish();
        let guard = set_default(subscriber);
        migrate_roles(&store)?;
        migrate_roles(&store)?;
        drop(guard);
        let text =
            String::from_utf8_lossy(&captured.0.lock().unwrap_or_else(PoisonError::into_inner))
                .into_owned();
        let events = text
            .lines()
            .filter(|line| line.contains("permission=\"diagnostics\""))
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "{text}");
        assert!(
            events
                .iter()
                .all(|line| line.contains(" INFO ") && line.contains("roles=writer,solo")),
            "{text}"
        );
        Ok(())
    }
}
