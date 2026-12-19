//! `kcc-capture --auth-mode` reaches both sign-ins of a capture connection: the request engine
//! and the detection session each run the scheme the mode names.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::{error::Error, sync::atomic::Ordering};

    use kcc_rci::{RouterUrl, auth::Credentials, auth_options::Mode};
    use kcc_testkit::{
        DEFAULT_LOGIN, DEFAULT_PASSWORD,
        auth_fixture::{self, Ndw4Header, Options as Fixture},
        capture::connect_options::{ConnectOptions, connect_with},
    };
    use secrecy::SecretString;

    /// Against a 5.2.2-shape router, `ndw2` posts the legacy password twice (engine, detection),
    /// while `ndw4` and `auto` run the three-phase exchange twice and post no legacy password.
    // NOT cancel-safe: owns a fake router per mode through two sign-ins.
    #[tokio::test]
    async fn the_auth_mode_reaches_both_sign_ins_of_a_capture_connection()
    -> Result<(), Box<dyn Error>> {
        for (mode, ndw2_posts, phase_three) in [
            (Mode::Ndw2, 2_usize, 0_usize),
            (Mode::Ndw4, 0, 2),
            (Mode::Auto, 0, 2),
        ] {
            let mut fixture = Fixture::default();
            fixture.ndw4_header = Ndw4Header::Keenetic52;
            let (address, handle, counts) = auth_fixture::spawn(fixture).await?;
            let router: RouterUrl = format!("http://{address}").parse()?;
            let credentials = Credentials::new(
                DEFAULT_LOGIN.to_owned(),
                SecretString::from(DEFAULT_PASSWORD.to_owned()),
            );
            let mut options = ConnectOptions::default();
            options.allow_loopback = true;
            options.auth.mode = mode;

            let connection = connect_with(router, credentials, options).await?;
            let _bootstrap = connection.client.is_bootstrap().await?;
            connection.session.ensure_session().await?;

            assert_eq!(
                counts.ndw2_posts.load(Ordering::SeqCst),
                ndw2_posts,
                "{mode:?}"
            );
            assert_eq!(
                counts.phase_three.load(Ordering::SeqCst),
                phase_three,
                "{mode:?}"
            );
            handle.shutdown().await?;
        }
        Ok(())
    }
}
