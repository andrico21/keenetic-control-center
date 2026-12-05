//! Each Web dialog of a WireGuard connection shows the keys of that connection and of its own
//! peers only (todo 40).
//!
//! Two connections with two peers each, whose public keys share 38 characters and whose keys
//! are all different: a key under the wrong peer, or the keys of the first connection in the
//! dialog of the second, would be a disclosure to the wrong target.

use axum::http::StatusCode;
use kcc_testkit::{FakeRouter, model::Profile};

use crate::{
    planted::Planted,
    support::{
        outcome::TestResult,
        page::{body_rows, text},
        web::Fixture,
    },
};

/// Todo 40: the dialog of each connection shows its own keys beside its own peers.
///
/// The private key is in the dialog once, each peer's row pairs its whole public key with its
/// own preshared key (the rows in the order of the public keys), no key of the other
/// connection and no private key of the status answer is in it.
#[tokio::test]
async fn each_dialog_shows_the_keys_of_its_own_connection_and_peers() -> TestResult {
    let planted = Planted::new();
    let (shown, configured) = planted.answers()?;
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured)
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let admin = fixture.login("admin").await?;

    for (index, connection) in planted.connections.iter().enumerate() {
        let response = fixture
            .post_form(
                &format!("/ui/r/home/vpn/peers/{}/reveal", connection.name),
                &admin,
                &[],
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK, "{}", connection.name);
        let dialog = text(response).await?;

        let mut expected: Vec<Vec<String>> = connection
            .peers
            .iter()
            .map(|peer| vec![peer.public.clone(), peer.preshared.clone()])
            .collect();
        expected.sort();
        let rows: Vec<Vec<String>> = body_rows(&dialog)
            .into_iter()
            .map(|row| row.iter().map(|cell| cell.trim().to_owned()).collect())
            .collect();
        assert!(
            rows == expected,
            "{}: a peer row pairs another peer's keys",
            connection.name
        );
        for (other_index, other) in planted.connections.iter().enumerate() {
            let [first, second] = &other.peers;
            for key in [&other.private, &first.preshared, &second.preshared] {
                assert_eq!(
                    dialog.matches(key.as_str()).count(),
                    usize::from(other_index == index),
                    "{}: copies of a key of {}",
                    connection.name,
                    other.name
                );
            }
            assert!(
                !dialog.contains(&other.status_private),
                "{}: the status answer's private key of {}",
                connection.name,
                other.name
            );
        }
    }
    Ok(())
}
