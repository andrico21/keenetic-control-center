//! The direction of a service or option change: `on=1` starts or switches on, `on=0` stops or
//! switches off, and the line that reaches the router says which.

use crate::{
    support::{asked::commands_since, outcome::TestResult, page::form},
    tests::media,
};

/// Each service and option is posted on and then off: the router receives the line that turns
/// it on, then the `no` line that turns it off, and the running configuration follows.
#[tokio::test]
async fn a_change_turned_off_sends_the_line_that_turns_it_off() -> TestResult {
    let fixture = media().await?;
    let admin = fixture.login("admin").await?;

    for (path, on, off) in [
        (
            "/ui/r/home/apps/service?app=dlna",
            "service dlna",
            "no service dlna",
        ),
        (
            "/ui/r/home/apps/service?app=cifs",
            "service cifs",
            "no service cifs",
        ),
        (
            "/ui/r/home/apps/switch?switch=cifs-map-hidden",
            "cifs map-hidden",
            "no cifs map-hidden",
        ),
        (
            "/ui/r/home/apps/switch?switch=webdav-enable",
            "ip http webdav enable",
            "no ip http webdav enable",
        ),
    ] {
        for (flag, line) in [("1", on), ("0", off)] {
            let before = fixture.handle().request_log().len();
            let sent = fixture
                .post(
                    &format!("{path}&on={flag}"),
                    &admin,
                    &form(&[("confirm", "yes")]),
                )
                .await?;
            let commands = commands_since(&fixture, before);

            assert!(sent.status().is_success(), "{path} on={flag}");
            assert!(
                commands.iter().any(|command| command == line),
                "{path} on={flag}: {commands:?}"
            );
            let opposite = if flag == "1" { off } else { on };
            assert!(
                !commands.iter().any(|command| command == opposite),
                "{path} on={flag}: {commands:?}"
            );
        }
    }
    Ok(())
}
