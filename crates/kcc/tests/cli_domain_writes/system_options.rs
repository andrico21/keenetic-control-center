//! System option and port link command acceptance.

use core::error::Error;

use super::lab::Lab;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conntrack_limit_is_set_read_and_reset() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;

    let set = lab.run(&[
        "--router",
        "lab-1",
        "system",
        "conntrack",
        "lockout-duration",
        "90",
    ])?;
    let read = lab.json(&["--router", "lab-1", "system", "options"])?;

    assert_eq!(set.code, 0_i32, "{set:?}");
    assert_eq!(
        read.pointer("/conntrack/limits/lockout/duration"),
        Some(&serde_json::json!(90_u32))
    );
    let reset = lab.run(&[
        "--router",
        "lab-1",
        "system",
        "conntrack",
        "lockout-duration",
        "--reset",
    ])?;
    let again = lab.run(&[
        "--router",
        "lab-1",
        "system",
        "conntrack",
        "lockout-duration",
        "--reset",
    ])?;
    assert_eq!(reset.code, 0_i32, "{reset:?}");
    assert_ne!(
        again.code, 0_i32,
        "a second reset has nothing to remove: {again:?}"
    );
    assert!(
        !lab.fake.running_config_text().contains("lockout duration"),
        "the router dropped the limit"
    );
    lab.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_outside_its_bound_is_refused_unsent() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = lab.fake.request_count();

    let run = lab.run(&[
        "--router",
        "lab-1",
        "system",
        "conntrack",
        "max-entries",
        "0",
    ])?;

    assert_ne!(run.code, 0_i32, "{run:?}");
    assert!(
        lab.fake
            .request_log()
            .iter()
            .skip(usize::try_from(before)?)
            .all(|record| record
                .commands()
                .flatten()
                .all(|line| !line.contains("conntrack"))),
        "nothing was sent"
    );
    lab.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_speed_names_only_its_own_port() -> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;

    let run = lab.run(&[
        "--router",
        "lab-1",
        "--yes",
        "interfaces",
        "speed",
        "GigabitEthernet0/1",
        "100",
    ])?;

    assert_eq!(run.code, 0_i32, "{run:?}");
    let text = lab.fake.running_config_text();
    assert!(text.contains("speed 100"), "{text}");
    assert!(!text.contains("GigabitEthernet0/0\n speed"), "{text}");
    lab.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handler_that_restarts_the_router_needs_the_destructive_confirmation()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    let before = lab.fake.request_count();

    let refused = lab.run(&[
        "--router", "lab-1", "system", "button", "FN1", "hold", "Reboot",
    ])?;

    assert_ne!(refused.code, 0_i32, "{refused:?}");
    assert!(
        lab.fake
            .request_log()
            .iter()
            .skip(usize::try_from(before)?)
            .all(|record| record
                .commands()
                .flatten()
                .all(|line| !line.contains("system button"))),
        "nothing was sent without the confirmation"
    );
    let confirmed = lab.run(&[
        "--router",
        "lab-1",
        "--confirm-destructive",
        "lab-1",
        "system",
        "button",
        "FN1",
        "hold",
        "Reboot",
    ])?;
    assert_eq!(confirmed.code, 0_i32, "{confirmed:?}");
    assert!(
        lab.fake
            .running_config_text()
            .contains("system button FN1 on hold do Reboot")
    );
    lab.shutdown().await?;
    Ok(())
}
