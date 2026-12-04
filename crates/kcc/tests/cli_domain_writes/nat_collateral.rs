//! A port forward that another forward extends names no one row: its removal exits 4 and sends
//! nothing, and the longer forward is removed alone.

use core::error::Error;

use super::lab::Lab;

/// The parser lines the router of `lab` was sent, reads excluded.
fn written(lab: &Lab) -> Vec<String> {
    lab.fake
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// `kcc nat remove-forward` of the forward `tcp ISP 8080 192.0.2.5`, with the translated port
/// `to_port` when one is given.
fn remove(lab: &Lab, to_port: Option<&str>) -> Result<i32, Box<dyn Error>> {
    let mut args = vec![
        "--router",
        "lab-1",
        "nat",
        "remove-forward",
        "--protocol",
        "tcp",
        "--interface",
        "ISP",
        "--port",
        "8080",
        "--to-address",
        "192.0.2.5",
    ];
    if let Some(port) = to_port {
        args.extend(["--to-port", port]);
    }
    Ok(lab.run(&args)?.code)
}

/// Todo 36 (NAT-1): removing a forward that another forward extends exits 4 with nothing sent.
///
/// Both rows are kept; removing the longer one exits 0 and keeps the shorter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_that_a_longer_row_extends_exits_four_and_sends_nothing()
-> Result<(), Box<dyn Error>> {
    let lab = Lab::spawn("").await?;
    for line in [
        "ip static tcp ISP 8080 192.0.2.5",
        "ip static tcp ISP 8080 192.0.2.5 80",
    ] {
        assert!(lab.fake.configure(line), "{line}");
    }

    assert_eq!(remove(&lab, None)?, 4_i32, "the shorter forward");
    assert_eq!(written(&lab), Vec::<String>::new(), "nothing sent");
    let running = lab.fake.running_config_text();
    assert!(
        running.contains("ip static tcp ISP 8080 192.0.2.5 80"),
        "{running}"
    );

    assert_eq!(remove(&lab, Some("80"))?, 0_i32, "the longer forward");
    assert_eq!(written(&lab), ["no ip static tcp ISP 8080 192.0.2.5 80"]);
    let remaining = lab.fake.running_config_text();
    assert!(
        remaining
            .lines()
            .any(|line| line.trim() == "ip static tcp ISP 8080 192.0.2.5"),
        "{remaining}"
    );
    assert!(!remaining.contains("192.0.2.5 80"), "{remaining}");
    lab.shutdown().await
}
