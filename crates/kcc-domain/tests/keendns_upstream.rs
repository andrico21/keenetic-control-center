//! The upstream of a published entry: the line sent is the line validated, for every host form.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the proxy upstream contract"
)]
mod tests {
    use kcc_domain::{
        DomainError,
        keendns::{
            self,
            access::entry::{EntrySpec, UpstreamProtocol, UpstreamTarget, plan_entry_add},
        },
    };

    use crate::support::{Fixture, PROFILES, TestResult, refused_by_catalog};

    /// An entry `name` forwarding to `host` on port `port` over `protocol`.
    fn spec(name: &str, protocol: UpstreamProtocol, host: &str, port: u16) -> EntrySpec {
        EntrySpec::new(
            name.to_owned(),
            UpstreamTarget::new(protocol, host.to_owned(), port),
        )
    }

    /// C-07: a LAN host name, an IP and a MAC upstream are each validated as the line
    /// sent, reach the router exactly as planned and pass the read-back.
    #[tokio::test]
    async fn host_name_ip_and_mac_upstreams_are_sent_as_validated() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let ctx = fixture.context();
            for (index, (protocol, host)) in [
                (UpstreamProtocol::Http, "nas.lan"),
                (UpstreamProtocol::Https, "192.0.2.67"),
                (UpstreamProtocol::Connect, "02:00:00:00:53:43"),
            ]
            .into_iter()
            .enumerate()
            {
                let name = format!("proxy67-{index}");
                let line = format!(
                    "ip http proxy {name} upstream {} {host} 8080",
                    protocol.word()
                );
                let operation = plan_entry_add(ctx, &spec(&name, protocol, host, 8_080))
                    .await
                    .map_err(|error| format!("{firmware:?} {host}: {error:?}"))?;
                let before = fixture.handle().request_log().len();
                let mut changes = fixture.changes().await?;
                drop(
                    changes
                        .apply_cli(keendns::change_request(&operation)?)
                        .await?,
                );
                drop(changes);
                let sent = fixture
                    .handle()
                    .request_log()
                    .iter()
                    .skip(before)
                    .flat_map(|record| record.commands().flatten().map(str::to_owned))
                    .filter(|command| command.contains(" upstream "))
                    .collect::<Vec<_>>();
                assert_eq!(sent, [line], "{firmware:?}");
            }
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// C-07: an unknown protocol word, a host that is not one CLI word and port 0 are refused
    /// before any request.
    #[tokio::test]
    async fn malformed_upstreams_are_refused() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let ctx = fixture.context();
            let before = fixture.handle().request_count();
            for host in ["nas lan", "nas\u{7}lan", ""] {
                assert!(
                    matches!(
                        plan_entry_add(ctx, &spec("proxy67", UpstreamProtocol::Http, host, 8_080))
                            .await,
                        Err(DomainError::InvalidCliToken)
                    ),
                    "{host:?}"
                );
            }
            assert!(refused_by_catalog(
                &plan_entry_add(
                    ctx,
                    &spec("proxy67", UpstreamProtocol::Http, "192.0.2.67", 0)
                )
                .await
            ));
            assert_eq!(UpstreamProtocol::from_word("FTP"), None);
            assert_eq!(
                UpstreamProtocol::from_word("HTTPS"),
                Some(UpstreamProtocol::Https)
            );
            assert_eq!(fixture.handle().request_count(), before);
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
