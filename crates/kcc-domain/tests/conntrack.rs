//! The connection tracking tables: the captured IPv6 text table is read line by line into
//! typed rows and paged by kcc, a line that does not read is counted and never shown, and
//! an answer that is not a text table is refused.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the conntrack read contract"
)]
mod tests {
    use kcc_domain::{
        DomainError,
        nat::conntrack::{Family, PAGE_SIZE, read_page},
    };
    use kcc_testkit::model::Firmware;
    use serde_json::{Value, json};

    use crate::support::{Fixture, PROFILES, TestResult};

    /// The real-shape IPv6 answer of a KN-1811 on 5.1.10, on documentation addresses.
    const CAPTURED: &str =
        include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ipv6-conntrack.json");

    /// An IPv6 table of `count` TCP lines whose source ports run from 10 000.
    fn table(count: usize) -> Value {
        let lines: Vec<String> = (0..count)
            .map(|index| {
                let port = 10_000_usize.saturating_add(index);
                format!(
                    "TCP 6 src=[2001:db8::2] dst=[2001:db8::9] sport={port} dport=443 packets=1 bytes=60 src=[2001:db8::9] dst=[2001:db8::2] sport=443 dport={port} packets=1 bytes=60 [ASSURED] mark=0"
                )
            })
            .collect();
        json!({"ipv6": lines.join("\n")})
    }

    #[tokio::test]
    async fn the_captured_ipv6_table_reads_into_typed_rows() -> TestResult {
        let captured: Value = serde_json::from_str(CAPTURED)?;
        for firmware in PROFILES {
            let fixture =
                Fixture::spawn_with_show(firmware, [("ipv6/conntrack", captured.clone())]).await?;

            let page = read_page(fixture.context(), Family::Ipv6, 0).await?;

            assert_eq!((page.total, page.unread, page.rows.len()), (5, 0, 5));
            let first = page.rows.first().ok_or("no first row")?;
            assert_eq!(first.protocol, "TCP");
            assert_eq!(first.original.source.as_deref(), Some("2001:db8:0:1::10"));
            assert_eq!(first.original.destination_port, Some(443));
            assert_eq!(first.reply.bytes, Some(9_100));
            assert_eq!(first.state.as_deref(), Some("ASSURED"));
            assert_eq!(first.application.as_deref(), Some("web"));
            assert_eq!(first.interface.as_deref(), Some("Bridge0"));
            let states: Vec<Option<&str>> =
                page.rows.iter().map(|row| row.state.as_deref()).collect();
            assert_eq!(
                states,
                [
                    Some("ASSURED"),
                    Some("ASSURED"),
                    Some("ASSURED"),
                    Some("UNREPLIED"),
                    Some("UNREPLIED")
                ]
            );
            let icmp = page.rows.last().ok_or("no last row")?;
            assert_eq!(
                (icmp.protocol.as_str(), icmp.original.source_port),
                ("ICMPv6", None)
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// The router sends the whole table: kcc asks without a query and cuts 200, 200 and the
    /// rest, with the total of every page the whole table.
    #[tokio::test]
    async fn the_whole_table_is_paged_by_kcc() -> TestResult {
        let fixture =
            Fixture::spawn_with_show(Firmware::V5_1, [("ipv6/conntrack", table(450))]).await?;

        let first = read_page(fixture.context(), Family::Ipv6, 0).await?;
        let third = read_page(fixture.context(), Family::Ipv6, PAGE_SIZE * 2).await?;
        let past = read_page(fixture.context(), Family::Ipv6, PAGE_SIZE * 3).await?;

        assert_eq!(
            (first.rows.len(), third.rows.len(), past.rows.len()),
            (200, 50, 0)
        );
        assert_eq!((first.total, third.total, past.total), (450, 450, 450));
        assert_eq!(
            third.rows.first().and_then(|row| row.original.source_port),
            Some(10_400),
            "the third page starts at row 401"
        );
        let reads: Vec<_> = fixture
            .handle()
            .request_log()
            .into_iter()
            .filter(|request| request.path() == "/rci/show/ipv6/conntrack")
            .collect();
        assert_eq!(reads.len(), 3);
        assert!(reads.iter().all(|request| request.query().is_empty()));
        fixture.shutdown().await?;
        Ok(())
    }

    /// A line that is not a connection is counted as unread and never shown; the rest read.
    #[tokio::test]
    async fn a_line_that_does_not_read_is_counted_not_shown() -> TestResult {
        let text = "TCP 6 src=[2001:db8::2] dst=[2001:db8::9] sport=1 dport=2 packets=1 bytes=1 src=[2001:db8::9] dst=[2001:db8::2] sport=2 dport=1 packets=1 bytes=1\n\nsomething else entirely\nUDP 17 src=[2001:db8::2] dst=[2001:db8::9] sport=3 dport=4 packets=1 bytes=1 src=[2001:db8::9] dst=[2001:db8::2] sport=4 dport=3 packets=1 bytes=1\n";
        let fixture =
            Fixture::spawn_with_show(Firmware::V5_1, [("ipv6/conntrack", json!({"ipv6": text}))])
                .await?;

        let page = read_page(fixture.context(), Family::Ipv6, 0).await?;

        assert_eq!((page.total, page.unread, page.rows.len()), (2, 1, 2));
        fixture.shutdown().await?;
        Ok(())
    }

    /// The IPv4 table (an assumed shape) reads from the member `ip`, in plain addresses.
    #[tokio::test]
    async fn the_assumed_ipv4_table_reads_plain_addresses() -> TestResult {
        let text = "TCP 6 src=192.0.2.10 dst=198.51.100.7 sport=5000 dport=80 packets=3 bytes=300 src=198.51.100.7 dst=192.0.2.10 sport=80 dport=5000 packets=2 bytes=900 [ASSURED] mark=0 ifl=Bridge0";
        let fixture =
            Fixture::spawn_with_show(Firmware::V5_1, [("ip/conntrack", json!({"ip": text}))])
                .await?;

        let page = read_page(fixture.context(), Family::Ipv4, 0).await?;

        let row = page.rows.first().ok_or("no row")?;
        assert_eq!(row.original.source.as_deref(), Some("192.0.2.10"));
        assert_eq!(row.reply.source_port, Some(80));
        assert_eq!(
            page.sessions()
                .rows
                .first()
                .and_then(|found| found.fields.get("src")),
            Some(&json!("192.0.2.10"))
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// An answer that is not a text table is refused as unreadable, and a router that lacks
    /// the table answers its error.
    #[tokio::test]
    async fn an_answer_that_is_not_a_text_table_is_refused() -> TestResult {
        for answer in [
            json!([{"src": "x"}]),
            json!({"ipv6": 5_u8, "other": 1_u8}),
            json!(7_u8),
        ] {
            let fixture =
                Fixture::spawn_with_show(Firmware::V5_1, [("ipv6/conntrack", answer.clone())])
                    .await?;

            let outcome = read_page(fixture.context(), Family::Ipv6, 0).await;

            assert!(
                matches!(outcome, Err(DomainError::UnreadableAnswer(_))),
                "{answer}: {outcome:?}"
            );
            fixture.shutdown().await?;
        }
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        let absent = read_page(fixture.context(), Family::Ipv6, 0).await;
        assert!(matches!(absent, Err(DomainError::Rci(_))), "{absent:?}");
        fixture.shutdown().await?;
        Ok(())
    }
}
