//! Tests for the parser beside `hypothesis.rs`.

use super::*;

fn pack() -> EvidencePack {
    EvidencePack::new(vec![
        "tcp SYN_SENT vpn:wireguard retrans=6".to_owned(),
        "udp vpn:wireguard@203.0.113.0 neighbour=incomplete".to_owned(),
    ])
}

fn parse(reply: &str) -> Reply {
    parse_reply(reply, &pack())
}

#[test]
fn a_valid_reply_becomes_a_speculative_hypothesis() {
    let reply = parse("HYPOTHESIS: the SYN is filtered [evidence: E1]");
    assert_eq!(reply.duplicates(), 0);
    assert_eq!(reply.hypotheses().len(), 1);
    let hypothesis = &reply.hypotheses()[0];
    assert_eq!(hypothesis.confidence(), Confidence::Speculative);
    assert_eq!(hypothesis.text(), "the SYN is filtered");
    assert_eq!(hypothesis.evidence().len(), 1);
    assert_eq!(hypothesis.evidence()[0].to_string(), "E1");
    assert_eq!(hypothesis.to_string(), "the SYN is filtered [E1]");
    assert!(reply.rejections().is_empty());
}

#[test]
fn prose_around_the_answer_is_ignored() {
    let reply = parse(
        "Sure, here is my analysis.\n\nHYPOTHESIS: the tunnel peer is silent [evidence: E2]\nThanks!",
    );
    assert_eq!(reply.hypotheses().len(), 1);
    assert!(reply.rejections().is_empty());
}

#[test]
fn a_line_without_evidence_is_rejected() {
    let reply = parse("HYPOTHESIS: something is wrong");
    assert!(reply.hypotheses().is_empty());
    assert_eq!(reply.rejections().len(), 1);
    assert!(reply.rejections()[0]
        .to_string()
        .starts_with("missing evidence"));
}

#[test]
fn a_citation_outside_the_pack_is_rejected() {
    let reply = parse("HYPOTHESIS: invented [evidence: E9]");
    assert!(reply.hypotheses().is_empty());
    assert_eq!(reply.rejections().len(), 1);
    assert!(reply.rejections()[0]
        .to_string()
        .contains("unknown evidence id \"E9\""));
}

#[test]
fn a_malformed_citation_is_rejected() {
    for line in [
        "HYPOTHESIS: x [evidence: E01]",
        "HYPOTHESIS: x [evidence: e1]",
        "HYPOTHESIS: x [evidence: 1]",
    ] {
        let reply = parse(line);
        assert!(reply.hypotheses().is_empty(), "expected {line:?} to fail");
        assert!(reply.rejections()[0]
            .to_string()
            .starts_with("malformed evidence id"));
    }
}

#[test]
fn exact_duplicates_are_collapsed_and_counted() {
    let reply = parse(
        "HYPOTHESIS: the SYN is filtered [evidence: E1]\n\
         HYPOTHESIS: the SYN is filtered [evidence: E1]\n\
         HYPOTHESIS: the SYN is filtered [evidence: E1]",
    );
    assert_eq!(reply.hypotheses().len(), 1);
    assert_eq!(reply.duplicates(), 2);
    assert!(reply.rejections().is_empty());
}

#[test]
fn the_same_sentence_with_different_citations_is_kept() {
    let reply = parse(
        "HYPOTHESIS: the path drops it [evidence: E1]\n\
         HYPOTHESIS: the path drops it [evidence: E2]",
    );
    assert_eq!(reply.hypotheses().len(), 2);
    assert_eq!(reply.duplicates(), 0);
}

#[test]
fn duplicates_do_not_spend_the_hypothesis_budget() {
    let mut reply = String::new();
    for _ in 0..MAX_HYPOTHESES + 3 {
        reply.push_str("HYPOTHESIS: the same line [evidence: E1]\n");
    }
    let parsed = parse(&reply);
    assert_eq!(parsed.hypotheses().len(), 1);
    assert_eq!(parsed.duplicates(), MAX_HYPOTHESES + 2);
    assert!(parsed.rejections().is_empty());
}

#[test]
fn the_hypothesis_budget_is_enforced() {
    let mut reply = String::new();
    for index in 0..MAX_HYPOTHESES + 1 {
        reply.push_str(&format!("HYPOTHESIS: x {index} [evidence: E1]\n"));
    }
    let parsed = parse(&reply);
    assert_eq!(parsed.hypotheses().len(), MAX_HYPOTHESES);
    assert_eq!(parsed.rejections().len(), 1);
    assert!(parsed.rejections()[0]
        .to_string()
        .starts_with("more than 8 hypotheses"));
}

#[test]
fn citations_are_deduplicated_and_bounded() {
    let reply = parse("HYPOTHESIS: both layers [evidence: E2, E1, E2]");
    assert_eq!(reply.hypotheses()[0].evidence().len(), 2);
    assert_eq!(reply.hypotheses()[0].evidence()[0].to_string(), "E2");
    assert_eq!(reply.hypotheses()[0].evidence()[1].to_string(), "E1");

    let wide = EvidencePack::new(
        (0..10)
            .map(|index| format!("line {index}"))
            .collect::<Vec<_>>(),
    );
    let cited: Vec<String> = (1..=MAX_CITATIONS + 1)
        .map(|index| format!("E{index}"))
        .collect();
    let too_many = parse_reply(
        &format!("HYPOTHESIS: too broad [evidence: {}]", cited.join(", ")),
        &wide,
    );
    assert!(too_many.rejections()[0]
        .to_string()
        .starts_with("more than 8 citations"));
}

#[test]
fn a_bracket_in_the_sentence_does_not_hide_the_citations() {
    let reply = parse("HYPOTHESIS: the [evidence] marker appears twice [evidence: E1]");
    assert_eq!(reply.hypotheses().len(), 1);
    assert_eq!(
        reply.hypotheses()[0].text(),
        "the [evidence] marker appears twice"
    );
    assert_eq!(reply.hypotheses()[0].evidence().len(), 1);
}

#[test]
fn a_check_line_attaches_to_the_hypothesis_above_it() {
    let reply = parse(
        "HYPOTHESIS: the SYN is filtered [evidence: E1]\n\
         CHECK: ss -tn state syn-sent\n\
         HYPOTHESIS: the peer is silent [evidence: E2]",
    );
    assert_eq!(reply.hypotheses().len(), 2);
    assert_eq!(reply.hypotheses()[0].check(), Some("ss -tn state syn-sent"));
    assert_eq!(reply.hypotheses()[1].check(), None);
    assert!(reply.rejections().is_empty());
}

#[test]
fn a_check_without_an_accepted_hypothesis_is_rejected() {
    for text in [
        "CHECK: ip neigh show",
        "HYPOTHESIS: invented [evidence: E9]\nCHECK: ip neigh show",
        "HYPOTHESIS: the SYN is filtered [evidence: E1]\n\
         HYPOTHESIS: the SYN is filtered [evidence: E1]\nCHECK: ip neigh show",
    ] {
        let reply = parse(text);
        assert!(
            reply
                .hypotheses()
                .iter()
                .all(|hypothesis| hypothesis.check().is_none()),
            "unexpected check in {text:?}"
        );
        assert!(
            reply
                .rejections()
                .iter()
                .any(|rejection| rejection
                    .to_string()
                    .starts_with("CHECK line without an accepted hypothesis")),
            "expected a refused CHECK in {text:?}"
        );
    }
}

#[test]
fn a_second_check_for_one_hypothesis_is_rejected() {
    let reply = parse(
        "HYPOTHESIS: the SYN is filtered [evidence: E1]\n\
         CHECK: ip neigh show\nCHECK: ss -tn",
    );
    assert_eq!(reply.hypotheses()[0].check(), Some("ip neigh show"));
    assert_eq!(reply.rejections().len(), 1);
    assert!(reply.rejections()[0]
        .to_string()
        .starts_with("second CHECK line for the same hypothesis"));
}

#[test]
fn an_empty_or_oversized_check_is_refused_whole() {
    let empty = parse("HYPOTHESIS: x [evidence: E1]\nCHECK:   ");
    assert_eq!(empty.hypotheses()[0].check(), None);
    assert!(empty.rejections()[0]
        .to_string()
        .starts_with("empty CHECK line"));

    let long = parse(&format!(
        "HYPOTHESIS: x [evidence: E1]\nCHECK: {}",
        "x".repeat(MAX_CHECK_CHARS + 1)
    ));
    assert_eq!(long.hypotheses()[0].check(), None);
    assert!(long.rejections()[0]
        .to_string()
        .starts_with("CHECK longer than"));
}

#[test]
fn a_repeated_claim_takes_its_check_with_it() {
    let reply = parse(
        "HYPOTHESIS: the SYN is filtered [evidence: E1]\nCHECK: ip neigh show\n\
         HYPOTHESIS: the SYN is filtered [evidence: E1]\nCHECK: ss -tn",
    );
    assert_eq!(reply.hypotheses().len(), 1);
    assert_eq!(reply.duplicates(), 1);
    assert_eq!(reply.hypotheses()[0].check(), Some("ip neigh show"));
}

#[test]
fn the_check_reply_is_matched_by_number_and_refused_when_impossible() {
    let parsed = parse_checks(
        "CHECK H2: ip neigh show\n\
         CHECK H4: wg show\n\
         CHECK H2: ss -tn\n\
         CHECK X: ip route\n\
         CHECK H1:\n\
         CHECK H3: probe",
        3,
    );
    assert_eq!(parsed.checks[1].as_deref(), Some("ip neigh show"));
    assert_eq!(parsed.checks[2].as_deref(), Some("probe"));
    assert_eq!(parsed.checks[0], None);
    let reasons: Vec<String> = parsed
        .rejections
        .iter()
        .map(|rejection| rejection.reason().to_string())
        .collect();
    assert!(reasons
        .iter()
        .any(|reason| reason.starts_with("CHECK for an unknown hypothesis \"H4\"")));
    assert!(reasons
        .iter()
        .any(|reason| reason.starts_with("second CHECK line")));
    assert!(reasons
        .iter()
        .any(|reason| reason.starts_with("malformed CHECK label \"X\"")));
    assert!(reasons
        .iter()
        .any(|reason| reason.starts_with("empty CHECK line")));

    let long = parse_checks(
        &format!("CHECK H1: {}", "x".repeat(MAX_CHECK_CHARS + 1)),
        1,
    );
    assert_eq!(long.checks[0], None);
    assert!(long.rejections[0]
        .reason()
        .to_string()
        .starts_with("CHECK longer than"));
}

#[test]
fn text_is_collapsed_and_shortened() {
    let reply = parse(&format!(
        "HYPOTHESIS:   spaced\tout {} [evidence: E1]",
        "x".repeat(400)
    ));
    let text = reply.hypotheses()[0].text();
    assert!(text.starts_with("spaced out"));
    assert_eq!(text.chars().count(), MAX_TEXT_CHARS);
}

#[test]
fn every_refused_check_echoes_the_line_the_model_sent() {
    // Both calls refuse a CHECK line for the same reasons, and every refusal
    // repeats the whole line, prefix included, so the report shows what the
    // model wrote instead of a bare command. Only the echo limit may shorten
    // it, and even then the prefix is what survives.
    let shortened = |prefix: &str| -> String {
        format!(
            "{prefix}{}…",
            "x".repeat(MAX_REJECTION_CHARS - prefix.chars().count() - 1)
        )
    };
    let too_long = |prefix: &str| -> String {
        format!("{prefix}{}", "x".repeat(MAX_CHECK_CHARS + 1))
    };

    // (second call?, reply, reason prefix, echoed line)
    let cases: [(bool, String, &str, String); 10] = [
        // The first reply attaches a `CHECK:` line to the hypothesis above it.
        (
            false,
            "CHECK: ip neigh show".to_owned(),
            "CHECK line without an accepted hypothesis",
            "CHECK: ip neigh show".to_owned(),
        ),
        (
            false,
            "HYPOTHESIS: x [evidence: E1]\nCHECK:   ".to_owned(),
            "empty CHECK line",
            "CHECK:".to_owned(),
        ),
        (
            false,
            format!("HYPOTHESIS: x [evidence: E1]\n{}", too_long("CHECK: ")),
            "CHECK longer than",
            shortened("CHECK: "),
        ),
        (
            false,
            "HYPOTHESIS: x [evidence: E1]\nCHECK: ip neigh show\nCHECK: ss -tn".to_owned(),
            "second CHECK line",
            "CHECK: ss -tn".to_owned(),
        ),
        // The check reply numbers each line, so it has two more ways to fail.
        (
            true,
            "CHECK H1 ip neigh show".to_owned(),
            "malformed CHECK label",
            "CHECK H1 ip neigh show".to_owned(),
        ),
        (
            true,
            "CHECK X: ip route".to_owned(),
            "malformed CHECK label",
            "CHECK X: ip route".to_owned(),
        ),
        (
            true,
            "CHECK H4: wg show".to_owned(),
            "CHECK for an unknown hypothesis",
            "CHECK H4: wg show".to_owned(),
        ),
        (
            true,
            "CHECK H1:".to_owned(),
            "empty CHECK line",
            "CHECK H1:".to_owned(),
        ),
        (
            true,
            too_long("CHECK H1: "),
            "CHECK longer than",
            shortened("CHECK H1: "),
        ),
        (
            true,
            "CHECK H1: ip neigh show\nCHECK H1: ss -tn".to_owned(),
            "second CHECK line",
            "CHECK H1: ss -tn".to_owned(),
        ),
    ];

    for (second_call, reply, reason, echoed) in cases {
        let refusals: Vec<(String, String)> = if second_call {
            parse_checks(&reply, 2)
                .rejections
                .iter()
                .map(|rejection| (rejection.reason().to_string(), rejection.line().to_owned()))
                .collect()
        } else {
            parse(&reply)
                .rejections()
                .iter()
                .map(|rejection| (rejection.reason().to_string(), rejection.line().to_owned()))
                .collect()
        };
        assert_eq!(refusals.len(), 1, "one refusal expected in {reply:?}");
        assert!(
            refusals[0].0.starts_with(reason),
            "expected {reason:?} in {reply:?}, got {:?}",
            refusals[0].0
        );
        assert_eq!(refusals[0].1, echoed, "echoed line in {reply:?}");
    }
}
