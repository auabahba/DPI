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

    let echoed: Vec<&str> = parsed
        .rejections
        .iter()
        .map(|rejection| rejection.line())
        .collect();
    assert!(echoed.contains(&"CHECK H4: wg show"), "echoed {echoed:?}");
    assert!(echoed.contains(&"CHECK X: ip route"), "echoed {echoed:?}");
    assert!(echoed.contains(&"CHECK H2: ss -tn"), "echoed {echoed:?}");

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
