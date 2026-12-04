//! Stable JSON output for `dpi check --json`.
//!
//! Two runs are compared by diffing the document, so it holds only what a
//! comparison needs: the findings, the evidence pack their citations refer
//! to, and what the local model answered. Timestamps, capabilities and the
//! text report's source table are left out: they change between runs
//! without saying anything about the diagnosis.

use std::fmt::Write as _;

use dpi_core::evidence::EvidencePack;
use dpi_core::hypothesis::Reply;
use dpi_core::Finding;

use crate::render::evidence_summary;

/// Bumped only when a field changes meaning or disappears.
pub const SCHEMA: &str = "dpi.check/1";

/// What the local model did, if it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inference {
    /// No `--model-cmd` was given.
    NotRun,
    /// The command answered and its reply was parsed against the pack.
    Ok(Reply),
    /// The command failed, timed out or could not be started.
    Unavailable(String),
}

/// The document, ending with a newline.
pub fn report(findings: &[Finding], pack: &EvidencePack, inference: &Inference) -> String {
    let findings: Vec<Json> = findings.iter().map(finding).collect();
    let evidence: Vec<Json> = pack
        .entries()
        .iter()
        .map(|entry| {
            Json::Object(vec![
                ("id", Json::String(entry.id().to_string())),
                ("text", Json::String(entry.text().to_owned())),
            ])
        })
        .collect();

    let document = Json::Object(vec![
        ("schema", Json::String(SCHEMA.to_owned())),
        ("findings", Json::Array(findings)),
        ("evidence", Json::Array(evidence)),
        ("inference", inference_section(inference)),
    ]);
    let mut out = document.render(0);
    out.push('\n');
    out
}

/// The finding id already starts with the detector (`tcp.syn_blackhole:…`),
/// so only the qualifiers and the evidence are repeated.
fn finding(finding: &Finding) -> Json {
    let evidence: Vec<Json> = finding
        .evidence()
        .iter()
        .map(|evidence| Json::String(evidence_summary(evidence)))
        .collect();
    Json::Object(vec![
        ("id", Json::String(finding.id().to_string())),
        (
            "severity",
            Json::String(finding.severity().as_str().to_owned()),
        ),
        ("layer", Json::String(finding.layer().as_str().to_owned())),
        (
            "confidence",
            Json::String(finding.confidence().as_str().to_owned()),
        ),
        ("summary", Json::String(finding.summary().to_owned())),
        ("evidence", Json::Array(evidence)),
    ])
}

/// The inference section: hypotheses, duplicates and rejections keep the same
/// shape in every state, so a diff never has to special-case a missing run.
fn inference_section(outcome: &Inference) -> Json {
    let empty = || Json::Array(Vec::new());
    match outcome {
        Inference::NotRun => Json::Object(vec![
            ("state", Json::String("not_run".to_owned())),
            ("hypotheses", empty()),
            ("duplicates", Json::Number(0)),
            ("rejected", empty()),
        ]),
        Inference::Unavailable(detail) => Json::Object(vec![
            ("state", Json::String("unavailable".to_owned())),
            ("detail", Json::String(detail.clone())),
            ("hypotheses", empty()),
            ("duplicates", Json::Number(0)),
            ("rejected", empty()),
        ]),
        Inference::Ok(reply) => {
            let hypotheses = reply
                .hypotheses()
                .iter()
                .map(|hypothesis| {
                    let evidence = hypothesis
                        .evidence()
                        .iter()
                        .map(|id| Json::String(id.to_string()))
                        .collect();
                    let check = match hypothesis.check() {
                        Some(check) => Json::String(check.to_owned()),
                        None => Json::Null,
                    };
                    Json::Object(vec![
                        ("text", Json::String(hypothesis.text().to_owned())),
                        (
                            "confidence",
                            Json::String(hypothesis.confidence().as_str().to_owned()),
                        ),
                        ("evidence", Json::Array(evidence)),
                        ("check", check),
                    ])
                })
                .collect();
            let rejected = reply
                .rejections()
                .iter()
                .map(|rejection| {
                    Json::Object(vec![
                        ("reason", Json::String(rejection.reason().to_string())),
                        ("line", Json::String(rejection.line().to_owned())),
                    ])
                })
                .collect();
            let mut fields = vec![
                ("state", Json::String("ok".to_owned())),
                ("hypotheses", Json::Array(hypotheses)),
                ("duplicates", Json::Number(reply.duplicates())),
                ("rejected", Json::Array(rejected)),
            ];
            // Present only when the second call failed, so "no checks" and
            // "the check call did not answer" stay distinguishable.
            if let Some(detail) = reply.checks_failed() {
                fields.push(("checks_unavailable", Json::String(detail.to_owned())));
            }
            Json::Object(fields)
        }
    }
}

/// A minimal JSON value, indented so two runs can be compared line by line.
enum Json {
    String(String),
    Number(usize),
    Null,
    Array(Vec<Json>),
    Object(Vec<(&'static str, Json)>),
}

impl Json {
    fn render(&self, indent: usize) -> String {
        match self {
            Json::String(value) => quote(value),
            Json::Number(value) => value.to_string(),
            Json::Null => "null".to_owned(),
            Json::Array(items) if items.is_empty() => "[]".to_owned(),
            Json::Array(items) => {
                let lines: Vec<String> = items
                    .iter()
                    .map(|item| format!("{}{}", pad(indent + 1), item.render(indent + 1)))
                    .collect();
                format!("[\n{}\n{}]", lines.join(",\n"), pad(indent))
            }
            Json::Object(fields) if fields.is_empty() => "{}".to_owned(),
            Json::Object(fields) => {
                let lines: Vec<String> = fields
                    .iter()
                    .map(|(key, value)| {
                        format!(
                            "{}{}: {}",
                            pad(indent + 1),
                            quote(key),
                            value.render(indent + 1)
                        )
                    })
                    .collect();
                format!("{{\n{}\n{}}}", lines.join(",\n"), pad(indent))
            }
        }
    }
}

fn pad(indent: usize) -> String {
    "  ".repeat(indent)
}

fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", character as u32);
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use dpi_core::hypothesis::parse_reply;
    use dpi_core::{
        Confidence, DetectorId, EvidenceClass, EvidenceRef, FindingId, Layer, Severity, Timestamp,
    };

    fn finding() -> Finding {
        Finding::new(
            FindingId::new("udp.neighbour_unresolved:vpn:wireguard@203.0.113.0").expect("id"),
            DetectorId::new("udp.neighbour_unresolved").expect("detector"),
            Severity::Critical,
            Layer::FirstHop,
            Confidence::from_evidence(EvidenceClass::Inferred),
            "the next hop never resolved",
            vec![EvidenceRef::Reading {
                key: "neighbour.state".to_owned(),
                value: 0.0,
                at: Timestamp::from_secs(1),
            }],
            Timestamp::from_secs(1),
        )
        .expect("finding")
    }

    fn pack() -> EvidencePack {
        EvidencePack::new(vec!["udp vpn neighbour=failed".to_owned()])
    }

    #[test]
    fn a_clean_report_is_the_stable_skeleton() {
        let rendered = report(&[], &pack(), &Inference::NotRun);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines[0], "{");
        assert_eq!(lines[1], "  \"schema\": \"dpi.check/1\",");
        assert!(rendered.contains("\"findings\": []"));
        assert!(rendered.contains("\"state\": \"not_run\""));
        assert!(rendered.contains("\"hypotheses\": []"));
        assert!(rendered.contains("\"duplicates\": 0"));
        assert!(rendered.ends_with("}\n"));
    }

    #[test]
    fn findings_and_hypotheses_keep_their_ids_and_evidence() {
        let reply = parse_reply(
            "HYPOTHESIS: the hop is dead [evidence: E1]\n\
             HYPOTHESIS: invented [evidence: E9]",
            &pack(),
        );
        let rendered = report(&[finding()], &pack(), &Inference::Ok(reply));

        let compact = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(compact.contains(
            "\"id\": \"udp.neighbour_unresolved:vpn:wireguard@203.0.113.0\""
        ));
        assert!(compact.contains("\"severity\": \"critical\""));
        assert!(compact.contains("\"confidence\": \"likely\""));
        assert!(compact.contains("\"text\": \"the hop is dead\""));
        assert!(compact.contains("\"evidence\": [ \"E1\" ]"));
        assert!(compact.contains("\"duplicates\": 0"));
        assert!(compact.contains("\"check\": null"));
        assert!(compact.contains("reading neighbour.state=0"));
        assert!(compact.contains("\"reason\": \"unknown evidence id \\\"E9\\\""));
    }

    #[test]
    fn a_check_rides_with_its_hypothesis() {
        let reply = parse_reply(
            "HYPOTHESIS: the hop is dead [evidence: E1]\nCHECK: ip neigh show\n\
             HYPOTHESIS: the peer is silent [evidence: E1]",
            &pack(),
        );
        let rendered = report(&[], &pack(), &Inference::Ok(reply));
        let compact = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(compact.contains("\"check\": \"ip neigh show\""), "got {compact}");
        assert_eq!(rendered.matches("\"check\": null").count(), 1);
    }

    #[test]
    fn collapsed_duplicates_are_counted_in_the_section() {
        let reply = parse_reply(
            "HYPOTHESIS: the hop is dead [evidence: E1]\n\
             HYPOTHESIS: the hop is dead [evidence: E1]",
            &pack(),
        );
        let rendered = report(&[], &pack(), &Inference::Ok(reply));
        assert_eq!(rendered.matches("the hop is dead").count(), 1);
        assert!(rendered.contains("\"duplicates\": 1"));
    }

    #[test]
    fn a_missing_model_still_has_the_hypothesis_shape() {
        let rendered = report(
            &[],
            &pack(),
            &Inference::Unavailable("timed out".to_owned()),
        );
        assert!(rendered.contains("\"state\": \"unavailable\""));
        assert!(rendered.contains("\"detail\": \"timed out\""));
        assert!(rendered.contains("\"hypotheses\": []"));
    }

    #[test]
    fn strings_are_escaped() {
        assert_eq!(quote("plain"), "\"plain\"");
        assert_eq!(quote("a\"b\\c\n\t"), "\"a\\\"b\\\\c\\n\\t\"");
        assert_eq!(quote("\u{1}"), "\"\\u0001\"");
    }
}
