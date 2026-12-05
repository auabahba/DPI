//! The `dpi.check/1` document, as the window reads it.
//!
//! The window is a renderer, not a second collector: it runs
//! `dpi check --json` and draws the document that comes back. Nothing here
//! touches the kernel, the agent socket or a model, so the window cannot show
//! anything the command line could not print.

use serde::Deserialize;

/// The only schema this window understands.
pub const SCHEMA: &str = "dpi.check/1";

/// One `dpi check --json` document.
#[derive(Debug, Clone, Deserialize)]
pub struct Document {
    pub schema: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub evidence: Vec<EvidenceLine>,
    pub inference: Inference,
}

/// A finding: the detector id already carries the detector name.
#[derive(Debug, Clone, Deserialize)]
pub struct Finding {
    pub id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub layer: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// One numbered line of the redacted evidence pack.
#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceLine {
    pub id: String,
    pub text: String,
}

/// What the local model did, in the same shape in every state.
#[derive(Debug, Clone, Deserialize)]
pub struct Inference {
    #[serde(default)]
    pub state: String,
    /// Present only when `state` is `unavailable`.
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default)]
    pub duplicates: usize,
    #[serde(default)]
    pub rejected: Vec<Rejection>,
    /// Present only when the check call failed: "no check" and "the check call
    /// did not answer" are different facts and stay different here.
    #[serde(default)]
    pub checks_unavailable: Option<String>,
}

/// A model sentence. Always `speculative`, and never a finding.
#[derive(Debug, Clone, Deserialize)]
pub struct Hypothesis {
    pub text: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    /// The one command the model offered next, if it offered one.
    #[serde(default)]
    pub check: Option<String>,
}

/// A line the parser refused, with the reason it gave.
#[derive(Debug, Clone, Deserialize)]
pub struct Rejection {
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub line: String,
}

impl Document {
    /// Parses one document, refusing anything that is not `dpi.check/1`.
    ///
    /// The schema is checked rather than assumed: a window that silently drew
    /// an older document would be showing a diagnosis that no longer means
    /// what it says.
    pub fn parse(bytes: &[u8]) -> Result<Document, String> {
        let document: Document = serde_json::from_slice(bytes).map_err(|error| {
            format!("the run did not print a {SCHEMA} document: {error}")
        })?;
        if document.schema != SCHEMA {
            return Err(format!(
                "unsupported schema {:?}: this window reads {SCHEMA}",
                document.schema
            ));
        }
        Ok(document)
    }

    /// The pack's summary line, split into `(source, state)` pairs.
    ///
    /// `dpi` writes it as one line — `sources sockets=ok udp=ok … dns=unavailable`
    /// — and the window shows that line rather than rebuilding a source table:
    /// it is the same text the model was shown, so what the reader sees and
    /// what the model saw cannot drift apart.
    pub fn sources(&self) -> Vec<(String, String)> {
        let Some(line) = self
            .evidence
            .iter()
            .find(|line| line.text.starts_with("sources "))
        else {
            return Vec::new();
        };
        line.text["sources ".len()..]
            .split_whitespace()
            .filter_map(|pair| pair.split_once('='))
            .map(|(name, state)| (name.to_owned(), state.to_owned()))
            .collect()
    }

    /// The pack line a citation names, for showing it in full.
    pub fn evidence_text(&self, id: &str) -> Option<&str> {
        self.evidence
            .iter()
            .find(|line| line.id == id)
            .map(|line| line.text.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two findings, a six-line pack and one accepted hypothesis with a check,
    /// one rejection and one collapsed duplicate: the shape a real run prints.
    const DOCUMENT: &str = r#"{
      "schema": "dpi.check/1",
      "findings": [
        {
          "id": "udp.neighbour_unresolved:vpn:wireguard@10.43.0.0",
          "severity": "critical",
          "layer": "first_hop",
          "confidence": "likely",
          "summary": "the next hop for vpn:wireguard@10.43.0.0 never resolved its link-layer address",
          "evidence": ["kernel_event neighbour.state=failed", "kernel_event route.lookup=unicast"]
        },
        {
          "id": "tcp.syn_blackhole:tcp/51820",
          "severity": "critical",
          "layer": "path",
          "confidence": "likely",
          "summary": "9 SYN retransmissions with no SYN-ACK",
          "evidence": ["reading tcp.tcpi_total_retrans=9"]
        }
      ],
      "evidence": [
        {"id": "E1", "text": "sources sockets=ok udp=ok routes=ok neighbours=ok wireguard=ok dns=unavailable"},
        {"id": "E2", "text": "tcp SYN_SENT peer=tcp/51820 retrans=9"},
        {"id": "E3", "text": "udp vpn:wireguard@10.43.0.0 routed=yes neighbour=failed"}
      ],
      "inference": {
        "state": "ok",
        "hypotheses": [
          {
            "text": "The WireGuard connection is not routing packets correctly.",
            "confidence": "speculative",
            "evidence": ["E3"],
            "check": "ip route show"
          },
          {
            "text": "The DNS service is unavailable.",
            "confidence": "speculative",
            "evidence": ["E1"],
            "check": null
          }
        ],
        "duplicates": 1,
        "rejected": [
          {"reason": "CHECK line without an accepted hypothesis above it", "line": "ip route show"}
        ]
      }
    }"#;

    #[test]
    fn reads_a_run_with_findings_and_an_accepted_hypothesis() {
        let document = Document::parse(DOCUMENT.as_bytes()).expect("parses");
        assert_eq!(document.findings.len(), 2);
        assert_eq!(document.findings[1].id, "tcp.syn_blackhole:tcp/51820");
        assert_eq!(document.findings[1].confidence, "likely");
        assert_eq!(document.evidence.len(), 3);
        assert_eq!(document.inference.state, "ok");
        assert_eq!(document.inference.hypotheses.len(), 2);
        assert_eq!(
            document.inference.hypotheses[0].check.as_deref(),
            Some("ip route show")
        );
        assert_eq!(document.inference.hypotheses[1].check, None);
        assert_eq!(document.inference.duplicates, 1);
        assert_eq!(document.inference.rejected.len(), 1);
        assert_eq!(document.inference.rejected[0].reason, "CHECK line without an accepted hypothesis above it");
    }

    #[test]
    fn reads_the_source_line_as_pairs() {
        let document = Document::parse(DOCUMENT.as_bytes()).expect("parses");
        let sources = document.sources();
        assert_eq!(sources.len(), 6);
        assert_eq!(sources[0], ("sockets".to_owned(), "ok".to_owned()));
        assert_eq!(sources[5], ("dns".to_owned(), "unavailable".to_owned()));
    }

    #[test]
    fn a_pack_without_a_source_line_reports_no_sources() {
        let text = r#"{
          "schema": "dpi.check/1",
          "findings": [],
          "evidence": [{"id": "E1", "text": "neighbour 10.42.0.0 dev=dpi-host state=permanent"}],
          "inference": {"state": "not_run", "hypotheses": [], "duplicates": 0, "rejected": []}
        }"#;
        let document = Document::parse(text.as_bytes()).expect("parses");
        assert!(document.sources().is_empty());
        assert!(document.findings.is_empty());
        assert_eq!(document.inference.state, "not_run");
        assert!(document.inference.hypotheses.is_empty());
    }

    #[test]
    fn reads_an_unavailable_model_and_a_failed_check_call() {
        let text = r#"{
          "schema": "dpi.check/1",
          "findings": [],
          "evidence": [],
          "inference": {
            "state": "ok",
            "hypotheses": [{"text": "one", "confidence": "speculative", "evidence": ["E1"], "check": null}],
            "duplicates": 0,
            "rejected": [],
            "checks_unavailable": "the check call timed out after 60s"
          }
        }"#;
        let document = Document::parse(text.as_bytes()).expect("parses");
        assert_eq!(
            document.inference.checks_unavailable.as_deref(),
            Some("the check call timed out after 60s")
        );

        let unavailable = r#"{
          "schema": "dpi.check/1",
          "findings": [],
          "evidence": [],
          "inference": {"state": "unavailable", "detail": "could not be started", "hypotheses": [], "duplicates": 0, "rejected": []}
        }"#;
        let document = Document::parse(unavailable.as_bytes()).expect("parses");
        assert_eq!(document.inference.state, "unavailable");
        assert_eq!(
            document.inference.detail.as_deref(),
            Some("could not be started")
        );
    }

    #[test]
    fn refuses_a_document_from_another_schema() {
        let text = r#"{"schema": "dpi.check/2", "findings": [], "evidence": [], "inference": {"state": "not_run"}}"#;
        let error = Document::parse(text.as_bytes()).expect_err("refuses");
        assert!(error.contains("dpi.check/1"), "{error}");
    }

    #[test]
    fn refuses_whatever_is_not_json() {
        let error = Document::parse(b"dpi: not found\n").expect_err("refuses");
        assert!(error.contains("dpi.check/1"), "{error}");
    }

    #[test]
    fn a_citation_resolves_to_its_pack_line() {
        let document = Document::parse(DOCUMENT.as_bytes()).expect("parses");
        assert_eq!(
            document.evidence_text("E3"),
            Some("udp vpn:wireguard@10.43.0.0 routed=yes neighbour=failed")
        );
        assert_eq!(document.evidence_text("E99"), None);
    }
}
