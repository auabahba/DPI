//! The local model, as a command the user runs.
//!
//! `dpi` itself contains no network code: it starts the command you pass to
//! `--model-cmd`, writes the prompt to its stdin and reads the reply from its
//! stdout. The runtime (llama.cpp, a local server wrapper, a script) is yours
//! and stays on this machine; the model reads the redacted evidence pack and
//! nothing else, and everything it answers is a hypothesis.
//!
//! The command is bounded: [`Config::timeout`] caps how long it may run, so a
//! model that never finishes cannot hang the diagnosis.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use dpi_core::evidence::EvidencePack;
use dpi_core::hypothesis::{self, Hypothesis, Reply};

/// How long the model may run when the caller does not set a timeout.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

pub struct Config {
    /// Shell command that reads the prompt on stdin and writes its answer
    /// on stdout.
    pub command: String,
    pub timeout: Duration,
}

/// Runs the local model over `pack` and parses what it answers.
///
/// The command runs twice: once for the hypotheses, and — only if any
/// survived — once more for a check per accepted hypothesis. Asking for the
/// check in the same reply cost the smaller model every citation, so the two
/// jobs are separate calls and each has [`Config::timeout`] of its own.
pub fn run(pack: &EvidencePack, config: &Config) -> Result<Reply, String> {
    let output = execute(&config.command, &prompt(pack), config.timeout)?;
    let mut reply = hypothesis::parse_reply(&output, pack);
    if reply.hypotheses().is_empty() {
        return Ok(reply);
    }
    let asked = checks_prompt(reply.hypotheses());
    let count = reply.hypotheses().len();
    match execute(&config.command, &asked, config.timeout) {
        Ok(output) => reply.attach_checks(hypothesis::parse_checks(&output, count)),
        // The hypotheses stand on their own; a failed second call is reported
        // rather than mistaken for "the model offered no checks".
        Err(detail) => reply.set_checks_failed(detail),
    }
    Ok(reply)
}

/// The exact text the model sees: the format is the contract the parser
/// enforces, and the pack is the only evidence it may cite.
pub fn prompt(pack: &EvidencePack) -> String {
    let mut prompt = String::new();
    prompt.push_str(
        "You are a local network diagnostic assistant. The evidence pack below comes from one Linux machine and is redacted: names are salted tokens (d:...), addresses keep only their network prefix, and ports appear as roles such as vpn:wireguard. Query names, payloads and secrets are not included.\n\n",
    );
    prompt.push_str(
        "Write at most 8 lines, each citing at most three evidence ids. Every line must begin with the word HYPOTHESIS and a colon, then one sentence you write yourself about what is likely failing, and end with a bracketed citation list written exactly as [evidence: E1]. The citation list is the last thing on the line: nothing follows the closing bracket, not even a period, and no other reference such as [E1] appears in the sentence.\n\nName a value from the line you cite (a count, a state, a port role), say what that value implies for the connection, and name one next check a human can run. Use a value only from the line you cite: never borrow a state from another line. Do not hedge with \"might\", \"could\" or \"possibly\", do not describe the pack in general terms, and do not invent a value that is not in the pack.\n\nDo not copy the wording of these instructions and do not write angle brackets or placeholders: a line that only restates the format is useless. Cite only evidence ids that appear below, and only the ones that support the sentence. Everything you write is a speculation for a human to verify; it is never a confirmed finding.\n\nEvidence pack:\n",
    );
    for entry in pack.entries() {
        prompt.push_str(&format!("{}: {}\n", entry.id(), entry.text()));
    }
    prompt
}

/// The second call: it sees the accepted hypotheses, never the pack again, so
/// it cannot introduce a citation the first reply did not earn.
pub fn checks_prompt(hypotheses: &[Hypothesis]) -> String {
    let mut prompt = String::new();
    prompt.push_str(
        "These hypotheses were already written about one Linux machine's network evidence. For each one, write one line beginning CHECK H1, CHECK H2 and so on for its number, a colon, then one command a human can run next to test that hypothesis. Name every hypothesis exactly once, use only values that hypothesis names, cite nothing, and write nothing else.\n\n",
    );
    for (index, hypothesis) in hypotheses.iter().enumerate() {
        prompt.push_str(&format!("H{}: {}\n", index + 1, hypothesis.text()));
    }
    prompt
}

fn execute(command: &str, prompt: &str, timeout: Duration) -> Result<String, String> {
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        // A shell may fork the real model, so the whole group has to be
        // killable when the timeout fires.
        .process_group(0)
        .spawn()
        .map_err(|error| format!("cannot start the model: {error}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(error) = stdin
            .write_all(prompt.as_bytes())
            .and_then(|()| stdin.flush())
        {
            // A model that does not read stdin is not a failure by itself;
            // its exit status and output still decide.
            if error.kind() != std::io::ErrorKind::BrokenPipe {
                return Err(format!("the model did not read its prompt: {error}"));
            }
        }
    }

    // Reading on this thread would block until the model closes its stdout,
    // so a timeout could never fire. The reader thread always ends when the
    // pipe closes, including after `kill`.
    let reader = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        })
    });

    let deadline = Instant::now() + timeout;
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break Ok(()),
            Ok(Some(status)) => {
                let _ = child.kill();
                break Err(format!("the model exited with {status}"));
            }
            Ok(None) if Instant::now() >= deadline => {
                terminate(&mut child);
                break Err(format!(
                    "the model did not finish in {}ms",
                    timeout.as_millis()
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                terminate(&mut child);
                break Err(format!("cannot wait for the model: {error}"));
            }
        }
    };

    let output = reader
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    outcome.map(|()| output)
}

/// Kills the model's whole process group, not only the shell that started
/// it: the real runtime may be a grandchild that still holds the pipe.
fn terminate(child: &mut Child) {
    let pid = child.id() as i32;
    // SAFETY: `process_group(0)` made the child the leader of a group that
    // exists while it runs; a negative pid names that group, so this cannot
    // signal this process or another one's group.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use dpi_core::Confidence;

    fn pack() -> EvidencePack {
        EvidencePack::new(vec![
            "tcp SYN_SENT vpn:wireguard retrans=6".to_owned(),
            "udp vpn:wireguard@203.0.113.0 neighbour=incomplete".to_owned(),
        ])
    }

    #[test]
    fn the_prompt_carries_the_pack_and_the_format() {
        let prompt = prompt(&pack());
        assert!(prompt.contains("HYPOTHESIS"));
        assert!(prompt.contains("E1: tcp SYN_SENT"));
        assert!(prompt.contains("E2: udp vpn:wireguard@203.0.113.0"));
        assert!(prompt.contains("never a confirmed finding"));
    }

    #[test]
    fn the_prompt_asks_for_specific_sentences_not_hedges() {
        let prompt = prompt(&pack());
        assert!(prompt.contains("Name a value from the line you cite"));
        assert!(prompt.contains("name one next check a human can run"));
        assert!(prompt.contains("never borrow a state from another line"));
        assert!(prompt.contains("at most three evidence ids"));
        assert!(prompt.contains("end with a bracketed citation list"));
        assert!(prompt.contains("The citation list is the last thing on the line"));
        assert!(prompt.contains("Do not hedge"));
    }

    #[test]
    fn the_hypothesis_prompt_does_not_ask_for_a_separate_check_line() {
        // The wording that produced grounded sentences is restored: the check
        // is a second call, so this prompt must not describe its format.
        let prompt = prompt(&pack());
        assert!(!prompt.contains("CHECK"));
        assert!(!prompt.contains("line below each hypothesis"));
    }

    #[test]
    fn the_check_prompt_numbers_only_the_hypotheses() {
        let hypotheses = [
            hypothesis::parse_reply("HYPOTHESIS: the hop is dead [evidence: E1]", &pack())
                .hypotheses()[0]
                .clone(),
            hypothesis::parse_reply("HYPOTHESIS: the peer is silent [evidence: E2]", &pack())
                .hypotheses()[0]
                .clone(),
        ];
        let prompt = checks_prompt(&hypotheses);
        assert!(prompt.contains("CHECK H1"));
        assert!(prompt.contains("H1: the hop is dead\n"));
        assert!(prompt.contains("H2: the peer is silent\n"));
        // No pack, so no id the second call could cite.
        assert!(!prompt.contains("E1:"));
        assert!(!prompt.contains("E2:"));
    }

    #[test]
    fn a_second_call_puts_one_check_under_each_hypothesis() {
        let reply = run(
            &pack(),
            &Config {
                command: "prompt=$(cat); case \"$prompt\" in \
                          *'CHECK H1'*) printf 'CHECK H1: ss -tn state syn-sent\\nCHECK H2: ip neigh show\\n';; \
                          *) printf 'HYPOTHESIS: the SYN is filtered [evidence: E1]\\nHYPOTHESIS: the peer is silent [evidence: E2]\\n';; esac"
                    .to_owned(),
                timeout: Duration::from_secs(10),
            },
        )
        .expect("reply");
        assert_eq!(reply.hypotheses().len(), 2);
        assert_eq!(reply.hypotheses()[0].check(), Some("ss -tn state syn-sent"));
        assert_eq!(reply.hypotheses()[1].check(), Some("ip neigh show"));
        assert_eq!(reply.checks_failed(), None);
    }

    #[test]
    fn hypotheses_survive_a_failed_check_call() {
        let reply = run(
            &pack(),
            &Config {
                command: "prompt=$(cat); case \"$prompt\" in \
                          *'CHECK H1'*) exit 3;; \
                          *) printf 'HYPOTHESIS: the SYN is filtered [evidence: E1]\\n';; esac"
                    .to_owned(),
                timeout: Duration::from_secs(10),
            },
        )
        .expect("reply");
        assert_eq!(reply.hypotheses().len(), 1);
        assert_eq!(reply.hypotheses()[0].check(), None);
        let detail = reply.checks_failed().expect("reported");
        assert!(detail.contains("exited with"), "got {detail:?}");
    }

    #[test]
    fn no_hypothesis_means_no_second_call() {
        // A model that cites nothing must not run twice.
        let reply = run(
            &pack(),
            &Config {
                command: "prompt=$(cat); case \"$prompt\" in \
                          *'CHECK H1'*) exit 9;; \
                          *) printf 'HYPOTHESIS: invented [evidence: E9]\\n';; esac"
                    .to_owned(),
                timeout: Duration::from_secs(10),
            },
        )
        .expect("reply");
        assert!(reply.hypotheses().is_empty());
        assert_eq!(reply.checks_failed(), None);
    }

    #[test]
    fn the_prompt_has_no_copyable_placeholder_line() {
        let prompt = prompt(&pack());
        // A small model echoes an example line. There must be no example
        // HYPOTHESIS line and no angle-bracket placeholder to copy.
        assert!(!prompt.contains("HYPOTHESIS:"));
        assert!(!prompt.contains('<'));
        assert!(!prompt.contains('>'));
    }

    #[test]
    fn a_local_command_answers_over_its_stdin() {
        let reply = run(
            &pack(),
            &Config {
                command: "cat >/dev/null; printf 'HYPOTHESIS: the SYN is filtered [evidence: E1]\\n'"
                    .to_owned(),
                timeout: Duration::from_secs(10),
            },
        )
        .expect("reply");
        assert_eq!(reply.hypotheses().len(), 1);
        assert_eq!(reply.hypotheses()[0].confidence(), Confidence::Speculative);
        assert_eq!(reply.hypotheses()[0].evidence().len(), 1);
    }

    #[test]
    fn a_failing_command_is_an_error() {
        let error = run(
            &pack(),
            &Config {
                command: "exit 3".to_owned(),
                timeout: Duration::from_secs(10),
            },
        )
        .expect_err("must fail");
        assert!(error.contains("exited with"), "got {error:?}");
    }

    #[test]
    fn a_slow_model_times_out() {
        let started = Instant::now();
        let error = run(
            &pack(),
            &Config {
                command: "sleep 5".to_owned(),
                timeout: Duration::from_millis(150),
            },
        )
        .expect_err("must time out");
        assert!(error.contains("did not finish"), "got {error:?}");
        assert!(started.elapsed() < Duration::from_secs(4));
    }
}
