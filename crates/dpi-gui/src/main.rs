//! `dpi-gui` — one window over one `dpi check --json` document.
//!
//! The window is a renderer. Pressing **Run check** runs
//! `dpi check --json` (the `dpi` binary next to this one, `$DPI_BIN`, or `dpi`
//! on `PATH`) and draws the document it prints: the findings on the left, the
//! local model's hypotheses in their own narrower panel on the right, and the
//! redacted evidence pack behind one toggle.
//!
//! It deliberately has no watch loop: a run is a snapshot, the network facts
//! change no faster than a person can press the button again, and the slow
//! part of a run is the model, which the JSON document already records as
//! having taken its time. Nothing repaints until a run finishes or the window
//! is touched.
//!
//! Arguments after the binary name are passed through to `dpi check`, so the
//! window offers no controls for them: `--model-cmd`, `--agent`, `--redact`,
//! `--dns-window` and the rest stay the command line's business, and a text
//! field in the window can never become a way to run an arbitrary command as
//! "the model".

// The window is built for one platform on purpose: X11 and Wayland on an
// amd64 Linux kernel, with no other target in the build. Anything else fails
// here rather than at run time.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("dpi-gui is built for Linux on x86_64 only");

mod model;

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Color32, RichText};

use model::{Document, Finding, Hypothesis};

const TITLE: &str = "DPI Inspector";

fn main() -> eframe::Result<()> {
    // `--json` is this window's own contract and `--show-evidence` would print
    // the pack ahead of the document, so neither is passed through.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| arg != "--json" && arg != "--show-evidence")
        .collect();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([900.0, 560.0])
            .with_title(TITLE),
        ..Default::default()
    };

    let binary = locate_binary();
    eframe::run_native(
        TITLE,
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, binary, args)))),
    )
}

/// `$DPI_BIN`, then the `dpi` beside this executable, then `PATH`.
fn locate_binary() -> PathBuf {
    if let Ok(path) = std::env::var("DPI_BIN") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(directory) = exe.parent() {
            let beside = directory.join("dpi");
            if beside.is_file() {
                return beside;
            }
        }
    }
    PathBuf::from("dpi")
}

/// Wall-clock time for the "last run" note. UTC, so the window never claims a
/// local time it cannot compute without a timezone database.
fn clock() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
        % 86_400;
    format!(
        "{:02}:{:02}:{:02} UTC",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    )
}

struct App {
    binary: PathBuf,
    args: Vec<String>,
    sender: Sender<Result<Document, String>>,
    receiver: Receiver<Result<Document, String>>,
    running: bool,
    document: Option<Document>,
    error: Option<String>,
    last_run: Option<String>,
    show_evidence: bool,
}

impl App {
    fn new(_cc: &eframe::CreationContext<'_>, binary: PathBuf, args: Vec<String>) -> Self {
        let (sender, receiver) = channel();
        Self {
            binary,
            args,
            sender,
            receiver,
            running: false,
            document: None,
            error: None,
            last_run: None,
            show_evidence: false,
        }
    }

    /// Starts one run on a worker thread: the detectors read netlink and the
    /// model may run for a minute, neither of which may happen on the thread
    /// that draws the window.
    fn start_run(&mut self, context: &egui::Context) {
        if self.running {
            return;
        }
        self.running = true;
        self.error = None;

        let binary = self.binary.clone();
        let args = self.args.clone();
        let sender = self.sender.clone();
        let context = context.clone();
        std::thread::spawn(move || {
            let result = run_check(&binary, &args);
            let _ = sender.send(result);
            // The only repaint this window asks for: the thread just finished.
            context.request_repaint();
        });
    }

    fn settle(&mut self) {
        while let Ok(result) = self.receiver.try_recv() {
            self.running = false;
            match result {
                Ok(document) => {
                    self.document = Some(document);
                    self.error = None;
                    self.last_run = Some(clock());
                }
                Err(error) => self.error = Some(error),
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.settle();
        // Cloned before the panels take `ui`, so the worker thread can ask for
        // a repaint when it finishes.
        let context = ui.ctx().clone();

        egui::Panel::top("controls").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !self.running,
                        egui::Button::new(RichText::new("Run check").strong()),
                    )
                    .clicked()
                {
                    self.start_run(&context);
                }
                if self.running {
                    ui.spinner();
                    ui.label(RichText::new("checking…").weak());
                } else if let Some(at) = &self.last_run {
                    ui.label(RichText::new(format!("last run {at}")).weak());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.toggle_value(&mut self.show_evidence, "evidence pack");
                    if let Some(document) = &self.document {
                        ui.label(
                            RichText::new(format!(
                                "{} findings · {} hypotheses",
                                document.findings.len(),
                                document.inference.hypotheses.len()
                            ))
                            .weak(),
                        );
                    }
                    ui.label(
                        RichText::new(self.binary.display().to_string())
                            .monospace()
                            .weak(),
                    );
                });
            });
            ui.add_space(2.0);
            draw_sources(ui, self.document.as_ref());
            ui.add_space(6.0);
        });

        if self.show_evidence {
            egui::Panel::bottom("evidence")
                .resizable(true)
                .default_size(200.0)
                .show(ui, |ui| draw_pack(ui, self.document.as_ref()));
        }

        egui::Panel::right("inferred")
            .resizable(true)
            .default_size(420.0)
            .show(ui, |ui| {
                draw_inferred(ui, self.document.as_ref(), self.show_evidence)
            });

        egui::CentralPanel::default().show(ui, |ui| {
            draw_findings(ui, self.document.as_ref(), self.running, self.error.as_deref())
        });
    }
}

/// Runs one `dpi check --json` and reads the document it prints.
///
/// The two flags are this window's own: everything else on the command line
/// is forwarded, so the window can never disagree with the CLI about what was
/// asked. A non-zero exit keeps the last line of stderr, which is where `dpi`
/// puts the one thing that went wrong.
fn run_check(binary: &Path, args: &[String]) -> Result<Document, String> {
    let output = std::process::Command::new(binary)
        .arg("check")
        .arg("--json")
        .args(args)
        .output();
    match output {
        Ok(output) if output.status.success() => Document::parse(&output.stdout),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr
                .lines()
                .rev()
                .find(|line| !line.trim().is_empty())
                .unwrap_or("no output")
                .trim()
                .to_owned();
            Err(format!(
                "{} check exited with {}: {detail}",
                binary.display(),
                output.status
            ))
        }
        Err(error) => Err(format!("could not run {}: {error}", binary.display())),
    }
}

fn state_color(state: &str) -> Color32 {
    match state {
        "ok" => Color32::from_rgb(120, 190, 130),
        "unavailable" | "failed" => Color32::from_rgb(216, 160, 90),
        _ => Color32::from_gray(170),
    }
}

fn severity_color(severity: &str) -> Color32 {
    match severity {
        "critical" => Color32::from_rgb(224, 122, 122),
        "warning" | "warn" => Color32::from_rgb(220, 176, 96),
        _ => Color32::from_gray(180),
    }
}

/// The one source line: the pack's own summary, not a rebuilt table.
fn draw_sources(ui: &mut egui::Ui, document: Option<&Document>) {
    let Some(document) = document else {
        ui.label(RichText::new("sources: no run yet").weak().monospace());
        return;
    };
    let sources = document.sources();
    if sources.is_empty() {
        ui.label(RichText::new("sources: unknown — the pack carried no summary").weak().monospace());
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("sources").weak().small());
        for (index, (name, state)) in sources.iter().enumerate() {
            if index > 0 {
                ui.label(RichText::new("·").weak());
            }
            ui.label(
                RichText::new(format!("{name} {state}"))
                    .monospace()
                    .small()
                    .color(state_color(state)),
            );
        }
    });
}

fn draw_findings(
    ui: &mut egui::Ui,
    document: Option<&Document>,
    running: bool,
    error: Option<&str>,
) {
    ui.horizontal(|ui| {
        ui.heading("Findings");
        ui.label(
            RichText::new("from detectors over kernel observations")
                .weak()
                .small(),
        );
    });
    ui.add_space(4.0);

    if let Some(error) = error {
        egui::Frame::NONE
            .fill(Color32::from_rgb(70, 32, 32))
            .inner_margin(8.0)
            .corner_radius(4.0)
            .show(ui, |ui| {
                ui.label(RichText::new(error).color(Color32::from_rgb(240, 200, 200)));
            });
        ui.add_space(8.0);
    }

    let Some(document) = document else {
        ui.label(
            RichText::new(if running {
                "running the first check…"
            } else {
                "no run yet — press Run check"
            })
            .weak(),
        );
        return;
    };

    if document.findings.is_empty() {
        ui.label(
            RichText::new("none — every source that answered found nothing to report")
                .strong(),
        );
        return;
    }

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for finding in &document.findings {
                draw_finding(ui, finding);
                ui.add_space(8.0);
            }
        });
}

fn draw_finding(ui: &mut egui::Ui, finding: &Finding) {
    ui.group(|ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&finding.id).monospace().strong());
            ui.label(
                RichText::new(&finding.severity)
                    .small()
                    .strong()
                    .color(severity_color(&finding.severity)),
            );
            ui.label(
                RichText::new(format!("{} · layer {}", finding.confidence, finding.layer))
                    .small()
                    .weak(),
            );
        });
        ui.add_space(2.0);
        ui.label(RichText::new(&finding.summary).size(15.0));
        if !finding.evidence.is_empty() {
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("evidence").weak().small());
                for item in &finding.evidence {
                    ui.label(RichText::new(item).monospace().small().weak());
                }
            });
        }
    });
}

/// The inferred section: narrower, dimmer, and captioned so a model sentence is
/// never read as a finding.
fn draw_inferred(ui: &mut egui::Ui, document: Option<&Document>, show_evidence: bool) {
    ui.horizontal(|ui| {
        ui.heading("Inferred");
        ui.label(RichText::new("local model · speculative").weak().small());
    });
    ui.add_space(4.0);

    let Some(document) = document else {
        ui.label(RichText::new("run a check to see what the local model says").weak());
        return;
    };
    let inference = &document.inference;

    match inference.state.as_str() {
        "not_run" => {
            ui.label(
                RichText::new("no model was asked — pass --model-cmd to dpi-gui").weak(),
            );
        }
        "unavailable" => {
            ui.colored_label(
                state_color("unavailable"),
                RichText::new("the model did not answer").strong(),
            );
            if let Some(detail) = &inference.detail {
                ui.label(RichText::new(detail).monospace().small());
            }
            ui.add_space(4.0);
            ui.label(RichText::new("the findings above are unaffected: they never come from the model").weak().small());
        }
        "ok" => {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for hypothesis in &inference.hypotheses {
                        draw_hypothesis(ui, document, hypothesis, show_evidence);
                        ui.add_space(6.0);
                    }
                    if inference.hypotheses.is_empty() {
                        ui.label(
                            RichText::new("no hypothesis survived the citation check").weak(),
                        );
                    }
                    if inference.duplicates > 0 {
                        ui.label(
                            RichText::new(format!(
                                "{} duplicate {} collapsed",
                                inference.duplicates,
                                if inference.duplicates == 1 { "line" } else { "lines" }
                            ))
                            .weak()
                            .small(),
                        );
                    }
                    if let Some(detail) = &inference.checks_unavailable {
                        ui.label(
                            RichText::new(format!("checks unavailable: {detail}"))
                                .small()
                                .color(state_color("unavailable")),
                        );
                    }
                    if !inference.rejected.is_empty() {
                        ui.add_space(6.0);
                        let label = format!("{} refused {}", inference.rejected.len(), if inference.rejected.len() == 1 { "line" } else { "lines" });
                        ui.collapsing(RichText::new(label).weak().small(), |ui| {
                            for rejection in &inference.rejected {
                                ui.label(
                                    RichText::new(&rejection.reason)
                                        .small()
                                        .color(state_color("unavailable")),
                                );
                                ui.label(
                                    RichText::new(&rejection.line).monospace().small().weak(),
                                );
                                ui.add_space(2.0);
                            }
                        });
                    }
                });
        }
        other => {
            ui.label(
                RichText::new(format!("unknown inference state {other:?}"))
                    .color(state_color("unavailable")),
            );
        }
    }
}

fn draw_hypothesis(
    ui: &mut egui::Ui,
    document: &Document,
    hypothesis: &Hypothesis,
    show_evidence: bool,
) {
    ui.group(|ui| {
        ui.label(RichText::new(&hypothesis.text).size(14.0));
        ui.label(RichText::new(&hypothesis.confidence).small().weak());
        if let Some(check) = &hypothesis.check {
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("check").weak().small());
                ui.label(RichText::new(check).monospace().small());
            });
        }
        if show_evidence && !hypothesis.evidence.is_empty() {
            ui.add_space(2.0);
            for id in &hypothesis.evidence {
                let line = document
                    .evidence_text(id)
                    .unwrap_or("(not in the pack)");
                ui.label(RichText::new(format!("{id}  {line}")).monospace().small().weak());
            }
        } else if !hypothesis.evidence.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("cites").weak().small());
                ui.label(
                    RichText::new(hypothesis.evidence.join(" "))
                        .monospace()
                        .small()
                        .weak(),
                );
            });
        }
    });
}

/// The whole redacted pack, with the summary line it starts with.
fn draw_pack(ui: &mut egui::Ui, document: Option<&Document>) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.heading("Evidence pack");
        ui.label(
            RichText::new("exactly what the model was shown, after redaction")
                .weak()
                .small(),
        );
    });
    let Some(document) = document else {
        ui.label(RichText::new("no run yet").weak());
        return;
    };
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for line in &document.evidence {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&line.id).monospace().small().strong());
                    ui.label(RichText::new(&line.text).monospace().small());
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    const DOCUMENT: &str = r#"{"schema":"dpi.check/1","findings":[],"evidence":[{"id":"E1","text":"sources sockets=ok dns=unavailable"}],"inference":{"state":"not_run","hypotheses":[],"duplicates":0,"rejected":[]}}"#;

    /// A stand-in for the `dpi` binary, so the subprocess plumbing can be
    /// tested without a window or a working detector.
    fn fake_dpi(name: &str, body: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "dpi-gui-test-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).expect("temp directory");
        let path = directory.join("dpi");
        let mut file = std::fs::File::create(&path).expect("script");
        file.write_all(body.as_bytes()).expect("write script");
        drop(file);
        let mut permissions = std::fs::metadata(&path).expect("stat").permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&path, permissions).expect("chmod");
        path
    }

    #[test]
    fn runs_the_binary_it_was_given_and_reads_its_document() {
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = check ] || exit 9\n[ \"$2\" = --json ] || exit 9\nprintf '%s\\n' '{DOCUMENT}'\n"
        );
        let path = fake_dpi("ok", &script);
        let document = run_check(&path, &[]).expect("runs");
        assert_eq!(document.schema, "dpi.check/1");
        assert_eq!(
            document.sources(),
            vec![
                ("sockets".to_owned(), "ok".to_owned()),
                ("dns".to_owned(), "unavailable".to_owned())
            ]
        );
    }

    #[test]
    fn forwards_its_own_arguments_after_check_and_json() {
        let record = std::env::temp_dir().join(format!("dpi-gui-args-{}", std::process::id()));
        let _ = std::fs::remove_file(&record);
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' '{DOCUMENT}'\n",
            record.display()
        );
        let path = fake_dpi("args", &script);
        let args = vec!["--model-cmd".to_owned(), "sh model.sh".to_owned()];
        run_check(&path, &args).expect("runs");
        let recorded = std::fs::read_to_string(&record).expect("recorded arguments");
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            ["check", "--json", "--model-cmd", "sh model.sh"]
        );
    }

    #[test]
    fn a_failed_run_reports_its_exit_status_and_last_stderr_line() {
        let script = "#!/bin/sh\necho 'starting' >&2\necho 'dpi: the agent socket is missing' >&2\nexit 3\n";
        let path = fake_dpi("failed", script);
        let error = run_check(&path, &[]).expect_err("must fail");
        assert!(error.contains("exited with"), "{error}");
        assert!(error.contains("dpi: the agent socket is missing"), "{error}");
    }

    #[test]
    fn a_binary_that_cannot_start_is_reported_rather_than_drawn() {
        let error = run_check(Path::new("/nonexistent/dpi-for-tests"), &[]).expect_err("must fail");
        assert!(error.contains("could not run"), "{error}");
    }
}
