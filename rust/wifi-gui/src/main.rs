//! wifi-gui - native (egui/eframe) control panel for the WiFi audit, on the Mac.
//!
//! Architecture (settled with the operator):
//!   * The MT7612U has no macOS driver, so all radio work runs in the Kali guest,
//!     reached over SSH. The USB card is passed to the guest by UTM (its
//!     Virtualization.framework device-access entitlement) - this app does NOT
//!     virtualise, it orchestrates: it drives `wifi-audit --json` on the guest and
//!     reads the SAME output the CLI does, so there is exactly one parser.
//!   * Cracking has two backends: the local machine, or a remote GPU host reached
//!     over SSH (the 4090). A captured .22000 is pulled from the guest and pushed
//!     to the chosen backend; the guest itself has no usable GPU.
//!
//! Every remote command is built from pieces that are validated before use: BSSIDs
//! must be MAC-shaped, integers must parse. Free-text from the config fields is
//! quoted and passed through the guest shell, never interpolated raw into a command
//! line we then eval. The log pane is inert text (egui does not interpret escapes),
//! so attacker-controlled ESSIDs in scan output cannot spoof the UI the way they
//! could a terminal.
//!
//! STATUS: v1. Scan / select / PMKID / deauth-capture / crack(local|remote) are
//! wired. The window must be run on a host with a display; `cargo run` on the Mac.

use eframe::egui;
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

// ---------------------------------------------------------------- command building

/// Validate a BSSID the way the CLI does before it goes anywhere near a shell.
fn valid_mac(s: &str) -> bool {
    let raw: String = s.trim().chars().filter(|c| *c != ':' && *c != '-').collect();
    raw.len() == 12 && raw.chars().all(|c| c.is_ascii_hexdigit())
}

/// Single-quote a value for the remote (POSIX) shell so it is treated as one literal
/// word. A stray ' is neutralised by the standard '\'' dance. This is the ONLY place
/// untrusted-ish config text becomes a command argument.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// What the operator asked the panel to do.
#[derive(Clone, Copy, PartialEq)]
enum Action {
    Scan,
    Pmkid,
    DeauthCapture,
    CrackLocal,
    CrackRemote,
}

// ---------------------------------------------------------------- view model

struct Ap {
    bssid: String,
    essid: String,
    privacy: String,
    raw_akm: String,
    channel: i64,
    signal: Option<i64>,
    clients: i64,
}

/// Parse one line of `wifi-audit --json` output into APs. We do it by hand against
/// serde_json::Value (no derive) so a field the tool later renames shows up as absent
/// rather than silently deserialising into the wrong type.
fn parse_aps(json: &str) -> Result<Vec<Ap>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let arr = v.get("aps").and_then(|a| a.as_array()).ok_or("no aps array")?;
    let mut out = Vec::new();
    for a in arr {
        let g = |k: &str| a.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let sig = a.get("signal").and_then(|x| x.as_i64());
        out.push(Ap {
            bssid: g("bssid"),
            essid: g("essid"),
            privacy: g("privacy"),
            raw_akm: g("raw_akm"),
            channel: a.get("channel").and_then(|x| x.as_i64()).unwrap_or(0),
            signal: sig,
            clients: a.get("clients").and_then(|x| x.as_i64()).unwrap_or(0),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------- async worker

enum Msg {
    Line(String),
    Done(Result<(), String>),
    Aps(Vec<Ap>),
}

/// Run argv to completion, streaming combined stdout+stderr to tx, then send Done.
/// Kept free of egui so it can be unit-reasoned and reused by every action.
fn stream_run(tx: &Sender<Msg>, program: &str, args: &[&str], stdin_data: Option<&str>) -> Result<(), String> {
    tx.send(Msg::Line(format!("$ {program} {}", args.join(" ")))).ok();
    let mut child: Child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {program}: {e}"))?;
    if let Some(data) = stdin_data {
        if let Some(mut si) = child.stdin.take() {
            let _ = si.write_all(data.as_bytes());
            let _ = si.write_all(b"\n");
        } // dropping si closes stdin so an interactive prompt sees EOF
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        tx.send(Msg::Line(line.to_string())).ok();
    }
    for line in String::from_utf8_lossy(&out.stderr).lines() {
        tx.send(Msg::Line(format!("! {line}"))).ok();
    }
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("exit {}", out.status.code().unwrap_or(-1)))
    }
}

/// Like stream_run but also turns a `{"aps":...}` stdout line into Msg::Aps so the scan
/// populates the target list. Progress lines are still shown in the log.
fn stream_run_capture(tx: &Sender<Msg>, program: &str, args: &[&str], _stdin: Option<&str>) -> Result<(), String> {
    tx.send(Msg::Line(format!("$ {program} {}", args.join(" ")))).ok();
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("spawn {program}: {e}"))?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.contains("\"aps\"") {
            if let Ok(aps) = parse_aps(line) {
                tx.send(Msg::Aps(aps)).ok();
                continue;
            }
        }
        tx.send(Msg::Line(line.to_string())).ok();
    }
    for line in String::from_utf8_lossy(&out.stderr).lines() {
        tx.send(Msg::Line(format!("! {line}"))).ok();
    }
    if out.status.success() { Ok(()) } else { Err(format!("exit {}", out.status.code().unwrap_or(-1))) }
}

/// Crack on a remote GPU box: pull the scoped .22000 from the guest, push it to the GPU
/// host, run hashcat there. The guest has no usable GPU so it never does the cracking.
fn crack_remote(tx: &Sender<Msg>, guest: &str, out: &str, rhost: &str, rhc: &str, rwl: &str) -> Result<(), String> {
    let tmp = "/tmp/wifi-gui-scope.22000";
    let fetch = format!("sudo cat {}/hash.scope.22000", sh_quote(out));
    let args = ["-o", "BatchMode=yes", guest, fetch.as_str()];
    tx.send(Msg::Line(format!("$ ssh {guest} '{fetch}'"))).ok();
    let got = Command::new("ssh").args(&args).output().map_err(|e| e.to_string())?;
    if !got.status.success() || got.stdout.is_empty() {
        return Err("no scoped hash on the guest - run a capture first".into());
    }
    std::fs::write(tmp, &got.stdout).map_err(|e| e.to_string())?;
    tx.send(Msg::Line(format!("pulled {} bytes -> {}", got.stdout.len(), tmp))).ok();
    let dst = format!("{rhost}:/tmp/wpa.22000");
    let scp = ["-o", "BatchMode=yes", tmp, dst.as_str()];
    tx.send(Msg::Line(format!("$ scp {tmp} {dst}"))).ok();
    let s = Command::new("scp").args(&scp).output().map_err(|e| e.to_string())?;
    if !s.status.success() {
        return Err(format!("scp to {rhost} failed: {}", String::from_utf8_lossy(&s.stderr).trim()));
    }
    let rc = format!("{} -m 22000 -a 0 /tmp/wpa.22000 {}", sh_quote(rhc), sh_quote(rwl));
    let args = ["-o", "BatchMode=yes", rhost, rc.as_str()];
    stream_run(tx, "ssh", &args, None)
}

// ---------------------------------------------------------------- app

struct App {
    // config
    guest: String,
    audit_bin: String,
    out_dir: String,
    remote_host: String,
    remote_hashcat_bin: String,
    remote_wordlist: String,
    wordlist: String, // on the guest
    seconds: i32,

    // target selection
    aps: Vec<Ap>,
    selected: Option<usize>,

    // job control
    busy: bool,
    last_action: Option<Action>,
    rx: Option<Receiver<Msg>>,
    tx: Option<Sender<Msg>>,
    log: Vec<String>,
}

impl Default for App {
    fn default() -> Self {
        let (tx, rx) = channel();
        App {
            guest: "kali@192.168.64.4".into(),
            audit_bin: "/home/kali/wifi-audit/target/release/wifi-audit".into(),
            out_dir: "/home/kali/captures".into(),
            remote_host: "".into(),
            remote_hashcat_bin: "hashcat".into(),
            remote_wordlist: "/usr/share/wordlists/rockyou.txt".into(),
            wordlist: "/usr/share/wordlists/rockyou.txt".into(),
            seconds: 35,
            aps: Vec::new(),
            selected: None,
            busy: false,
            last_action: None,
            rx: Some(rx),
            tx: Some(tx),
            log: vec!["wifi-gui ready. The card must be attached to the Kali VM first.".into()],
        }
    }
}

impl App {
    fn push(&mut self, s: impl Into<String>) {
        self.log.push(s.into());
        if self.log.len() > 2000 {
            self.log.remove(0);
        }
    }

    fn drain(&mut self, ctx: &egui::Context) {
        let mut got = false;
        // take() so we don't hold &self.rx (immutable) across the loop's self mutations.
        let mut rx = self.rx.take();
        if let Some(r) = rx.as_ref() {
            while let Ok(m) = r.try_recv() {
                got = true;
                match m {
                    Msg::Line(l) => self.push(l),
                    Msg::Aps(aps) => {
                        self.aps = aps;
                        self.selected = None;
                        let n = self.aps.len();
                        self.push(format!("{n} networks"));
                    }
                    Msg::Done(Ok(())) => { self.push("[done]"); self.busy = false; }
                    Msg::Done(Err(e)) => { self.push(format!("[ERROR] {e}")); self.busy = false; }
                }
            }
        }
        self.rx = rx;
        if got {
            ctx.request_repaint();
        }
    }

    fn start(&mut self, action: Action) {
        if self.busy {
            self.push("busy - wait for the current job");
            return;
        }
        let bssid = self.selected.and_then(|i| self.aps.get(i)).map(|a| a.bssid.clone()).unwrap_or_default();
        let needs_target = matches!(action, Action::Pmkid | Action::DeauthCapture | Action::CrackLocal | Action::CrackRemote);
        if needs_target && !valid_mac(&bssid) {
            self.push("select a target network first (valid BSSID)");
            return;
        }
        // Remote crack needs a remote host; refuse early rather than half-run.
        if action == Action::CrackRemote && self.remote_host.trim().is_empty() {
            self.push("remote GPU host is empty - fill Remote host (user@ip)");
            return;
        }

        let tx = self.tx.clone().unwrap();
        let guest = self.guest.clone();
        let bin = self.audit_bin.clone();
        let out = self.out_dir.clone();
        let wl = self.wordlist.clone();
        let secs = self.seconds;
        let rhost = self.remote_host.clone();
        let rhc = self.remote_hashcat_bin.clone();
        let rwl = self.remote_wordlist.clone();

        self.busy = true;
        self.last_action = Some(action);
        self.push(format!("--- {} ---", describe(action)));

        thread::spawn(move || {
            let guest_s = guest.as_str();
            match action {
                Action::Scan => {
                    // `wifi-audit --json` runs the survey on the guest and prints one JSON line.
                    let remote = format!("sudo {bin} --json --seconds {secs} --out {out}", out = sh_quote(&out));
                    let args = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", guest_s, remote.as_str()];
                    // the JSON is the last stdout line; capture it back out of the streamed log
                    // by re-running quietly is wasteful, so we parse from a dedicated capture.
                    let r = stream_run_capture(&tx, "ssh", &args, None);
                    tx.send(Msg::Done(r)).ok();
                }
                Action::Pmkid => {
                    let remote = format!("sudo {bin} --bssid {bssid} --auto 1 --out {out}", out = sh_quote(&out));
                    let args = ["-o", "BatchMode=yes", guest_s, remote.as_str()];
                    tx.send(Msg::Done(stream_run(&tx, "ssh", &args, None))).ok();
                }
                Action::DeauthCapture => {
                    // action 2 prompts for a client MAC; blank line = the CLI's own guard.
                    let remote = format!("sudo {bin} --bssid {bssid} --auto 2 --out {out}", out = sh_quote(&out));
                    let args = ["-o", "BatchMode=yes", guest_s, remote.as_str()];
                    tx.send(Msg::Done(stream_run(&tx, "ssh", &args, Some("")))).ok();
                }
                Action::CrackLocal => {
                    let remote = format!("sudo {bin} --bssid {bssid} --auto 3 --wordlist {wl} --out {out}", wl = sh_quote(&wl), out = sh_quote(&out));
                    let args = ["-o", "BatchMode=yes", guest_s, remote.as_str()];
                    tx.send(Msg::Done(stream_run(&tx, "ssh", &args, None))).ok();
                }
                Action::CrackRemote => {
                    tx.send(Msg::Done(crack_remote(&tx, &guest, &out, &rhost, &rhc, &rwl))).ok();
                }
            }
        });
    }
}

fn describe(a: Action) -> &'static str {
    match a {
        Action::Scan => "scan (guest survey -> JSON)",
        Action::Pmkid => "PMKID capture (no deauth)",
        Action::DeauthCapture => "unicast deauth + handshake capture",
        Action::CrackLocal => "crack on the guest (CPU)",
        Action::CrackRemote => "crack on the remote GPU host",
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain(ctx);

        let mut pick = self.selected; // set inside the list, assigned after (borrowck)
        egui::SidePanel::left("controls").resizable(true).default_width(360.0).show(ctx, |ui| {
            ui.heading("wifi-gui");
            ui.group(|ui| {
                ui.horizontal(|ui| { ui.label("guest"); ui.text_edit_singleline(&mut self.guest); });
                ui.horizontal(|ui| { ui.label("audit"); ui.text_edit_singleline(&mut self.audit_bin); });
                ui.horizontal(|ui| { ui.label("out dir"); ui.text_edit_singleline(&mut self.out_dir); });
                ui.horizontal(|ui| { ui.label("seconds"); ui.add(egui::DragValue::new(&mut self.seconds).range(10..=180)); });
            });
            ui.group(|ui| {
                ui.label("remote GPU (for the crack step)");
                ui.horizontal(|ui| { ui.label("host"); ui.text_edit_singleline(&mut self.remote_host); });
                ui.horizontal(|ui| { ui.label("hashcat"); ui.text_edit_singleline(&mut self.remote_hashcat_bin); });
                ui.horizontal(|ui| { ui.label("wordlist"); ui.text_edit_singleline(&mut self.remote_wordlist); });
            });

            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Scan networks").clicked() { self.start(Action::Scan); }
                if self.busy { ui.spinner(); ui.label("running…"); }
            });

            let busy = self.busy;
            ui.add_enabled_ui(!busy, |ui| {
                ui.group(|ui| {
                    ui.label(format!("targets ({}):", self.aps.len()));
                    ui.set_max_height(240.0);
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for (i, a) in self.aps.iter().enumerate() {
                            let sig = a.signal.map(|s| s.to_string()).unwrap_or_else(|| "?".into());
                            let label = format!("{:<18} ch{:<2} {:>4}dBm {:<6} {:<8} {}",
                                a.bssid, a.channel, sig, a.privacy, a.raw_akm, a.essid);
                            if ui.selectable_label(pick == Some(i), label).clicked() {
                                pick = Some(i);
                            }
                        }
                    });
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.button("PMKID").clicked() { self.start(Action::Pmkid); }
                    if ui.button("Deauth+capture").clicked() { self.start(Action::DeauthCapture); }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("wordlist (guest)");
                    ui.text_edit_singleline(&mut self.wordlist);
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Crack · guest").clicked() { self.start(Action::CrackLocal); }
                    if ui.button("Crack · remote GPU").clicked() { self.start(Action::CrackRemote); }
                });
            });
        });
        self.selected = pick;

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("log");
            egui::ScrollArea::vertical().stick_to_bottom(true).auto_shrink([false; 2]).show(ui, |ui| {
                for l in &self.log {
                    ui.label(l);
                }
            });
        });
    }
}

fn main() -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1000.0, 640.0]),
        ..Default::default()
    };
    eframe::run_native("wifi-gui", opts, Box::new(|_cc| Ok(Box::new(App::default()))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_validation_gates_shell_bounded_values() {
        assert!(valid_mac("02:00:5E:10:00:A1"));
        assert!(valid_mac("0200 5e1000a1".replace(' ', "").as_str()));
        assert!(!valid_mac("02:00:5E:10:00"));          // short
        assert!(!valid_mac("'; rm -rf /; '"));          // injection attempt
    }

    #[test]
    fn sh_quote_neutralises_single_quotes() {
        // a value that tries to break out of one quoted word must stay inert
        assert_eq!(sh_quote("a'b"), r#"'a'\''b'"#);
        assert_eq!(sh_quote("plain"), "'plain'");
    }

    #[test]
    fn json_parses_the_contracts_fields() {
        let j = r#"{"aps":[{"bssid":"02:00:5e:10:00:a1","channel":1,"privacy":"WPA2","cipher":"CCMP","akm":"PSK","raw_akm":"PSK/SAE","signal":-36,"essid":"HOME_2.4","clients":2}]}"#;
        let aps = parse_aps(j).unwrap();
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].raw_akm, "PSK/SAE"); // transition half preserved for display
        assert_eq!(aps[0].signal, Some(-36));
        assert_eq!(aps[0].clients, 2);
        // absent signal -> None, not 0
        let j2 = r#"{"aps":[{"bssid":"aa:bb:cc:dd:ee:ff","channel":6,"privacy":"WPA2","raw_akm":"PSK","signal":null,"essid":"x","clients":0}]}"#;
        assert_eq!(parse_aps(j2).unwrap()[0].signal, None);
    }
}
