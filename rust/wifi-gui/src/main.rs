//! wifi-gui - native (egui/eframe) control panel for the WiFi audit, on the Mac.
//!
//! Architecture (revised 2026-11-29 - the original note here was wrong and cost real time):
//!   * There is no APPLE kernel driver for the MT7612U, but that is not the same as the card being
//!     unusable on macOS. Two userspace paths drive it: Kismet's bundled `uwifi` (monitor mode +
//!     injection, verified on this machine including a real deauth and a WPA*02 handshake, with no
//!     root and no VM) and the operator's own `~/devel/mt76-osx-goldengate` (station mode). Only
//!     one process can own the card at a time - `local_usb` surfaces that, because the resulting
//!     "Access denied" otherwise reads as a permissions bug.
//!   * So the radio backend is a CHOICE, not an assumption: `native` runs wifi-audit on this Mac,
//!     `guest` SSHes to Kali as before. Both read the SAME `wifi-audit --json` output, so there is
//!     still exactly one parser. Native does not implement PMKID, and the PMKID button is disabled
//!     in that mode rather than left to fail quietly - a silent no-op was already a fixed bug here.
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
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;
use std::{env, path::PathBuf};

mod interface;
#[cfg(target_os = "macos")]
mod local_usb;

// ---------------------------------------------------------------- command building

/// Validate a BSSID the way the CLI does before it goes anywhere near a shell.
fn valid_mac(s: &str) -> bool {
    let raw: String = s.trim().chars().filter(|c| *c != ':' && *c != '-').collect();
    raw.len() == 12 && raw.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_unicast_station(mac: &str) -> bool {
    // Surveys provide six colon-separated hexadecimal octets. The low bit of the
    // first octet marks group addresses, including the broadcast address.
    mac.len() == 17
        && mac.split(':').all(|octet| {
            octet.len() == 2 && octet.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        && mac != "00:00:00:00:00:00"
        && u8::from_str_radix(&mac[..2], 16).is_ok_and(|first| first & 1 == 0)
}

/// Single-quote a value for the remote (POSIX) shell so it is treated as one literal
/// word. A stray ' is neutralised by the standard '\'' dance. This is the ONLY place
/// untrusted-ish config text becomes a command argument.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Is the native backend even possible here? True only on macOS and only when the userspace
/// driver binary can be found - the point is that the GUI does not offer a radio path that would
/// fail on first use.
fn native_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        local_usb::uwifi_path().is_some()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// wifi-audit on THIS machine. The GUI is built beside it in the repo, but a Finder launch has no
/// cargo target dir on PATH, so probe the known build locations before falling back to PATH lookup.
fn default_audit_local() -> String {
    if let Some(p) = env::var_os("WIFI_AUDIT_BIN") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            return pb.display().to_string();
        }
    }
    let home = env::var("HOME").unwrap_or_default();
    for rel in [
        "devel/cybertoolkit/lab/wifi-pentest/rust/wifi-audit/target/release/wifi-audit",
        "devel/cybertoolkit/lab/wifi-pentest/rust/wifi-audit/target/debug/wifi-audit",
    ] {
        let p = PathBuf::from(&home).join(rel);
        if p.is_file() {
            return p.display().to_string();
        }
    }
    "wifi-audit".to_string()
}

/// Where captures go. macOS keeps per-application data under `~/Library/Application Support/<app>`,
/// and this tool's output is the most sensitive file the app owns: a `.22000` is a crackable digest.
/// It used to be an empty field, which pushed the first run onto whatever the CLI default was and
/// made a typed `/tmp` path look like a bug in the app when the tool correctly refused a
/// world-writable directory. Now the app picks the standard place and creates it.
fn default_captures_dir() -> String {
    let home = PathBuf::from(env::var("HOME").unwrap_or_else(|_| ".".into()));
    if cfg!(target_os = "macos") {
        home.join("Library")
            .join("Application Support")
            .join("Wi-Fi Audit")
            .join("Captures")
    } else {
        home.join("captures")
    }
    .display()
    .to_string()
}

/// Create the capture directory if it is missing, and never modify one that already exists.
///
/// `create_dir_all` + `set_permissions` on a path the operator typed is unsafe in two ways: chmod
/// follows a symlinked leaf, so a link to some other directory gets THAT repermissioned, and forcing
/// 0700 over a pre-existing world-writable directory hides the fact that the chosen location is not
/// safe for captures. wifi-audit refuses such a directory; the panel must not silently fix it first.
/// So an existing directory is accepted untouched and left to the tool's own check.
fn ensure_private_dir(p: &str) -> Result<(), String> {
    let path = PathBuf::from(p);
    match std::fs::symlink_metadata(&path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(format!("'{}' is a symlink", path.display()));
            }
            if !md.is_dir() {
                return Err(format!("'{}' is not a directory", path.display()));
            }
            Ok(())
        }
        Err(_) => create_private(&path),
    }
}

/// Create the missing tail of a path, one component at a time, refusing to build underneath
/// anything another user could write into.
///
/// This is deliberately the same shape as wifi-audit's `ensure_out`. The two programs used to
/// diverge here - the panel called `create_dir_all`, which creates whatever it is told without
/// asking who owns the directories it passes through - and a safety gate that exists in one binary
/// and not the other is not a gate. The rule: the chain that is checked and the chain that is used
/// must be the same string, so creation starts from the canonicalized existing prefix.
fn create_private(path: &Path) -> Result<(), String> {
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        let parent = match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => return Err(format!("cannot find an existing parent of {}", path.display())),
        };
        match std::fs::symlink_metadata(&cur) {
            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => break,
            Ok(md) if md.file_type().is_symlink() => {
                return Err(format!("{} is a symlink, not a directory", cur.display()));
            }
            Ok(_) => return Err(format!("{} exists and is not a directory", cur.display())),
            Err(_) => {
                missing.push(cur.clone());
                cur = parent;
            }
        }
    }
    // Every directory we are about to write into, all the way up, must be ours or root's and not
    // writable by anybody else. `/private/tmp` fails this, which is the point.
    let me = uid();
    let mut up: Option<&Path> = Some(cur.as_path());
    while let Some(d) = up {
        let md = std::fs::metadata(d).map_err(|e| format!("cannot stat {}: {e}", d.display()))?;
        if !md.is_dir() {
            return Err(format!("{} is not a directory", d.display()));
        }
        if md.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is writable beyond its owner (mode {:o}) - not a safe place for captures",
                d.display(),
                md.mode() & 0o777
            ));
        }
        if md.uid() != 0 && md.uid() != me {
            return Err(format!("{} is owned by uid {}, not by you", d.display(), md.uid()));
        }
        up = d.parent();
    }
    let mut built = std::fs::canonicalize(&cur).map_err(|e| format!("{}: {e}", cur.display()))?;
    for comp in missing.iter().rev() {
        let name = comp.file_name().ok_or_else(|| format!("{} has no name", comp.display()))?;
        built = built.join(name);
        std::fs::DirBuilder::new().mode(0o700).create(&built)
            .map_err(|e| format!("cannot create {}: {e}", built.display()))?;
        let md = std::fs::symlink_metadata(&built).map_err(|e| format!("{}: {e}", built.display()))?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(format!("{} was not created as a real directory", built.display()));
        }
        std::fs::set_permissions(&built, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot set 0700 on {}: {e}", built.display()))?;
        built = std::fs::canonicalize(&built).map_err(|e| format!("{}: {e}", built.display()))?;
    }
    Ok(())
}

/// The uid this process runs as. The panel never runs as root, so the only question a path check can
/// ask is whether a directory belongs to the operator - and answering it with the pid, as a first
/// draft here did, silently compares the wrong numbers and rejects almost everything.
fn uid() -> u32 {
    // SAFETY: getuid() takes no arguments and cannot fail.
    unsafe { libc::getuid() }
}

/// Which of the two local paths a native folder/file picker is answering for. Carried with the
/// result because the picker runs on its own thread and the user may have moved on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pick {
    OutDir,
    Wordlist,
}

/// Validate the two free-text fields the native path forwards to a non-shell execve. Neither goes/// through a shell here, but both end up as argv of a privileged-ish radio tool, so keep them to a
/// strict shape rather than trusting the settings field.
fn valid_country(s: &str) -> bool {
    s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic())
}

fn valid_local_path(s: &str) -> bool {
    !s.contains('\0') && !s.contains('\n') && s.len() < 512
}

/// The environment the native child runs with. These two names are now the ENTIRE contract between
/// wifi-gui and wifi-audit for backend choice and regulatory code - there are no flags - so they are
/// produced in one place that the dispatch and the tests both use. A rename on either side would
/// otherwise be silent: the child would quietly fall back to auto-detection and no country.
fn native_env(country: &str) -> Vec<(String, String)> {
    let mut e = vec![("WIFI_AUDIT_BACKEND".to_string(), "native".to_string())];
    if !country.is_empty() {
        e.push(("WIFI_AUDIT_COUNTRY".to_string(), country.to_string()));
    }
    e
}

/// Build argv for a native (this-Mac) job. Deliberately SMALL: which backend to use arrives through
/// the child's environment (`WIFI_AUDIT_BACKEND`), the regulatory code arrives as
/// `WIFI_AUDIT_COUNTRY`, and the station to deauth arrives on stdin - none of them are flags, so the
/// GUI cannot drift into passing something wifi-audit no longer understands.
/// What remains here is the per-job data:
///   * `--chan 0` on a survey means "hop both bands", while an action locks the target's channel -
///     swapping those gives a survey that sees nothing, or a deauth aimed at the wrong frequency.
///   * `--auto 2` is deauth+handshake, `3` is crack; `--json` only ever on the survey, and never
///     together with `--auto` (the caller parses one shape or the other).
/// Empty optional values are OMITTED rather than passed as "", so wifi-audit's defaults apply.
fn native_args(
    action: Action,
    bssid: &str,
    chan: u32,
    secs: i32,
    out: &str,
    wordlist: &str,
) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    if !action.executes_radio() {
        // Nothing is safe to send: PMKID is unimplemented natively and remote crack is a guest
        // concept. The panel refuses these before dispatch; this keeps a future caller from
        // assembling an --auto the backend cannot honour.
        return a;
    }
    if !out.is_empty() {
        a.push("--out".to_string());
        a.push(out.to_string());
    }
    a.push("--seconds".to_string());
    a.push(secs.max(1).to_string());
    match action {
        Action::Scan => {
            a.push("--chan".to_string());
            a.push("0".to_string());
            a.push("--json".to_string());
        }
        Action::DeauthCapture => {
            a.push("--bssid".to_string());
            a.push(bssid.to_string());
            if chan > 0 {
                a.push("--chan".to_string());
                a.push(chan.to_string());
            }
            // the station is NOT here: it is piped on stdin by the caller
            a.push("--auto".to_string());
            a.push("2".to_string());
        }
        Action::Pmkid => {
            // passive harvest: listen only. No --client, and nothing is piped on stdin either.
            a.push("--bssid".to_string());
            a.push(bssid.to_string());
            if chan > 0 {
                a.push("--chan".to_string());
                a.push(chan.to_string());
            }
            a.push("--auto".to_string());
            a.push("1".to_string());
        }
        Action::CrackLocal => {
            a.push("--bssid".to_string());
            a.push(bssid.to_string());
            if !wordlist.is_empty() {
                a.push("--wordlist".to_string());
                a.push(wordlist.to_string());
            }
            a.push("--auto".to_string());
            a.push("3".to_string());
        }
        // PMKID and remote-crack are refused before we get here; guard anyway so a future caller
        // cannot reach the radio with an argument list that was never meant to exist.
        _ => {}
    }
    a
}


/// What the operator asked the panel to do.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Action {
    Scan,
    Pmkid,
    DeauthCapture,
    CrackLocal,
    CrackRemote,
}

impl Action {
    /// Does the native backend implement this at all? Scan and PMKID are passive radio, deauth+capture
    /// and local crack are the verified transmit/crack path. PMKID means a PASSIVE HARVEST here, not
    /// an injected RSNXE request - that frame is unverified and would fail silently. Remote crack
    /// reads the guest's capture directory, so it stays a guest action.
    fn executes_radio(self) -> bool {
        matches!(self, Action::Scan | Action::Pmkid | Action::DeauthCapture | Action::CrackLocal)
    }
}

// ---------------------------------------------------------------- view model

#[derive(Clone)]
struct Ap {
    bssid: String,
    essid: String,
    privacy: String,
    akm: String,
    raw_akm: String,
    channel: i64,
    signal: Option<i64>,
    clients: i64,
    clients_macs: Vec<String>,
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
        let cmacs = a.get("clients_macs").and_then(|x| x.as_array())
            .map(|arr| arr.iter().filter_map(|m| m.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        out.push(Ap {
            bssid: g("bssid"),
            essid: g("essid"),
            privacy: g("privacy"),
            // `akm` is the decoded suite list ("PSK", "PSK/SAE"); `raw_akm` is what tshark printed
            // when the decode failed, which for a real survey row is a decimal like 1027074. Showing
            // the raw value on screen puts a number where the operator needs a word.
            akm: g("akm"),
            raw_akm: g("raw_akm"),
            channel: a.get("channel").and_then(|x| x.as_i64()).unwrap_or(0),
            signal: sig,
            clients: a.get("clients").and_then(|x| x.as_i64()).unwrap_or(0),
            clients_macs: cmacs,
        });
    }
    Ok(out)
}

/// One SSID as the operator thinks of it: a network, not a radio. On a mesh one SSID is broadcast by
/// several nodes on several channels - this WLAN showed nine BSSIDs for three SSIDs - and listing
/// them as nine networks makes the operator choose between things that are the same network.
/// The nodes stay addressable: a deauth needs one BSSID and one channel, so the group keeps them.
#[derive(Clone, Debug, Default)]
struct Group {
    essid: String,
    nodes: Vec<usize>, // indices into App::aps
}

impl Group {
    fn name(&self) -> &str {
        if self.essid.is_empty() {
            "Hidden network"
        } else {
            &self.essid
        }
    }
}

/// Group the survey by SSID, strongest node first. Hidden networks (empty SSID) are NOT merged into
/// one group: two cloaked BSSIDs may be unrelated, and merging them would let a deauth aimed at "the
/// hidden network" hit a neighbour's. Each becomes its own group named by its BSSID.
fn groups_of(aps: &[Ap]) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    for (i, ap) in aps.iter().enumerate() {
        let key = if ap.essid.is_empty() {
            format!("hidden:{}", ap.bssid)
        } else {
            ap.essid.clone()
        };
        match out.iter_mut().find(|g| g.essid == key) {
            Some(g) => g.nodes.push(i),
            None => out.push(Group { essid: key, nodes: vec![i] }),
        }
    }
    let best = |g: &Group| -> i64 {
        g.nodes
            .iter()
            .filter_map(|i| aps.get(*i).and_then(|a| a.signal))
            .max()
            .unwrap_or(i64::MIN)
    };
    out.sort_by(|a, b| best(b).cmp(&best(a)));
    out
}

/// One queued unit of work. Batches are sequences of these, run one at a time because the radio has
/// exactly one owner and one channel at a time.
#[derive(Clone, Debug)]
struct Job {
    action: Action,
    bssid: String,
    chan: u32,
    client: String,
    label: String,
}

/// The passive batch: one listen per access point, in survey order. Nothing here transmits, so the
/// whole list is fair game - neighbours included, as listeners.
fn harvest_jobs(aps: &[Ap]) -> Vec<Job> {
    aps.iter()
        .map(|a| Job {
            action: Action::Pmkid,
            bssid: a.bssid.clone(),
            chan: a.channel.max(0) as u32,
            client: String::new(),
            label: format!("harvest {} · ch {} · {}", a.bssid, a.channel, a.essid),
        })
        .collect()
}

/// The transmitting batch, and the reason the ownership marks exist. A queued deauth over every BSS
/// the survey found would attack neighbouring access points, so only BSSIDs the operator marked are
/// eligible - and a station is required, because a deauth with no address is a broadcast that drops
/// the whole band including this Mac.
fn deauth_jobs(aps: &[Ap], owned: &[String]) -> Vec<Job> {
    aps.iter()
        .filter(|a| owned.contains(&a.bssid))
        .filter(|a| !a.clients_macs.is_empty())
        .map(|a| Job {
            action: Action::DeauthCapture,
            bssid: a.bssid.clone(),
            chan: a.channel.max(0) as u32,
            client: a.clients_macs.first().cloned().unwrap_or_default(),
            label: format!("deauth {} · ch {} · {}", a.bssid, a.channel, a.essid),
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobState {
    Pending,
    Running,
    Done,
    Failed,
}

// ---------------------------------------------------------------- async worker

enum Msg {
    Line(String),
    Done(Result<(), String>),
    Aps {
        aps: Vec<Ap>,
        survey_guest: Option<String>,
    },
    /// A path the operator chose in the native folder/file panel, tagged with the field it belongs
    /// to. Cancel is not a message: the panel simply stays as it was.
    Picked(Pick, String),
}

/// Show the standard system panel for one of the two local paths. Returns None when the operator
/// cancels.
///
/// `rfd` is already the dialog mechanism in this app (the password-tools panel picks a wordlist with
/// it), so the settings fields use the same one rather than spawning `osascript` as a second way to
/// open a panel - two mechanisms drift, and only one of them would get fixed.
fn system_pick(folder: bool) -> Option<String> {
    let dlg = rfd::FileDialog::new();
    let dlg = if folder {
        dlg.set_title("Choose where captures are written")
    } else {
        dlg.set_title("Choose a wordlist")
    };
    let picked = if folder { dlg.pick_folder() } else { dlg.pick_file() };
    picked.map(|p| p.display().to_string())
}

/// Run argv to completion, streaming combined stdout+stderr to tx, then send Done.
/// Kept free of egui so it can be unit-reasoned and reused by every action.
/// `extra_env` exists because the native backend is configured through the environment rather than
/// command-line flags; the settings it carries are echoed into the log so what actually ran is
/// auditable from the transcript alone.
fn stream_run(
    tx: &Sender<Msg>,
    program: &str,
    args: &[&str],
    stdin_data: Option<&str>,
    extra_env: &[(&str, &str)],
) -> Result<(), String> {
    let mut shown = format!("$ {program} {}", args.join(" "));
    for (k, v) in extra_env {
        shown.push_str(&format!("  [{k}={v}]"));
    }
    tx.send(Msg::Line(shown)).ok();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child: Child = cmd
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
fn stream_run_capture(
    tx: &Sender<Msg>,
    program: &str,
    args: &[&str],
    guest: &str,
    extra_env: &[(&str, &str)],
) -> Result<(), String> {
    let mut shown = format!("$ {program} {}", args.join(" "));
    for (k, v) in extra_env {
        shown.push_str(&format!("  [{k}={v}]"));
    }
    tx.send(Msg::Line(shown)).ok();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|error| format!("Could not start {program} for {guest}. {error}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let mut survey = None;
    for line in stdout.lines() {
        if line.trim_start().starts_with('{') {
            survey = Some(parse_aps(line));
        } else {
            tx.send(Msg::Line(line.to_string())).ok();
        }
    }
    for line in stderr.lines() {
        tx.send(Msg::Line(format!("! {line}"))).ok();
    }
    if !out.status.success() {
        let source = if out.status.code() == Some(255) { "SSH session" } else { "Survey command" };
        let reported = stderr.trim().lines().rev().find(|line| !line.trim().is_empty())
            .or_else(|| stdout.lines().rev().find(|line| !line.trim().is_empty() && !line.trim_start().starts_with('{')))
            .unwrap_or("The process supplied no diagnostic message.");
        return Err(format!("{source} on {guest} failed ({}). {}", out.status, reported.chars().take(500).collect::<String>()));
    }
    let aps = survey.ok_or_else(|| format!("{guest} finished the survey without returning a JSON result."))?
        .map_err(|error| format!("Could not read the survey JSON from {guest}. {error}"))?;
    tx.send(Msg::Aps { aps, survey_guest: Some(guest.to_owned()) }).ok();
    Ok(())
}

/// Field 3 (0-based) of a 22000 line is the AP MAC, colon-free lowercase, for both WPA*01
/// (PMKID) and WPA*02 (EAPOL). Mirrors wifi-audit's scope_22000 exactly - kept here so the
/// GUI can re-scope BEFORE cracking and never run a crack against a network the operator did
/// not select. Pinned by unit test to catch drift from the CLI.
fn scope_22000(text: &str, bssid: &str) -> Vec<String> {
    let want: String = bssid.chars().filter(|c| *c != ':' && *c != '-').collect::<String>().to_lowercase();
    text.lines()
        .filter(|l| l.starts_with("WPA*"))
        .filter(|l| l.split('*').nth(3).map(|f| f.to_lowercase() == want).unwrap_or(false))
        .map(|l| l.to_string())
        .collect()
}

/// Crack on a remote GPU box, in ONE self-cleaning ssh session.
///
/// Security design (this closed two review findings at once):
/// * Wrong-target: the guest's captures dir can hold hashes for OTHER BSSIDs, so we fetch the
///   newest capture and RE-SCOPE it client-side to the SELECTED bssid (same field-3 rule as
///   wifi-audit, unit-tested) and abort if none match. Nothing that isn't the chosen network
///   ever leaves the machine.
/// * Injection: the remote temp path is `$p`, created BY THE REMOTE SHELL via mktemp - it is
///   never interpolated from anything we build, so there is no path string to escape or inject.
///   mktemp is random and 0600 (not a fixed /tmp name).
/// * Leak: upload + run + delete happen in a single session under `trap 'rm -f -- "$p"' EXIT`,
///   so the hash file is removed on success, non-zero exit, or signal - no separate cleanup
///   call that could be skipped on an error path. There is no local temp either (the hashes ride
///   stdin), so there is nothing left behind on the Mac.
fn crack_remote(tx: &Sender<Msg>, guest: &str, out: &str, rhost: &str, rhc: &str, rwl: &str, bssid: &str) -> Result<(), String> {
    if !valid_mac(bssid) { return Err("no valid target selected".into()); }
    // newest raw capture on the guest (glob, not a fixed hash.scope name that could be stale)
    let fetch = format!("f=$(sudo ls -t {out}/hash.*.22000 2>/dev/null | head -1); [ -n \"$f\" ] && sudo cat \"$f\"", out = sh_quote(out));
    let args = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", guest, fetch.as_str()];
    tx.send(Msg::Line(format!("$ ssh {guest} '<newest hash.*.22000>'"))).ok();
    let got = Command::new("ssh").args(&args).output().map_err(|e| e.to_string())?;
    let raw = String::from_utf8_lossy(&got.stdout).into_owned();
    let scoped = scope_22000(&raw, bssid);
    if scoped.is_empty() {
        return Err(format!("no hashes for the selected BSSID {bssid} in the newest capture - run a capture for THIS target first"));
    }
    tx.send(Msg::Line(format!("{} hash(es) scoped to {bssid}", scoped.len()))).ok();
    let body = format!("{}\n", scoped.join("\n"));

    // one remote session; $p is remote-generated; trap guarantees cleanup
    let rc = format!(
        "p=$(mktemp /tmp/wifi-gui-XXXXXX) || exit 1; trap 'rm -f -- \"$p\"' EXIT; cat > \"$p\"; {} -m 22000 -a 0 \"$p\" {}",
        sh_quote(rhc), sh_quote(rwl)
    );
    let args = ["-o", "BatchMode=yes", rhost, rc.as_str()];
    stream_run(tx, "ssh", &args, Some(&body), &[]) // hashes go to ssh stdin -> cat > "$p"
}

// ---------------------------------------------------------------- app

struct App {
    #[cfg(target_os = "macos")]
    usb_check: local_usb::Check,
    audit_tools: Option<interface::AuditTools>,
    view: interface::View,
    survey_error: Option<String>,
    session_started: std::time::Instant,
    events: std::collections::VecDeque<(u64, String)>,
    advanced_settings: bool,
    // config
    // Radio backend. false = the Kali guest over SSH (the original path). true = this Mac, via the
    // userspace mt76x2u driver: no VM, no root. Native cannot do PMKID (see wifi-audit native.rs),
    // so the button is gated, not silently forwarded.
    native: bool,
    audit_local: String, // path to the wifi-audit binary on THIS machine
    country: String,     // regulatory code for the native backend, e.g. PL
    local_out: String,   // defaults to the standard macOS location; see default_captures_dir
    local_wordlist: String,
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
    survey_guest: Option<String>,
    selected: Option<usize>,
    sel_group: Option<usize>,
    sel_node: Option<usize>,
    deauth_client: String, // MAC to unicast-deauth (picked from the target's client list)
    /// BSSIDs the operator has marked as his own. Nothing that transmits at a network is allowed to
    /// act on a BSSID outside this set: the survey sees neighbours' access points too, and "deauth
    /// them all" over those is an attack on somebody else's house.
    owned: Vec<String>,

    // live survey and batch queue
    live: bool,
    /// The batch in flight: each job with the state it reached. Sequential because the radio has one
    /// owner and tunes one channel at a time - "all of them" cannot be parallel.
    queue: Vec<(Job, JobState)>,
    qcur: usize,
    confirm_batch: Option<Vec<Job>>,
    passes: u32,
    /// The job start() should run instead of the row under the cursor. Set by the queue.
    pending: Option<Job>,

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
        let mut app = App {
            #[cfg(target_os = "macos")]
            usb_check: local_usb::Check::default(),
            audit_tools: None,
            view: interface::View::Survey,
            survey_error: None,
            session_started: std::time::Instant::now(),
            events: [(0, "Session opened".into())].into(),
            advanced_settings: false,
            native: native_available(),
            audit_local: default_audit_local(),
            country: "PL".into(),
            local_out: default_captures_dir(),
            local_wordlist: String::new(),
            guest: "kali@192.168.64.4".into(),
            audit_bin: "/home/kali/wifi-audit/target/release/wifi-audit".into(),
            out_dir: "/home/kali/captures".into(),
            remote_host: "".into(),
            remote_hashcat_bin: "hashcat".into(),
            remote_wordlist: "/usr/share/wordlists/rockyou.txt".into(),
            wordlist: "/usr/share/wordlists/rockyou.txt".into(),
            seconds: 35,
            aps: Vec::new(),
            survey_guest: None,
            selected: None,
            sel_group: None,
            sel_node: None,
            deauth_client: String::new(),
            owned: Vec::new(),
            live: false,
            queue: Vec::new(),
            qcur: 0,
            confirm_batch: None,
            passes: 0,
            pending: None,
            busy: false,
            last_action: None,
            rx: Some(rx),
            tx: Some(tx),
            log: vec![if native_available() {
                "wifi-gui ready. Radio: this Mac (userspace mt76x2u) - no VM, no root.".into()
            } else {
                "wifi-gui ready. The card must be attached to the Kali VM first.".into()
            }],
        };
        // The capture directory is created here rather than at first use, so a failure to make it
        // (a read-only home, an existing file in the way) is reported once, in plain sight, instead
        // of arriving as a radio job that died before it touched the air.
        let note = if app.native {
            match ensure_private_dir(&app.local_out) {
                Ok(()) => format!("Captures: {}", app.local_out),
                Err(e) => format!("warning: {e} - set another output directory in Settings"),
            }
        } else {
            String::new()
        };
        if !note.is_empty() {
            app.log.push(note);
        }
        app
    }
}

impl App {
    fn record_event(&mut self, title: impl Into<String>) {
        if self.events.len() >= 200 {
            self.events.pop_front();
        }
        self.events.push_back((self.session_started.elapsed().as_secs(), title.into()));
    }

    /// Queue a batch and start its first job. Sequential on purpose: one radio, one channel, one
    /// owner - "them all" is a list of jobs, not a set of processes.
    fn enqueue(&mut self, jobs: Vec<Job>) {
        if jobs.is_empty() {
            self.push("nothing to queue");
            return;
        }
        self.push(format!("batch queued: {} jobs, one at a time", jobs.len()));
        self.record_event(format!("Batch started · {} jobs", jobs.len()));
        self.queue = jobs.into_iter().map(|j| (j, JobState::Pending)).collect();
        self.qcur = 0;
        self.start_next();
    }

    /// Launch the queued job at the cursor, if the radio is free.
    fn start_next(&mut self) {
        if self.busy {
            return;
        }
        if let Some(slot) = self.queue.get_mut(self.qcur) {
            slot.1 = JobState::Running;
            let (job, n) = (slot.0.clone(), self.qcur + 1);
            self.push(format!("job {n} of {}: {}", self.queue.len(), job.label));
            self.pending = Some(job.clone());
            self.start(job.action);
        }
    }

    /// Record how a job ended, then continue the batch or resume the live survey.
    fn finish_job(&mut self, ok: bool) {
        if self.qcur < self.queue.len() {
            let label = self.queue.get(self.qcur).map(|(j, _)| j.label.clone());
            if let Some(slot) = self.queue.get_mut(self.qcur) {
                slot.1 = if ok { JobState::Done } else { JobState::Failed };
            }
            if let Some(l) = label {
                self.record_event(format!("{l} · {}", if ok { "done" } else { "failed" }));
            }
            self.qcur += 1;
            if self.qcur < self.queue.len() {
                self.start_next();
                return;
            }
            let done = self.queue.iter().filter(|(_, s)| *s == JobState::Done).count();
            let failed = self.queue.iter().filter(|(_, s)| *s == JobState::Failed).count();
            self.push(format!("batch finished: {done} done, {failed} failed"));
            self.record_event(format!("Batch finished · {done} done, {failed} failed"));
            self.queue.clear();
            self.qcur = 0;
        }
        // A live survey re-runs itself. Each pass is a fresh capture window with the firmware loaded
        // again, so there is a gap of a couple of seconds between them - visible as the pass counter,
        // not hidden.
        if self.live && self.last_action == Some(Action::Scan) && ok {
            self.passes += 1;
            self.start(Action::Scan);
        }
    }

    /// Open the system panel for one of the two local paths. On its own thread: the panel is modal
    fn pick(&mut self, which: Pick) {
        let folder = which == Pick::OutDir;
        if let Some(tx) = self.tx.clone() {
            thread::spawn(move || {
                if let Some(p) = system_pick(folder) {
                    tx.send(Msg::Picked(which, p)).ok();
                }
            });
        }
    }

    fn push(&mut self, s: impl Into<String>) {
        self.log.push(s.into());
        if self.log.len() > 2000 {
            self.log.remove(0);
        }
    }

    fn drain(&mut self, ctx: &egui::Context) {
        let mut got = false;
        // take() so we don't hold &self.rx (immutable) across the loop's self mutations.
        let rx = self.rx.take();
        if let Some(r) = rx.as_ref() {
            while let Ok(m) = r.try_recv() {
                got = true;
                match m {
                    Msg::Line(l) => self.push(l),
                    Msg::Aps { aps, survey_guest } => {
                        // A live pass REPLACES the list. A BSS that stopped being heard is a fact the
                        // operator needs, so it is not kept alive by merging. The selection is
                        // re-found by BSSID, and the "mine" marks live in `owned` (keyed by BSSID) so
                        // they survive a replacement; `deauth_client` cannot, since its station list
                        // just changed.
                        let old = std::mem::take(&mut self.aps);
                        let keep_selected = self.aps.get(self.selected.unwrap_or(usize::MAX)).map(|a| a.bssid.clone());
                        self.aps = aps;
                        if !old.is_empty() {
                            self.push(format!("pass {}: {} networks", self.passes, self.aps.len()));
                        }
                        if let Some(b) = keep_selected {
                            self.selected = self.aps.iter().position(|a| a.bssid == b);
                        } else {
                            self.selected = None;
                        }
                        self.survey_guest = survey_guest;
                        self.deauth_client.clear();
                        let n = self.aps.len();
                        let g = groups_of(&self.aps).len();
                        if old.is_empty() {
                            self.push(format!("{n} networks in {g} groups"));
                        }
                    }
                    Msg::Picked(which, path) => {
                        // Applied only if it still looks like a path; the operator may have typed
                        // something odd in the panel's text field.
                        if !valid_local_path(&path) {
                            self.push("that selection cannot be used as a path".to_string());
                            continue;
                        }
                        match which {
                            Pick::OutDir => {
                                match ensure_private_dir(&path) {
                                    Ok(()) => {
                                        self.local_out.clone_from(&path);
                                        self.push(format!("Captures: {path}"));
                                        self.record_event("Output directory changed");
                                    }
                                    Err(e) => self.push(format!("warning: {e}")),
                                }
                            }
                            Pick::Wordlist => {
                                self.local_wordlist.clone_from(&path);
                                self.push(format!("Wordlist: {path}"));
                            }
                        }
                    }
                    Msg::Done(Ok(())) => {
                        if self.last_action == Some(Action::Scan) && self.survey_guest.is_none() {
                            let reason = "The guest returned no readable survey data.";
                            self.survey_error = Some(reason.into());
                            self.record_event(reason);
                            self.push(format!("[ERROR] {reason}"));
                        } else {
                            if self.last_action == Some(Action::Scan) {
                                self.record_event(format!("Survey finished · {} networks", self.aps.len()));
                            } else {
                                self.record_event("Job finished");
                            }
                            self.push("[done]");
                        }
                        self.busy = false;
                        self.finish_job(true);
                    }
                    Msg::Done(Err(e)) => {
                        if self.last_action == Some(Action::Scan) {
                            self.survey_error = Some(e.clone());
                            self.record_event(format!("Survey failed\n{e}"));
                        } else {
                            self.record_event("Job failed");
                        }
                        self.push(format!("[ERROR] {e}"));
                        self.busy = false;
                        self.finish_job(false);
                    }
                }
            }
        }
        self.rx = rx;
        if got {
            ctx.request_repaint();
        }
    }

    fn validate_deauth_client(&self) -> Result<(), &'static str> {
        if !is_unicast_station(&self.deauth_client) {
            return Err("Select a valid unicast client. Broadcast and multicast are blocked.");
        }
        if self.survey_guest.as_deref() != Some(self.guest.as_str()) {
            return Err("A successful survey from the current Kali guest is required.");
        }
        let observed_on_target = self.selected.and_then(|i| self.aps.get(i)).is_some_and(|ap| {
            ap.clients_macs
                .iter()
                .any(|mac| mac.eq_ignore_ascii_case(&self.deauth_client))
        });
        if !observed_on_target {
            return Err("The selected client was not observed on this network in the survey.");
        }
        Ok(())
    }

    fn start(&mut self, action: Action) {
        if self.busy {
            self.push("busy - wait for the current job");
            return;
        }
        // A queued job names its own target; the cursor only applies to a job the operator started
        // by hand. Taking the pending job first is what keeps a batch from drifting onto whatever row
        // happens to be highlighted when the previous job finishes.
        let job = self.pending.take();
        let bssid = job
            .as_ref()
            .map(|j| j.bssid.clone())
            .unwrap_or_else(|| {
                self.selected.and_then(|i| self.aps.get(i)).map(|a| a.bssid.clone()).unwrap_or_default()
            });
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
        if action == Action::DeauthCapture {
            if let Err(error) = self.validate_deauth_client() {
                self.push(format!("[ERROR] {error}"));
                return;
            }
        }
        if action == Action::Scan {
            self.survey_error = None;
            self.survey_guest = None;
            self.deauth_client.clear();
        }
        let mut client = self.deauth_client.clone();
        // A queued deauth carries the station chosen when the batch was built, not whatever is
        // highlighted now: the cursor moves on while the queue is still running.
        if let Some(j) = job.as_ref() {
            if !j.client.is_empty() {
                client.clone_from(&j.client);
            }
        }

        // ---- native backend: run wifi-audit on THIS machine, no ssh, no guest, no root.
        if self.native {
            if action == Action::CrackRemote {
                self.push("remote crack reads the capture from the guest; switch Radio backend to the Kali guest.");
                return;
            }
            let bin = self.audit_local.trim().to_string();
            if bin.contains('/') && !PathBuf::from(&bin).is_file() {
                self.push(format!("Could not find wifi-audit at {bin}. Set it in Settings > Advanced."));
                return;
            }
            let cc = self.country.trim().to_uppercase();
            if !cc.is_empty() && !valid_country(&cc) {
                self.push(format!("Country \"{cc}\" must be two letters, e.g. PL."));
                return;
            }
            let out = self.local_out.trim().to_string();
            let wl = self.local_wordlist.trim().to_string();
            if !valid_local_path(&out) || !valid_local_path(&wl) || !valid_local_path(&bin) {
                self.push("A local path setting contains characters that cannot be used.");
                return;
            }
            let chan = job
                .as_ref()
                .map(|j| j.chan)
                .or_else(|| self.selected.and_then(|i| self.aps.get(i)).map(|a| a.channel.max(0) as u32))
                .unwrap_or(0);
            let secs = self.seconds;
            let tx = self.tx.clone().unwrap();
            self.busy = true;
            self.last_action = Some(action);
            self.record_event(if action == Action::Scan { "Survey started (native)" } else { "Job started (native)" });
            self.push(format!("--- {} · this Mac ---", describe(action)));

            thread::spawn(move || {
                // No per-backend flags: the child is told which radio to use through its environment,
                // and the chosen station rides stdin - the same contract the guest path already uses.
                let a = native_args(action, &bssid, chan, secs, &out, &wl);
                let refs: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
                let owned_env = native_env(&cc);
                let env: Vec<(&str, &str)> =
                    owned_env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                let r = match action {
                    Action::Scan => stream_run_capture(&tx, &bin, &refs, "this Mac", &env),
                    // only a deauth needs the picked station piped in; harvest and crack take none
                    Action::DeauthCapture => stream_run(&tx, &bin, &refs, Some(&client), &env),
                    Action::Pmkid | Action::CrackLocal => stream_run(&tx, &bin, &refs, None, &env),
                    _ => Err("this action is not available on the native backend".to_string()),
                };
                tx.send(Msg::Done(r)).ok();
            });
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
        self.record_event(if action == Action::Scan { "Survey started" } else { "Job started" });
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
                    let r = stream_run_capture(&tx, "ssh", &args, guest_s, &[]);
                    tx.send(Msg::Done(r)).ok();
                }
                Action::Pmkid => {
                    let remote = format!("sudo {bin} --bssid {bssid} --auto 1 --out {out}", out = sh_quote(&out));
                    let args = ["-o", "BatchMode=yes", guest_s, remote.as_str()];
                    tx.send(Msg::Done(stream_run(&tx, "ssh", &args, None, &[]))).ok();
                }
                Action::DeauthCapture => {
                    // feed the chosen client MAC -> action_deauth takes the UNICAST branch.
                    let remote = format!("sudo {bin} --bssid {bssid} --auto 2 --out {out}", out = sh_quote(&out));
                    let args = ["-o", "BatchMode=yes", guest_s, remote.as_str()];
                    tx.send(Msg::Done(stream_run(&tx, "ssh", &args, Some(&client), &[]))).ok();
                }
                Action::CrackLocal => {
                    let remote = format!("sudo {bin} --bssid {bssid} --auto 3 --wordlist {wl} --out {out}", wl = sh_quote(&wl), out = sh_quote(&out));
                    let args = ["-o", "BatchMode=yes", guest_s, remote.as_str()];
                    tx.send(Msg::Done(stream_run(&tx, "ssh", &args, None, &[]))).ok();
                }
                Action::CrackRemote => {
                    tx.send(Msg::Done(crack_remote(&tx, &guest, &out, &rhost, &rhc, &rwl, &bssid))).ok();
                }
            }
        });
    }
}

fn describe(a: Action) -> &'static str {
    match a {
        Action::Scan => "scan (guest survey -> JSON)",
        Action::Pmkid => "passive harvest (no frames transmitted)",
        Action::DeauthCapture => "unicast deauth + handshake capture",
        Action::CrackLocal => "crack on the guest (CPU)",
        Action::CrackRemote => "crack on the remote GPU host",
    }
}

fn main() -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 720.0])
            .with_min_inner_size([600.0, 440.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Wi-Fi Audit",
        opts,
        Box::new(|cc| {
            interface::configure(&cc.egui_ctx);
            Ok(Box::new(App::default()))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read a flag's value out of a built argv. Lives here, not at module scope: it is only ever
    /// used by tests, and at module scope it warns as dead code in the release build.
    fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .map(|s| s.as_str())
    }

    fn ap(bssid: &str, essid: &str, chan: i64, signal: i64, clients: &[&str]) -> Ap {
        Ap {
            bssid: bssid.into(),
            essid: essid.into(),
            privacy: "WPA2".into(),
            akm: "PSK".into(),
            raw_akm: "1027074".into(),
            channel: chan,
            signal: Some(signal),
            clients: clients.len() as i64,
            clients_macs: clients.iter().map(|c| c.to_string()).collect(),
        }
    }

    #[test]
    fn a_mesh_ssid_is_one_network_with_several_access_points() {
        // This is the real shape of the operator's WLAN: three nodes of LAB_WIFI_2.4 on three
        // channels, plus a neighbour. Listing four "networks" made the mesh look like four targets.
        let aps = vec![
            ap("02:00:5e:10:00:a3", "LAB_WIFI_2.4", 6, -38, &["aa:aa:aa:aa:aa:aa"]),
            ap("02:00:5e:10:00:a8", "LAB_WIFI_2.4", 9, -59, &[]),
            ap("02:00:5e:10:00:a9", "LAB_WIFI_2.4", 6, -63, &["bb:bb:bb:bb:bb:bb"]),
            ap("cc:cc:cc:cc:cc:cc", "NEIGHBOUR", 1, -70, &[]),
        ];
        let g = groups_of(&aps);
        assert_eq!(g.len(), 2, "two SSIDs, not five BSSIDs: {g:?}");
        assert_eq!(g[0].name(), "LAB_WIFI_2.4");
        assert_eq!(g[0].nodes.len(), 3);
        // Ordered by the strongest node, so the network you can actually reach is at the top.
        assert_eq!(g[1].name(), "NEIGHBOUR");

        // Two cloaked BSSIDs are NOT one network: they may belong to different owners, and merging
        // them would let a deauth aimed at "the hidden network" hit a stranger's.
        let hidden = vec![ap("11:11:11:11:11:11", "", 1, -50, &[]), ap("22:22:22:22:22:22", "", 6, -55, &[])];
        let hg = groups_of(&hidden);
        assert_eq!(hg.len(), 2, "hidden BSSs stay separate: {hg:?}");
        assert_ne!(hg[0].name(), hg[1].name());
    }

    #[test]
    fn a_batch_deauth_only_covers_networks_marked_as_mine() {
        let aps = vec![
            ap("02:00:5e:10:00:a3", "LAB_WIFI_2.4", 6, -38, &["aa:aa:aa:aa:aa:aa"]),
            ap("02:00:5e:10:00:a8", "LAB_WIFI_2.4", 9, -59, &["cc:cc:cc:cc:cc:cc"]),
            ap("cc:cc:cc:cc:cc:cc", "NEIGHBOUR", 1, -70, &["dd:dd:dd:dd:dd:dd"]),
        ];
        // Nothing marked: the transmitting batch is empty, so the button cannot fire at the band.
        assert!(deauth_jobs(&aps, &[]).is_empty());
        // One node marked: only that node is queued, and it carries the station to unicast to.
        let owned = vec!["02:00:5e:10:00:a3".to_string()];
        let jobs = deauth_jobs(&aps, &owned);
        assert_eq!(jobs.len(), 1, "the neighbour is not in range of this button: {jobs:?}");
        assert_eq!(jobs[0].bssid, "02:00:5e:10:00:a3");
        assert_eq!(jobs[0].chan, 6, "each job keeps its own node's channel");
        assert_eq!(jobs[0].client, "aa:aa:aa:aa:aa:aa");
        // A marked access point with no observed station is skipped rather than deauthed blindly:
        // with no address the frame would have to be broadcast, which drops every client at once.
        let no_client = vec![ap("ee:ee:ee:ee:ee:ee", "MINE", 1, -40, &[])];
        assert!(deauth_jobs(&no_client, &["ee:ee:ee:ee:ee:ee".to_string()]).is_empty());
        // The passive batch has no such gate and no such limit - listening harms nobody.
        assert_eq!(harvest_jobs(&aps).len(), 3);
        assert!(harvest_jobs(&aps).iter().all(|j| j.action == Action::Pmkid));
    }

    #[test]
    fn captures_default_to_the_platform_location_and_are_created_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = default_captures_dir();
        assert!(!d.is_empty(), "an empty default would put captures in the working directory");
        assert!(!d.ends_with('/'), "a trailing slash reads like a mistake: {d}");
        if cfg!(target_os = "macos") {
            assert!(
                d.ends_with("Library/Application Support/Wi-Fi Audit/Captures"),
                "macOS application data belongs in Application Support, not loose in $HOME: {d}"
            );
        }
        // The whole chain is created, and the mode is forced private whatever the umask said.
        let root = std::env::temp_dir().join(format!("wg-captures-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let deep = root.join("Application Support/Wi-Fi Audit/Captures");
        ensure_private_dir(&deep.display().to_string()).expect("must create the whole chain");
        let mode = std::fs::metadata(&deep).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "a directory holding .22000 digests cannot be group-readable");
        ensure_private_dir(&deep.display().to_string()).expect("an existing directory is not an error");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_panel_leaves_an_existing_capture_directory_alone() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("wg-ensure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // A directory that already exists is not the panel's to repermission: wifi-audit refuses
        // unsafe locations, and silently chmodding them first would hide the reason.
        let shared = base.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        ensure_private_dir(&shared.display().to_string()).expect("it exists and is a directory");
        assert_eq!(
            std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            0o777,
            "the panel chmodded a directory it did not create"
        );

        // A symlinked leaf is refused outright - chmod follows links, and the panel has no business
        // reaching outside the path it was given.
        let victim = base.join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(ensure_private_dir(&link.display().to_string()).is_err());
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o755,
            "the chmod went through the symlink"
        );

        // A missing path is still created, private.
        let fresh = base.join("Application Support/Wi-Fi Audit/Captures");
        ensure_private_dir(&fresh.display().to_string()).expect("creates the chain");
        assert_eq!(std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn the_panel_refuses_to_create_captures_underneath_a_directory_it_does_not_own() {
        // The previous panel code called create_dir_all, which creates whatever it is told without
        // asking who could write in the directories it passes through. This is the case that
        // distinguishes the two: a world-writable ancestor.
        let base = std::env::temp_dir().join(format!("wg-anc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let shared = base.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();

        let target = shared.join("Wi-Fi Audit/Captures");
        let e = ensure_private_dir(&target.display().to_string())
            .expect_err("must not build under a directory anyone can write into");
        assert!(e.contains("writable beyond its owner"), "{e}");
        assert!(
            !std::path::Path::new(&target).exists(),
            "and nothing may have been created anyway"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn a_pick_is_still_checked_as_a_path_before_it_reaches_the_tool() {
        // The system panel returns a clean path, but the field next to it is editable.
        assert!(valid_local_path("/Users/x/Library/Application Support/Wi-Fi Audit/Captures"));
        assert!(!valid_local_path("two\nlines"));
        assert!(!valid_local_path("with\0nul"));
    }

    #[test]
    fn survey_failures_identify_the_stage_host_and_reported_cause() {
        let (tx, _) = channel();
        for (script, stage, reason) in [
            ("echo 'Connection timed out' >&2; exit 255", "SSH session", "Connection timed out"),
            ("echo 'adapter missing' >&2; exit 1", "Survey command", "adapter missing"),
            ("echo '{broken}'", "survey JSON", "line 1"),
            ("true", "without returning", "JSON result"),
        ] {
            let error = stream_run_capture(&tx, "sh", &["-c", script], "test-guest", &[]).unwrap_err();
            for expected in [stage, reason, "test-guest"] {
                assert!(error.contains(expected), "{error}");
            }
        }
    }

    #[test]
    fn empty_survey_and_missing_survey_have_distinct_outcomes() {
        for received_results in [true, false] {
            let mut app = App { busy: true, last_action: Some(Action::Scan), ..App::default() };
            let tx = app.tx.as_ref().unwrap();
            if received_results {
                tx.send(Msg::Aps { aps: Vec::new(), survey_guest: Some(app.guest.clone()) }).unwrap();
            }
            tx.send(Msg::Done(Ok(()))).unwrap();
            app.drain(&egui::Context::default());
            assert_eq!(app.survey_error.is_some(), !received_results);
            assert!(!app.busy);
        }
    }

    #[test]
    fn mac_validation_gates_shell_bounded_values() {
        assert!(valid_mac("02:00:5E:10:00:A1"));
        assert!(valid_mac("0200 5e1000a1".replace(' ', "").as_str()));
        assert!(!valid_mac("02:00:5E:10:00"));          // short
        assert!(!valid_mac("'; rm -rf /; '"));          // injection attempt
    }

    #[test]
    fn unicast_station_validation_rejects_group_and_invalid_addresses() {
        assert!(is_unicast_station("02:00:00:00:00:01"));
        for address in [
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
            "33:33:00:00:00:01",
            "00:00:00:00:00:00",
            "02-00-00-00-00-01",
            "02:00:00:00:00:gg",
            "",
        ] {
            assert!(!is_unicast_station(address), "accepted {address:?}");
        }
    }

    #[test]
    fn deauth_requires_client_on_selected_network_and_matching_survey_guest() {
        let aps = parse_aps(
            r#"{"aps":[
                {"bssid":"02:00:00:00:00:01","clients_macs":["02:00:00:00:00:ab","ff:ff:ff:ff:ff:ff"]},
                {"bssid":"02:00:00:00:00:02","clients_macs":["02:00:00:00:00:cd"]}
            ]}"#,
        )
        .unwrap();
        let mut app = App {
            aps,
            selected: Some(0),
            deauth_client: "02:00:00:00:00:AB".into(),
            guest: "survey-host".into(),
            survey_guest: Some("survey-host".into()),
            ..App::default()
        };
        assert!(app.validate_deauth_client().is_ok());

        app.selected = Some(1);
        assert!(app.validate_deauth_client().is_err());

        app.selected = Some(0);
        app.guest = "other-host".into();
        assert!(app.validate_deauth_client().is_err());
        app.guest = "survey-host".into();
        app.survey_guest = None;
        assert!(app.validate_deauth_client().is_err());

        app.survey_guest = Some("survey-host".into());
        app.deauth_client = "ff:ff:ff:ff:ff:ff".into();
        assert!(app.validate_deauth_client().is_err());
    }

    #[test]
    fn sh_quote_neutralises_single_quotes() {
        // a value that tries to break out of one quoted word must stay inert
        assert_eq!(sh_quote("a'b"), r#"'a'\''b'"#);
        assert_eq!(sh_quote("plain"), "'plain'");
    }

    #[test]
    fn scope_22000_keeps_only_the_selected_target() {
        // WPA*02*<eapol>*<BSSID colonless>*... - field 3 is the AP MAC (same rule as the CLI)
        let b = "02:00:5E:10:00:A1";
        let text = "WPA*02*01*aabbccddeeff*112233445566*ssid*..*\n\
                    WPA*02*01*02005e1000a1*112233445566*ssid*..*\n\
                    notawpa line";
        let s = scope_22000(text, b);
        assert_eq!(s.len(), 1, "only the selected BSSID survives");
        assert!(s[0].contains("02005e1000a1"));
        // a neighbour with an all-zero field must not be pulled in
        assert!(scope_22000("WPA*02*01*000000000000*x*y*z*\n", b).is_empty());
        // colonless input also matches (operator may paste without separators)
        assert_eq!(scope_22000(text, "02005e1000a1").len(), 1);
    }

    #[test]
    fn json_parses_the_contracts_fields() {
        let j = r#"{"aps":[{"bssid":"02:00:5e:10:00:a1","channel":1,"privacy":"WPA2","cipher":"CCMP","akm":"PSK/SAE","raw_akm":"PSK/SAE","signal":-36,"essid":"HOME_2.4","clients":2}]}"#;
        let aps = parse_aps(j).unwrap();
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].raw_akm, "PSK/SAE"); // transition half preserved for display
        assert_eq!(aps[0].signal, Some(-36));
        assert_eq!(aps[0].clients, 2);
        // absent signal -> None, not 0
        let j2 = r#"{"aps":[{"bssid":"aa:bb:cc:dd:ee:ff","channel":6,"privacy":"WPA2","raw_akm":"PSK","signal":null,"essid":"x","clients":0}]}"#;
        assert_eq!(parse_aps(j2).unwrap()[0].signal, None);
    }

    #[test]
    fn native_survey_hops_bands_and_never_triggers_an_action() {
        let a = native_args(Action::Scan, "", 1, 45, "", "");
        // a survey must scan the whole room: --chan 0 = hop, not the target's channel
        assert_eq!(flag_val(&a, "--chan"), Some("0"), "{a:?}");
        assert_eq!(flag_val(&a, "--seconds"), Some("45"));
        assert!(a.iter().any(|s| s == "--json"), "{a:?}");
        assert!(!a.iter().any(|s| s == "--auto"), "a survey must not transmit anything: {a:?}");
    }

    #[test]
    fn native_deauth_locks_the_target_channel_and_leaves_the_station_for_stdin() {
        let a = native_args(Action::DeauthCapture, "02:00:5e:10:00:a1", 1, 35, "/Users/x/captures", "");
        assert_eq!(flag_val(&a, "--bssid"), Some("02:00:5e:10:00:a1"));
        assert_eq!(flag_val(&a, "--chan"), Some("1"), "an action locks the target channel");
        assert_eq!(flag_val(&a, "--auto"), Some("2"));
        assert_eq!(flag_val(&a, "--out"), Some("/Users/x/captures"));
        // the picked station arrives on stdin, the same way it always has for the guest path
        assert!(!a.iter().any(|s| s == "--client"), "no such flag any more: {a:?}");
        assert!(!a.iter().any(|s| s == "--json"), "an action must not be parsed as a survey");
    }

    #[test]
    fn native_harvest_is_passive_and_carries_no_client() {
        let a = native_args(Action::Pmkid, "02:00:5e:10:00:a1", 1, 60, "", "");
        assert_eq!(flag_val(&a, "--auto"), Some("1"));
        assert_eq!(flag_val(&a, "--bssid"), Some("02:00:5e:10:00:a1"));
        assert_eq!(flag_val(&a, "--chan"), Some("1"));
        // a passive harvest must not be able to name a station to attack
        assert!(!a.iter().any(|s| s == "--client"), "{a:?}");
        assert!(!a.iter().any(|s| s == "--json"), "{a:?}");
    }

    #[test]
    fn native_argv_carries_no_backend_or_country_flag() {
        // backend and country travel through the child's environment; if they ever appear in argv
        // again there are two ways to say one thing, which is what this removed
        for act in [Action::Scan, Action::Pmkid, Action::DeauthCapture, Action::CrackLocal] {
            let a = native_args(act, "aa:bb:cc:dd:ee:ff", 1, 30, "/tmp/o", "/tmp/w.txt");
            for banned in ["--backend", "--country", "--client"] {
                assert!(!a.iter().any(|s| s == banned), "{banned} must not be argv: {a:?}");
            }
        }
    }

    #[test]
    fn native_backend_selection_is_passed_as_environment_not_argv() {
        // These names are the whole contract between the two programs - a rename on either side is
        // silent, so they are pinned here as well as in wifi-audit's help text.
        let e = native_env("PL");
        assert_eq!(e[0], ("WIFI_AUDIT_BACKEND".to_string(), "native".to_string()));
        assert_eq!(
            e[1],
            ("WIFI_AUDIT_COUNTRY".to_string(), "PL".to_string())
        );
        // empty country means "do not pass -C at all", which is NOT the same as passing ""
        let e2 = native_env("");
        assert_eq!(e2.len(), 1, "{e2:?}");
        assert_eq!(e2[0].0, "WIFI_AUDIT_BACKEND");
    }

    #[test]
    fn native_argv_is_execv_not_shell_and_omits_empty_optionals() {
        let a = native_args(Action::CrackLocal, "aa:bb:cc:dd:ee:ff", 0, 30, "", "");
        // the guest path wraps values in single quotes for a remote shell; this one has no shell, so
        // quoting would be passed THROUGH as literal quote characters inside a filename
        assert!(!a.iter().any(|s| s.starts_with('\'')), "shell quoting leaked into argv: {a:?}");
        assert_eq!(flag_val(&a, "--auto"), Some("3"));
        assert_eq!(flag_val(&a, "--bssid"), Some("aa:bb:cc:dd:ee:ff"));
        // unknown channel -> omitted, so the backend's own default applies instead of "0"
        assert!(!a.iter().any(|s| s == "--chan"), "{a:?}");
        for f in ["--out", "--wordlist"] {
            assert!(!a.iter().any(|s| s == f), "{f} should be omitted when empty: {a:?}");
        }
        assert!(!a.iter().any(|s| s.is_empty()), "no empty argv entries: {a:?}");
    }

    #[test]
    fn refused_actions_produce_no_radio_arguments() {
        // remote crack is a guest concept; the builder must not be able to assemble an --auto the
        // backend cannot honour if that gate is ever removed.
        for act in [Action::CrackRemote] {
            let a = native_args(act, "aa:bb:cc:dd:ee:ff", 1, 20, "/tmp/o", "/tmp/w.txt");
            assert!(a.is_empty(), "refused action must build nothing: {a:?}");
        }
    }

    #[test]
    fn seconds_is_never_zero_or_negative_for_the_radio() {
        let a = native_args(Action::Scan, "", 0, 0, "", "");
        assert_eq!(flag_val(&a, "--seconds"), Some("1"), "zero would mean no survey window");
        let b = native_args(Action::Scan, "", 0, -5, "", "");
        assert_eq!(flag_val(&b, "--seconds"), Some("1"));
    }
}
