//! Decoding of survey fields shared by the snapshot and live displays.

/// One predicate for "this character must never reach a terminal or a record boundary",
/// so sanitize() and the ESSID rejection cannot drift apart. Covers C0/C1 + DEL, the
/// zero-width and bidi controls, line/paragraph separators, and the BOM. A lone
/// U+202E (RIGHT-TO-LEFT OVERRIDE) is enough to make a hostile ESSID print as something
/// other than what it is on your terminal.
pub fn is_untrusted_ch(c: char) -> bool {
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
