//! Local (this-Mac) radio readiness for the native backend.
//!
//! WHY THIS EXISTS. The native backend fails in one specific way that looks like something else: if
//! another userspace driver owns the adapter, every call reports
//! `could not claim interface 0: Access denied (insufficient permissions)`, which reads as a missing
//! permission. It is not one - it is contention with `mt76wland` (the operator's own MT76 macOS
//! driver) or a running Kismet server, and only one process can hold the card. `wifi-audit` checks
//! this itself, but by then the operator has already watched a job fail; showing it here turns a
//! confusing error into a checkbox.
//!
//! Nothing in this module touches the radio. It is presence detection only: ioreg for the card,
//! PATH probes for the binaries, pgrep for the holder.

use eframe::egui;
use serde::Deserialize;
use std::{env, fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command, sync::mpsc, thread};

#[derive(Deserialize)]
struct Device {
    #[serde(rename = "idVendor")]
    vendor: Option<u64>,
    #[serde(rename = "idProduct")]
    product: Option<u64>,
}

fn count_adapter(xml: &[u8]) -> Result<usize, String> {
    let devices: Vec<Device> = plist::from_bytes(xml)
        .map_err(|e| format!("Could not read the macOS USB registry response. {e}"))?;
    Ok(devices
        .iter()
        .filter(|d| d.vendor == Some(0x0e8d) && d.product == Some(0x7612))
        .count())
}

fn registry_count() -> Result<usize, String> {
    let out = Command::new("/usr/sbin/ioreg")
        .args(["-a", "-r", "-c", "IOUSBHostDevice", "-l", "-d", "1"])
        .output()
        .map_err(|e| format!("Could not query the macOS USB registry. {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "USB registry query failed ({}). {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(count_adapter(&out.stdout)?)
}

fn exe_ok(p: &PathBuf) -> bool {
    fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Look for a binary in PATH plus the usual package dirs (Finder and Terminal give GUI apps very
/// different search paths, which is why a plain `which` lookup lies here).
pub(super) fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH").unwrap_or_default();
    env::split_paths(&path)
        .chain(["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"].map(PathBuf::from))
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|p| exe_ok(p))
}

/// The userspace Wi-Fi driver. Not installed system-wide: it is a build product inside the Kismet
/// source tree, so honour an override and then the known build locations, exactly as wifi-audit's
/// own discovery does (the two must agree or the panel would say "ready" about a card wifi-audit
/// cannot drive).
pub fn uwifi_path() -> Option<PathBuf> {
    if let Some(p) = env::var_os("UWIFI_BIN") {
        let pb = PathBuf::from(&p);
        if exe_ok(&pb) {
            return Some(pb);
        }
    }
    if let Some(p) = find_in_path("uwifi") {
        return Some(p);
    }
    let home = env::var("HOME").unwrap_or_default();
    for rel in [
        "devel/kismet-src/kismet/capture_userspace_usb_wifi/userspace-wifi/uwifi",
        "devel/mt76-osx-goldengate/build/uwifi",
    ] {
        let p = PathBuf::from(&home).join(rel);
        if exe_ok(&p) {
            return Some(p);
        }
    }
    None
}

/// The registry exposes the exclusive claimant even when process enumeration is unavailable.
/// Query interface nodes at depth one: ordinary device-level user clients can be shared.
pub(super) fn exclusive_owner() -> Option<String> {
    let report = Command::new("/usr/sbin/ioreg")
        .args(["-r", "-c", "IOUSBHostInterface", "-d", "1", "-l", "-w0"])
        .output().ok()?;
    if !report.status.success() { return None; }
    mt7612u_owner(&String::from_utf8_lossy(&report.stdout)).map(str::to_owned)
}

fn mt7612u_owner(registry: &str) -> Option<&str> {
    let mut matching = registry.split("\n+-o ").filter_map(|interface| {
        let field = |key: &str| interface.lines().find_map(|line| {
            let (name, value) = line.trim().split_once(" = ")?;
            (name == key).then(|| value.trim_matches('"'))
        });
        (field("\"idVendor\"") == Some("3725")
            && field("\"idProduct\"") == Some("30226")
            && field("\"bInterfaceNumber\"") == Some("0"))
            .then(|| field("\"UsbExclusiveOwner\""))
    });
    let owner = matching.next()??;
    // The driver's index cannot identify which one owns this name on a multi-adapter Mac.
    if matching.next().is_some() { None } else { Some(owner) }
}

/// Does this `pgrep -fl` line name a process that really owns the USB card? `build/sim/mt76wland`
/// shares the executable name but drives the simulated radio and never opens libusb - counting it as
/// a holder would tell the operator to stop a daemon that is not in the way. Must stay in step with
/// wifi-audit's `native::is_real_holder`.
pub fn is_real_holder(line: &str) -> bool {
    let l = line.trim();
    !l.is_empty()
        && !l.contains("/sim/")
        && !l.contains("pgrep")
        && !l.contains("wifi-audit")
        && !l.contains("wifi-gui")
}

/// Name any process that already owns the adapter, so "Access denied" is never chased as a
/// permissions problem. No shell is involved, and our own lines are ignored.
fn card_holder() -> Option<String> {
    for pat in ["mt76wland", "kismet_cap_usbwifi"] {
        let Ok(out) = Command::new("pgrep").args(["-fl", pat]).output() else {
            continue;
        };
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if line.contains(pat) && is_real_holder(line) {
                return Some(line.trim().to_string());
            }
        }
    }
    None
}

struct Report {
    adapters: Result<usize, String>,
    uwifi: Option<PathBuf>,
    holder: Option<String>,
    tools: Vec<(String, Option<PathBuf>)>,
}

#[derive(Default)]
pub(super) struct Check {
    pending: Option<mpsc::Receiver<Report>>,
    report: Option<Report>,
    error: Option<String>,
}

impl Check {
    pub(super) fn show(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(report) => {
                    self.report = Some(report);
                    self.pending = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.error = Some("The USB check stopped unexpectedly.".into());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        ui.label("Check this Mac for the MT7612U, the userspace driver, and anything already holding the card.");
        if ui
            .add_enabled(
                self.pending.is_none(),
                egui::Button::new("Check local adapter"),
            )
            .clicked()
        {
            let (tx, rx) = mpsc::channel();
            self.pending = Some(rx);
            self.error = None;
            self.report = None;
            let ctx = ui.ctx().clone();
            thread::spawn(move || {
                let _ = tx.send(Report {
                    adapters: registry_count(),
                    uwifi: uwifi_path(),
                    holder: exclusive_owner().or_else(card_holder),
                    tools: ["tshark", "hcxpcapngtool", "hashcat"]
                        .iter()
                        .map(|t| (t.to_string(), find_in_path(t)))
                        .collect(),
                });
                ctx.request_repaint();
            });
        }
        if self.pending.is_some() {
            ui.spinner();
        }
        if let Some(error) = &self.error {
            ui.label(error);
        }
        let Some(report) = &self.report else { return };

        match &report.adapters {
            Ok(0) => ui.colored_label(
                ui.visuals().error_fg_color,
                "MT7612U (0e8d:7612) is not on the USB bus - plug it in (a shared hub drops it; use a direct port).",
            ),
            Ok(n) => ui.label(format!("MT7612U (0e8d:7612) visible on USB · {n} detected")),
            Err(error) => ui.label(error),
        };
        match &report.uwifi {
            Some(p) => ui.label(format!("Userspace driver: {}", p.display())),
            None => ui.colored_label(
                ui.visuals().error_fg_color,
                "uwifi not found - set UWIFI_BIN, or build it inside the Kismet tree.",
            ),
        };
        match &report.holder {
            Some(l) => ui.colored_label(
                ui.visuals().warn_fg_color,
                format!("Card is held by another driver: {l}. Stop it before a native job can run."),
            ),
            None => ui.label("Card is free (no mt76wland or Kismet instance found)."),
        };
        let missing: Vec<String> = report
            .tools
            .iter()
            .filter(|(_, p)| p.is_none())
            .map(|(t, _)| t.clone())
            .collect();
        if missing.is_empty() {
            ui.label("tshark, hcxpcapngtool and hashcat are present.");
        } else {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                format!("Missing: {}. brew install wireshark hcxtools hashcat", missing.join(", ")),
            );
        }
        let ready = matches!(&report.adapters, Ok(n) if *n > 0)
            && report.uwifi.is_some()
            && report.holder.is_none()
            && report.tools.iter().all(|(_, p)| p.is_some());
        ui.label(if ready {
            "Native backend is ready - capture and deauth run on this Mac with no root and no VM."
        } else {
            "Native backend is not ready yet. PMKID stays on the Kali guest regardless."
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_owner_is_specific_to_the_interface_and_device() {
        let interface = |vendor, product, number, owner: &str| format!(
            "+-o USB interface\n  \"idVendor\" = {vendor}\n  \"idProduct\" = {product}\n  \"bInterfaceNumber\" = {number}\n  \"UsbExclusiveOwner\" = \"{owner}\""
        );
        let other = interface(1, 30226, 0, "other");
        let wifi = interface(3725, 30226, 0, "pid 123, mt76wland");
        let registry = format!("{other}\n{wifi}\n{}", interface(3725, 30226, 1, "other"));
        assert_eq!(mt7612u_owner(&registry), Some("pid 123, mt76wland"));
        assert_eq!(mt7612u_owner(&format!("{registry}\n{wifi}")), None);
        assert_eq!(mt7612u_owner(&other), None);
    }

    #[test]
    fn counts_only_pairs_on_the_same_device() {
        let data = br#"<plist version="1.0"><array>
            <dict><key>idVendor</key><integer>3725</integer></dict>
            <dict><key>idProduct</key><integer>30226</integer></dict>
            <dict><key>idVendor</key><integer>3725</integer><key>idProduct</key><integer>30226</integer></dict>
        </array></plist>"#;
        assert_eq!(count_adapter(data).unwrap(), 1);
        assert!(count_adapter(b"invalid").is_err());
    }

    #[test]
    fn a_path_lookup_never_returns_a_non_executable() {
        // a directory named like a binary must not count as found
        assert!(!exe_ok(&PathBuf::from("/tmp")));
        assert!(!exe_ok(&PathBuf::from("/definitely/not/here/uwifi")));
    }

    #[test]
    fn simulated_driver_instance_is_not_reported_as_a_holder() {
        assert!(is_real_holder(
            "33576 /Users/x/devel/mt76-osx-goldengate/build/mt76wland -p netif=feth"
        ));
        assert!(!is_real_holder(
            "39316 /Users/x/devel/mt76-osx-goldengate/build/sim/mt76wland -p netif=test"
        ));
        assert!(!is_real_holder("1234 pgrep -fl mt76wland"));
        assert!(!is_real_holder(""));
    }

    #[test]
    #[ignore = "queries the current Mac's USB registry and process table"]
    fn inspect_host() {
        eprintln!(
            "Matching adapters: {}. uwifi: {:?}. holder: {:?}",
            registry_count().unwrap(),
            uwifi_path(),
            card_holder()
        );
    }
}
