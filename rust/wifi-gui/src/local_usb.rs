//! Local readiness for the embedded survey and the separate command-line jobs.
use super::live_survey::{UsbStatus, usb_status};
use eframe::egui;
use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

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

struct Report {
    uwifi: Option<PathBuf>,
    tools: Vec<(String, Option<PathBuf>)>,
}

#[derive(Default)]
pub(super) struct Check {
    status: Option<(Instant, UsbStatus)>,
    pending: Option<mpsc::Receiver<Report>>,
    report: Option<Report>,
    error: Option<String>,
}

impl Check {
    pub(super) fn refresh(&mut self, ctx: &egui::Context) {
        let interval = Duration::from_secs(2);
        if self
            .status
            .as_ref()
            .is_none_or(|(time, _)| time.elapsed() >= interval)
        {
            self.status = Some((Instant::now(), usb_status()));
        }
        ctx.request_repaint_after(interval);
    }

    pub(super) fn busy_message(&self) -> Option<&str> {
        match &self.status {
            Some((_, UsbStatus::Busy(message))) => Some(message),
            _ => None,
        }
    }

    /// The adapter can actually be opened now. A missing card and a card held by another
    /// driver both disable the radio buttons; they just say different things.
    pub(super) fn ready(&self) -> bool {
        matches!(self.status, Some((_, UsbStatus::Available)))
    }

    pub(super) fn status_text(&self) -> Option<(&str, bool)> {
        match &self.status {
            Some((_, UsbStatus::Available)) => Some(("MT7612U ready", true)),
            Some((_, UsbStatus::Busy(message) | UsbStatus::Unavailable(message))) => {
                Some((message.as_str(), false))
            }
            None => None,
        }
    }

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
        match &self.status {
            Some((_, UsbStatus::Available)) => ui.label("MT7612U detected · Live driver built in"),
            Some((_, UsbStatus::Busy(message) | UsbStatus::Unavailable(message))) => {
                ui.label(message)
            }
            None => ui.label("Checking the USB adapter…"),
        };
        ui.collapsing("Driver and firmware notices", |ui| {
            ui.hyperlink_to("mt76x2u-osx driver source", "https://github.com/mt76x2u-osx/mt76x2u-osx/tree/b302363b20700c29d6b17e5b157d65431ba0fdd5");
            for (name, terms) in [
                ("MT76 macOS driver", include_str!("../../wifi-audit/radio/mt76/LICENSE")),
                ("mt76 source files (BSD-3-Clause-Clear)", include_str!("../../wifi-audit/radio/mt76/LICENSES/BSD-3-Clause-Clear.txt")),
                ("mt76 upstream notice", include_str!("../../wifi-audit/radio/mt76/LICENSES/mt76.LICENSE")),
                ("MediaTek firmware", include_str!("../../wifi-audit/radio/mt76/LICENSES/LICENCE.ralink_a_mediatek_company_firmware")),
            ] {
                ui.collapsing(name, |ui| { ui.label(terms); });
            }
        });
        ui.label("Tools for command-line jobs");
        if ui
            .add_enabled(self.pending.is_none(), egui::Button::new("Check tools"))
            .clicked()
        {
            let (tx, rx) = mpsc::channel();
            self.pending = Some(rx);
            self.error = None;
            self.report = None;
            let ctx = ui.ctx().clone();
            thread::spawn(move || {
                let _ = tx.send(Report {
                    uwifi: uwifi_path(),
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

        match &report.uwifi {
            Some(p) => ui.label(format!("Userspace driver: {}", p.display())),
            None => ui.colored_label(
                ui.visuals().error_fg_color,
                "uwifi not found - set UWIFI_BIN, or build it inside the Kismet tree.",
            ),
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
                format!(
                    "Missing: {}. brew install wireshark hcxtools hashcat",
                    missing.join(", ")
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_path_lookup_never_returns_a_non_executable() {
        // a directory named like a binary must not count as found
        assert!(!exe_ok(&PathBuf::from("/tmp")));
        assert!(!exe_ok(&PathBuf::from("/definitely/not/here/uwifi")));
    }
}
