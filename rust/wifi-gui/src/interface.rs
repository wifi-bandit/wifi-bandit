/// Curated wordlists by language, plus the flags that combine and mutate them. Kept in one
/// place so the panel and the website cannot describe two different attacks.
const WORDLIST_GUIDE: &str = "https://www.salamacchine.it/apps/wifi-bandit/#wordlists";
const OFFICIAL_SITE: &str = "https://wifi-bandit.github.io";

mod appearance;
pub(crate) use appearance::configure;
use appearance::{BUTTON_BLUE, PRESSED_BLUE, Palette};
#[cfg(target_os = "macos")]
mod toolbar;
mod tools;
#[cfg(target_os = "macos")]
pub(crate) use toolbar::Toolbar;
pub(super) use tools::AuditTools;

use super::{Action, App};
use std::path::{Path, PathBuf};
use eframe::egui::{
    self, Align, Button, Color32, FontId, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
    TextEdit, TextStyle, Ui,
};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum View {
    Survey,
    Tools,
    // Reached from Tools, not from the main toolbar: they are utilities, not the audit itself.
    PasswordPolicy,
    FileCatalog,
    Captures,
    Activity,
    Settings,
}

impl View {
    const ALL: [Self; 4] = [Self::Survey, Self::Tools, Self::Activity, Self::Settings];

    fn title(self) -> &'static str {
        match self {
            Self::Survey => "Network survey",
            Self::Tools => "Tools",
            Self::PasswordPolicy => "Password policy",
            Self::FileCatalog => "File catalog",
            Self::Captures => "Captures",
            Self::Activity => "Activity",
            Self::Settings => "Settings",
        }
    }
}

// A scalable Wi-Fi mark for the survey empty state.
fn radio_mark(ui: &mut Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::Vec2::splat(size), egui::Sense::hover());
    let origin = rect.center_bottom() - egui::vec2(0.0, size * 0.19);
    for scale in [0.28, 0.52] {
        let points = (0..=18)
            .map(|i| {
                let angle = (i as f32 / 18.0 - 0.5) * 1.68;
                origin + egui::vec2(angle.sin(), -angle.cos()) * size * scale
            })
            .collect();
        ui.painter()
            .add(egui::Shape::line(points, Stroke::new(size * 0.065, color)));
    }
    ui.painter().circle_filled(origin, size * 0.06, color);
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain(ctx);
        #[cfg(target_os = "macos")]
        if let Some(session) = &mut self.live_survey {
            let was_running = session.running();
            session.poll();
            if session.running() {
                ctx.request_repaint_after(std::time::Duration::from_millis(250));
            } else if was_running {
                let message = session
                    .error
                    .clone()
                    .unwrap_or_else(|| if session.duration.is_some() && !session.stopping { "Scan complete".into() } else { "Survey stopped".into() });
                self.record_event(&message);
                self.push(message);
            }
        }
        let compact = ctx.screen_rect().width() < 850.0;
        #[cfg(target_os = "macos")]
        let native_navigation = self.toolbar.is_some();
        #[cfg(not(target_os = "macos"))]
        let native_navigation = false;
        #[cfg(target_os = "macos")]
        if let Some(page) = self.toolbar.as_ref().and_then(Toolbar::take_request) {
            self.navigate(page);
        }
        if !native_navigation {
            egui::TopBottomPanel::top("navigation").show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for page in View::ALL {
                        if ui
                            .selectable_label(self.view == page, page.title())
                            .clicked()
                        {
                            self.navigate(page);
                        }
                    }
                });
            });
        }

        #[cfg(target_os = "macos")]
        if self.native {
            self.usb_check.refresh(ctx);
            if let Some(message) = self.usb_check.busy_message() {
                egui::TopBottomPanel::top("usb_owner").show(ctx, |ui| {
                    ui.colored_label(ui.visuals().warn_fg_color, message);
                });
            }
        }

        egui::TopBottomPanel::bottom("status")
            .frame(
                Frame::new()
                    .fill(ctx.style().visuals.faint_bg_color)
                    .inner_margin(Margin::symmetric(16, 5)),
            )
            .show(ctx, |ui| {
                let p = Palette::of(ui);
                ui.horizontal(|ui| {
                    let radio = if self.native {
                        "This Mac · mt76x2u"
                    } else {
                        "Kali guest"
                    };
                    ui.label(RichText::new(radio).size(12.0).color(p.secondary));
                    ui.separator();
                    ui.label(
                        RichText::new(if self.live_radio_busy() {
                            "Survey running"
                        } else if self.busy {
                            "Radio busy"
                        } else {
                            "Idle"
                        })
                        .size(12.0)
                        .color(p.secondary),
                    );
                    let dir = if self.native {
                        &self.local_out
                    } else {
                        &self.out_dir
                    };
                    let dir = if dir.is_empty() {
                        "Default folder"
                    } else {
                        dir
                    };
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.live_radio_busy() {
                            ui.label(
                                RichText::new("Listening only")
                                    .size(12.0)
                                    .color(p.secondary),
                            );
                            return;
                        }
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("Captures  ·  {dir}"))
                                    .size(12.0)
                                    .color(p.secondary),
                            )
                            .truncate(),
                        )
                        .on_hover_text(dir);
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(ctx.style().visuals.panel_fill)
                    .inner_margin(Margin::same(if compact { 18 } else { 28 })),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical().id_salt(self.view).show(ui, |ui| {
                    let width = match self.view {
                        View::Survey if !self.aps.is_empty() => ui.available_width(),
                        _ => ui.available_width().min(784.0),
                    };
                    ui.vertical_centered(|ui| {
                        ui.allocate_ui_with_layout(
                            egui::vec2(width, 0.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_width(width);
                                ui.horizontal(|ui| {
                                    ui.label(title(self.view.title(), 26.0));
                                    if self.busy {
                                        ui.spinner();
                                    }
                                });
                                ui.add_space(12.0);
                                match self.view {
                                    View::Survey => self.survey(ui),
                                    View::Tools => self.tools(ui),
                                    View::Captures => self.captures(ui),
                                    View::PasswordPolicy => self
                                        .audit_tools
                                        .get_or_insert_with(AuditTools::new)
                                        .policy_page(ui),
                                    View::FileCatalog => self
                                        .audit_tools
                                        .get_or_insert_with(AuditTools::new)
                                        .catalog_page(ui),
                                    View::Activity => self.activity(ui),
                                    View::Settings => self.settings(ui),
                                }
                            },
                        );
                    });
                });
            });
        #[cfg(target_os = "macos")]
        if let Some(toolbar) = &self.toolbar {
            toolbar.sync(self.view);
        }
    }
}

impl App {
    fn navigate(&mut self, page: View) {
        if self.view == View::PasswordPolicy
            && page != self.view
            && let Some(tools) = &mut self.audit_tools
        {
            tools.clear_sample();
        }
        self.view = page;
    }

    fn tools(&mut self, ui: &mut Ui) {
        let p = Palette::of(ui);
        ui.label(
            RichText::new("Utilities that are not part of the radio flow.")
                .color(p.secondary),
        );
        ui.add_space(14.0);
        let mut open = None;
        sheet(ui, |ui| {
            for (name, hint, view) in [
                (
                    "Captures",
                    "Browse, reveal or delete the .22000 files in the output folder.",
                    View::Captures,
                ),
                (
                    "Password policy",
                    "Check a sample against the rules you use.",
                    View::PasswordPolicy,
                ),
                (
                    "File catalog",
                    "Keep local file references with tags.",
                    View::FileCatalog,
                ),
            ] {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(title(name, 17.0));
                        ui.label(RichText::new(hint).size(13.0).color(p.secondary));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Open").clicked() {
                            open = Some(view);
                        }
                    });
                });
                ui.separator();
            }
        });
        ui.add_space(14.0);
        sheet(ui, |ui| {
            ui.label(title("Wordlist guide", 17.0));
            ui.label(
                RichText::new("Curated lists by language, plus the hashcat flags that combine and mutate them.")
                    .size(13.0)
                    .color(p.secondary),
            );
            ui.hyperlink_to("salamacchine.it/apps/wifi-bandit", WORDLIST_GUIDE);
        });
        ui.add_space(14.0);
        sheet(ui, |ui| {
            ui.label(title("Official site", 17.0));
            ui.label(
                RichText::new("Overview, the MT76 adapter guide and the developer docs.")
                    .size(13.0)
                    .color(p.secondary),
            );
            ui.hyperlink_to("wifi-bandit.github.io", OFFICIAL_SITE);
        });
        if let Some(view) = open {
            self.navigate(view);
        }
    }

    fn captures(&mut self, ui: &mut Ui) {
        let p = Palette::of(ui);
        ui.label(
            RichText::new("This Mac's output folder. A .22000 is a password under attack.")
                .size(13.0)
                .color(p.secondary),
        );
        ui.add_space(10.0);
        let dir = self.local_out.clone();
        ui.horizontal(|ui| {
            ui.add(
                egui::Label::new(RichText::new(&dir).monospace().size(12.0).color(p.secondary))
                    .truncate(),
            )
            .on_hover_text(&dir);
            if ui.button("Choose folder").clicked() {
                self.pick(super::Pick::OutDir);
            }
            if ui.button("Reveal folder").clicked() {
                open_folder(&dir);
            }
        });
        ui.add_space(8.0);

        if let Some(path) = self.pending_delete.clone() {
            sheet(ui, |ui| {
                ui.label(title("Delete capture", 17.0));
                ui.label(
                    RichText::new(path.file_name().unwrap_or_default().to_string_lossy())
                        .monospace()
                        .size(12.5),
                );
                ui.label(
                    RichText::new("The digest is gone; this cannot be undone.")
                        .size(12.5)
                        .color(p.error),
                );
                ui.horizontal(|ui| {
                    if ui.button("Delete file").clicked() {
                        match delete_capture(&path, &dir) {
                            Ok(()) => self.push(format!(
                                "deleted {}",
                                path.file_name().unwrap_or_default().to_string_lossy()
                            )),
                            Err(error) => self.push(format!("delete failed: {error}")),
                        }
                        self.pending_delete = None;
                    }
                    if ui.button("Cancel").clicked() {
                        self.pending_delete = None;
                    }
                });
            });
            ui.add_space(10.0);
        }

        let files = capture_files(&dir);
        if files.is_empty() {
            ui.label(
                RichText::new("No .22000 files in this folder yet.")
                    .color(p.secondary),
            );
            return;
        }
        ScrollArea::vertical()
            .id_salt("capture_browser")
            .max_height(520.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for file in &files {
                    sheet(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(title(&file.name, 16.0));
                                ui.label(
                                    RichText::new(format!(
                                        "{} · {} hash{}",
                                        human_size(file.bytes),
                                        file.hashes,
                                        if file.hashes == 1 { "" } else { "es" }
                                    ))
                                    .size(12.0)
                                    .color(p.secondary),
                                );
                                if !file.ssids.is_empty() {
                                    ui.label(
                                        RichText::new(file.ssids.join(" · "))
                                            .size(12.5),
                                    );
                                }
                                if !file.bssids.is_empty() {
                                    ui.label(
                                        RichText::new(file.bssids.join("  "))
                                            .monospace()
                                            .size(11.5)
                                            .color(p.secondary),
                                    );
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("Delete").clicked() {
                                    self.pending_delete = Some(file.path.clone());
                                }
                                if ui.button("Reveal").clicked() {
                                    reveal(&file.path);
                                }
                            });
                        });
                    });
                }
            });
    }

    fn survey(&mut self, ui: &mut Ui) {
        // One row that says what the radio is and lets you start it. In native mode there is no
        // guest to name, so the host field must neither be shown as the subject of the panel nor
        // gate the button - that coupling is what made the guest the only possible path.
        let p = Palette::of(ui);
        sheet(ui, |ui| {
            let details_width = (ui.available_width() - 230.0).max(140.0);
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(details_width);
                    ui.label(title(
                        if self.native {
                            "This Mac"
                        } else {
                            "Kali guest"
                        },
                        14.0,
                    ));
                    if self.native {
                        ui.label(
                            RichText::new("MT7612U · userspace driver")
                                .size(15.0)
                                .color(p.ink),
                        );
                        #[cfg(target_os = "macos")]
                        if let Some((text, ok)) = self.usb_check.status_text() {
                            ui.label(
                                RichText::new(text)
                                    .size(12.0)
                                    .color(if ok { p.success } else { p.warning }),
                            );
                        }
                    } else {
                        let width = (ui.available_width() - 20.0).clamp(140.0, 320.0);
                        ui.add_sized(
                            [width, 32.0],
                            TextEdit::singleline(&mut self.guest)
                                .vertical_align(Align::Center)
                                .margin(Margin::symmetric(8, 4))
                                .font(TextStyle::Monospace)
                                .hint_text("user@host"),
                        );
                    }
                    ui.label(
                        RichText::new(if self.live_radio_busy() {
                            #[cfg(target_os = "macos")]
                            let timed = self.live_survey.as_ref().and_then(|s| s.duration);
                            #[cfg(not(target_os = "macos"))]
                            let timed: Option<std::time::Duration> = None;
                            timed.map_or_else(|| "Continuous passive survey".into(), |d| format!("Scanning for {} s", d.as_secs()))
                        } else {
                            format!("Scan duration  ·  {} s", self.seconds)
                        })
                        .size(12.0)
                        .color(p.secondary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let enabled = !self.busy
                        && !self.live_radio_busy()
                        && (self.native || !self.guest.trim().is_empty());
                    #[cfg(target_os = "macos")]
                    let enabled = enabled && (!self.native || self.usb_check.ready());
                    #[cfg(target_os = "macos")]
                    if self.native {
                        let running = self.live_radio_busy();
                        let stopping = self
                            .live_survey
                            .as_ref()
                            .is_some_and(|s| s.running() && s.stopping);
                        let label = if stopping {
                            "Stopping…"
                        } else if running {
                            "Stop survey"
                        } else {
                            "Live"
                        };
                        if ui
                            .add_enabled(
                                !self.busy && !stopping && (running || self.usb_check.ready()),
                                Button::new(label).selected(running),
                            )
                            .on_hover_text("Listen for beacons using the built-in MT7612U driver.")
                            .clicked()
                        {
                            if running {
                                self.live_survey.as_mut().unwrap().stop();
                            } else {
                                self.live = false;
                                self.live_survey =
                                    Some(super::live_survey::Session::start(None));
                                self.record_event("Live survey started");
                                ui.ctx().request_repaint();
                            }
                        }
                    }
                    if !self.native
                        && ui
                            .selectable_label(self.live, "Live")
                            .on_hover_text("Repeat the guest survey until stopped.")
                            .clicked()
                    {
                        self.live = !self.live;
                        if self.live && !self.busy {
                            self.start(Action::Scan);
                        } else if !self.live {
                            self.push("live survey stopped");
                        }
                    }
                    #[cfg(target_os = "macos")]
                    if self.native {
                        ui.add_enabled_ui(enabled, |ui| {
                            ui.menu_button("⋯", |ui| {
                                if ui.button("Detailed scan with client observations").clicked() {
                                    ui.close_menu();
                                    self.live_survey = None;
                                    self.start(Action::Scan);
                                }
                            }).response.on_hover_text("More scan options");
                        });
                    }
                    ui.scope(|ui| {
                        let widgets = &mut ui.visuals_mut().widgets;
                        widgets.inactive.weak_bg_fill = BUTTON_BLUE;
                        widgets.inactive.fg_stroke.color = Color32::WHITE;
                        widgets.hovered.weak_bg_fill = PRESSED_BLUE;
                        widgets.active.weak_bg_fill = PRESSED_BLUE;
                        if ui
                            .add_enabled(
                                enabled,
                                Button::new(RichText::new("Scan networks").color(Color32::WHITE))
                                    .min_size(egui::vec2(116.0, 28.0))
                                    .corner_radius(7),
                            )
                            .clicked()
                        {
                            #[cfg(target_os = "macos")]
                            if self.native {
                                let duration = std::time::Duration::from_secs(self.seconds.max(1) as u64);
                                self.live = false;
                                self.live_survey = Some(super::live_survey::Session::start(Some(duration)));
                                self.record_event("Network scan started");
                                return;
                            }
                            self.start(Action::Scan);
                        }
                    });
                });
            });
        });
        ui.add_space(14.0);
        #[cfg(target_os = "macos")]
        if self.native
            && let Some(session) = &self.live_survey
        {
            if live_results(ui, session) {
                self.live_survey = None;
            }
            return;
        }
        if let Some(reason) = &self.survey_error {
            let reason = reason.clone();
            sheet(ui, |ui| {
                ui.horizontal_top(|ui| {
                    ui.label(RichText::new("!").size(20.0).strong().color(p.error));
                    ui.vertical(|ui| {
                        ui.label(title("Survey failed", 18.0));
                        // The tool's own words, in the tool's own font: this line is the diagnosis,
                        // not decoration, and it must be readable exactly as printed.
                        for line in reason.lines() {
                            ui.label(RichText::new(line).monospace().size(13.0));
                        }
                        if ui.button("View activity").clicked() {
                            self.view = View::Activity;
                        }
                    });
                });
            });
            if self.aps.is_empty() {
                return;
            }
        }
        if self.aps.is_empty() {
            let (heading, note) = if self.busy && self.last_action == Some(Action::Scan) {
                (
                    "Survey in progress",
                    "Listening. The window closes and results appear together.",
                )
            } else if self.survey_guest.is_some() {
                (
                    "No networks found",
                    "The survey finished and returned zero networks.",
                )
            } else if self.native {
                #[cfg(target_os = "macos")]
                let ready = self.usb_check.ready();
                #[cfg(not(target_os = "macos"))]
                let ready = false;
                if ready {
                    ("Ready for your first survey", "Choose Scan networks.")
                } else {
                    ("No adapter", "Connect the MT7612U to this Mac, then Scan networks.")
                }
            } else {
                (
                    "Ready for your first survey",
                    "Attach the adapter to the Kali guest, then Scan networks.",
                )
            };
            let top = (ui.available_height() * 0.17).clamp(10.0, 72.0);
            ui.vertical_centered(|ui| {
                ui.add_space(top);
                radio_mark(ui, 56.0, p.secondary);
                ui.add_space(4.0);
                ui.heading(heading);
                ui.add(
                    egui::Label::new(RichText::new(note).color(p.secondary))
                        .halign(Align::Center)
                        .wrap(),
                );
            });
            return;
        }

        let groups = super::groups_of(&self.aps);
        let nodes = self.aps.len();
        ui.heading(format!(
            "{count} {what}",
            count = groups.len(),
            what = if groups.len() == 1 { "network" } else { "networks" }
        ));
        if nodes != groups.len() {
            // Say it out loud: on this mesh nine BSSIDs are three networks, and a list that silently
            // merged them would hide where the deauth actually lands.
            ui.label(
                RichText::new(format!("{nodes} access points, grouped by SSID"))
                    .size(12.5)
                    .color(p.secondary),
            );
        }
        let width = ui.available_width();
        // The list is inside a vertical `allocate_ui_with_layout`, so `available_height()` here is the
        // height of a box that has not been given one yet - it reported ~270 and clipped the list to
        // three rows in a window with room for eight. Take the screen height and subtract what the
        // header, toolbar and status strip actually occupy.
        let list_height = (ui.ctx().screen_rect().height() - 300.0).clamp(220.0, 640.0);
        // The detail column is shown whether or not a row is picked. Hiding it until selection made
        // the whole right half of the window look broken, and gave no hint of what the rows are for.
        if width >= 760.0 {
            let left = (width - 24.0) * 0.52;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 24.0;
                ui.allocate_ui_with_layout(
                    egui::vec2(left, list_height),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(left);
                        self.group_list(ui, list_height);
                    },
                );
                ui.allocate_ui_with_layout(
                    egui::vec2(width - left - 24.0, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        self.show_target(ui, self.selected);
                    },
                );
            });
        } else {
            self.group_list(ui, list_height);
            if self.selected.is_some() {
                ui.add_space(8.0);
                ui.separator();
                self.show_target(ui, self.selected);
            }
        }
    }

    /// One row per SSID. The nodes behind it are listed inside, because a deauth still needs one
    /// BSSID and one channel - grouping is a way of seeing, not a way of pretending the radio works
    /// on a name.
    fn group_list(&mut self, ui: &mut Ui, list_height: f32) {
        let p = Palette::of(ui);
        let groups = super::groups_of(&self.aps);
        ScrollArea::vertical()
            .id_salt("group_rows")
            .max_height(list_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (gi, g) in groups.iter().enumerate() {
                    let picked = self.sel_group == Some(gi);
                    let best = g
                        .nodes
                        .iter()
                        .filter_map(|i| self.aps.get(*i))
                        .filter_map(|a| a.signal)
                        .max();
                    let clients: i64 = g.nodes.iter().filter_map(|i| self.aps.get(*i)).map(|a| a.clients).sum();
                    let chans: Vec<i64> = {
                        let mut c: Vec<i64> = g.nodes.iter().filter_map(|i| self.aps.get(*i)).map(|a| a.channel).collect();
                        c.sort();
                        c.dedup();
                        c
                    };
                    let mine = g
                        .nodes
                        .iter()
                        .filter_map(|i| self.aps.get(*i))
                        .all(|a| self.owned.contains(&a.bssid))
                        && !g.nodes.is_empty();
                    let frame = Frame::new()
                        .fill(if picked { p.tint } else { p.surface })
                        .stroke(Stroke::new(if picked { 1.5 } else { 1.0 }, if picked { p.accent } else { p.separator }))
                        .corner_radius(8)
                        .inner_margin(Margin::same(12));
                    let resp = frame.show(ui, |ui| {
                        // A plain horizontal per line, and nothing that claims the remaining height:
                        // a `with_layout` inside `horizontal_top` next to a two-line block stretched
                        // the row to the full list height and dropped "mark mine" at the bottom.
                        ui.horizontal(|ui| {
                            ui.add_space(2.0);
                            paint_signal(ui, best);
                            ui.add_space(8.0);
                            ui.label(RichText::new(g.name()).size(15.0).color(p.ink));
                            if g.nodes.len() > 1 {
                                ui.label(
                                    RichText::new(format!("{} nodes", g.nodes.len()))
                                        .size(11.5)
                                        .color(p.secondary),
                                );
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                // The ownership mark is the gate on everything that transmits, so it
                                // is a separate click target from selecting the row.
                                let label = if mine { "mine" } else { "mark mine" };
                                let r = ui.button(label).on_hover_text(
                                    "Only marked networks can be deauthenticated.",
                                );
                                if r.clicked() {
                                    for i in &g.nodes {
                                        let b = self.aps[*i].bssid.clone();
                                        if mine {
                                            self.owned.retain(|o| o != &b);
                                        } else if !self.owned.contains(&b) {
                                            self.owned.push(b);
                                        }
                                    }
                                }
                            });
                        });
                        let sec = g
                            .nodes
                            .iter()
                            .filter_map(|i| self.aps.get(*i))
                            .next()
                            .map(|a| {
                                // The decoded AKM belongs here: "WPA2-PSK" says something,
                                // "WPA2" alone does not distinguish it from an enterprise BSS.
                                let akm = if a.akm.is_empty() { "" } else { &a.akm[..] };
                                if a.raw_akm.contains("SAE") {
                                    "WPA3".to_string()
                                } else if akm.is_empty() {
                                    a.privacy.clone()
                                } else {
                                    format!("{}-{akm}", a.privacy)
                                }
                            })
                            .unwrap_or_default();
                        ui.horizontal(|ui| {
                            ui.add_space(30.0);
                            ui.label(
                                RichText::new(format!(
                                    "ch {} · {} · {} · {} {}",
                                    if chans.len() == 1 {
                                        chans[0].to_string()
                                    } else {
                                        chans.iter().map(|c| c.to_string()).collect::<Vec<_>>().join("/")
                                    },
                                    if sec.is_empty() { "open" } else { &sec },
                                    best.map_or_else(|| "signal unknown".into(), |s| format!("{s} dBm")),
                                    clients,
                                    if clients == 1 { "client" } else { "clients" }
                                ))
                                .size(12.5)
                                .color(p.secondary),
                            );
                        });
                    })
                    .response
                    .on_hover_text("Open this network")
                    .interact(egui::Sense::click());
                    if resp.clicked() {
                        if self.sel_group != Some(gi) {
                            self.sel_group = Some(gi);
                            self.sel_node = Some(0);
                            self.deauth_client.clear();
                        }
                        // The old single-index selection still drives the guest path, so keep it in
                        // step with the strongest node of the group rather than two sources of truth.
                        self.selected = g
                            .nodes
                            .iter()
                            .max_by_key(|i| self.aps.get(**i).and_then(|a| a.signal).unwrap_or(i64::MIN))
                            .copied();
                    }
                }
            });
    }

    fn activity(&self, ui: &mut Ui) {
        let p = Palette::of(ui);
        ui.label(RichText::new("Events from this app session, newest first.").color(p.secondary));
        ui.add_space(14.0);
        sheet(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(title("Session timeline", 20.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} {}",
                            self.events.len(),
                            if self.events.len() == 1 {
                                "event"
                            } else {
                                "events"
                            }
                        ))
                        .size(13.0)
                        .color(p.secondary),
                    );
                });
            });
            ui.separator();
            for (index, (secs, message)) in self.events.iter().rev().enumerate() {
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(16.0, 30.0), egui::Sense::hover());
                    ui.painter().circle_filled(
                        rect.center(),
                        4.0,
                        if index == 0 { p.accent } else { p.secondary },
                    );
                    ui.label(
                        RichText::new(format!("{:02}:{:02}", secs / 60, secs % 60))
                            .monospace()
                            .color(p.secondary),
                    );
                    ui.add(egui::Label::new(message).wrap());
                });
            }
        });
        ui.add_space(14.0);
        sheet(ui, |ui| {
            egui::CollapsingHeader::new(title("Diagnostic output", 16.0))
                .id_salt("session_log")
                .show(ui, |ui| {
                    ui.add_space(6.0);
                    for line in &self.log {
                        ui.label(RichText::new(line).monospace());
                    }
                });
        });
    }

    /// Everything about the chosen network: its access points, the station to aim at, the actions,
    /// and - when a batch is running - the queue itself, so the operator can see which network the
    /// radio is on and what is left.
    fn show_target(&mut self, ui: &mut Ui, _pick: Option<usize>) {
        let p = Palette::of(ui);
        let groups = super::groups_of(&self.aps);
        let gi = self.sel_group.filter(|g| (*g) < groups.len());
        // Per-SSID crack settings. The old target's shape is saved and the new one loaded
        // before any widget is built, so the fields always describe the network on screen.
        let key = gi.and_then(|gi| groups.get(gi).map(|g| g.name().to_string()));
        self.switch_crack_profile(key);
        ui.label(RichText::new("TARGET").size(11.0).color(p.secondary));
        let Some(gi) = gi else {
            ui.label(RichText::new("Select a network to see its access points.").color(p.secondary));
            self.batch_and_queue(ui);
            return;
        };
        let g = groups[gi].clone();
        ui.label(title(g.name(), 21.0));

        // --- access points of this SSID
        ui.label(RichText::new("Access point to aim at").size(12.5).color(p.secondary));
        let mut chosen: Option<usize> = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
            for (k, i) in g.nodes.iter().enumerate() {
                let Some(ap) = self.aps.get(*i) else { continue };
                let on = self.sel_node == Some(k);
                let txt = format!("ch {} · {} · {} dBm", ap.channel, ap.bssid, ap.signal.map_or(0, |s| s));
                let btn = Button::new(RichText::new(txt).monospace().size(12.0).color(if on {
                    Color32::WHITE
                } else {
                    p.ink
                }))
                .fill(if on { BUTTON_BLUE } else { p.surface })
                .stroke(Stroke::new(1.0, if on { p.accent } else { p.separator }))
                .corner_radius(5);
                if ui.add(btn).clicked() {
                    chosen = Some(k);
                }
            }
        });
        if let Some(k) = chosen {
            self.sel_node = Some(k);
            self.deauth_client.clear();
            if let Some(i) = g.nodes.get(k) {
                self.selected = Some(*i);
            }
        }
        ui.add_space(8.0);

        // --- station
        let node = g.nodes.get(self.sel_node.unwrap_or(0)).copied().unwrap_or(0);
        let Some(ap) = self.aps.get(node).cloned() else {
            self.batch_and_queue(ui);
            return;
        };
        if ap.clients_macs.is_empty() {
            ui.label(
                RichText::new("No station observed. Only passive listen can run.")
                    .color(p.secondary),
            );
        } else {
            ui.label(RichText::new("Station to unicast the deauth to").size(12.5).color(p.secondary));
            let chosen_mac = self.deauth_client.clone();
            ScrollArea::vertical()
                .id_salt("client_chips")
                .max_height(150.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                        for mac in &ap.clients_macs {
                            let on = chosen_mac == *mac;
                            let btn = Button::new(
                                RichText::new(mac).monospace().size(12.5).color(if on {
                                    Color32::WHITE
                                } else {
                                    p.ink
                                }),
                            )
                            .fill(if on { BUTTON_BLUE } else { p.surface })
                            .stroke(Stroke::new(1.0, if on { p.accent } else { p.separator }))
                            .corner_radius(5);
                            if ui.add(btn).clicked() {
                                self.deauth_client = if on { String::new() } else { mac.clone() };
                            }
                        }
                    });
                });
            if chosen_mac.is_empty() {
                ui.label(
                    RichText::new("First station will be used.")
                        .size(12.0)
                        .color(p.secondary),
                );
            }
        }

        ui.add_space(12.0);
        ui.separator();
        ui.add_space(4.0);
        ui.label(RichText::new("ACTIONS").size(11.0).color(p.secondary));
        let busy = self.busy;
        ui.add_enabled_ui(!busy, |ui| {
            ui.scope(|ui| {
                let w = &mut ui.visuals_mut().widgets;
                w.inactive.weak_bg_fill = BUTTON_BLUE;
                w.inactive.fg_stroke.color = Color32::WHITE;
                w.hovered.weak_bg_fill = PRESSED_BLUE;
                w.active.weak_bg_fill = PRESSED_BLUE;
                w.inactive.bg_stroke = Stroke::NONE;
                if ui
                    .add_sized(
                        [230.0, 36.0],
                        Button::new(RichText::new(if self.native { "Harvest this network" } else { "PMKID capture" }).color(Color32::WHITE)),
                    )
                    .on_hover_text("Listen on this access point's channel and convert whatever handshake occurs. Transmits nothing.")
                    .clicked()
                {
                    self.start(Action::Pmkid);
                }
            });
            if ui
                .add_sized([230.0, 32.0], Button::new("Deauth + capture"))
                .on_hover_text("Sends four unicast deauths to the chosen station, then listens for its handshake.")
                .clicked()
            {
                self.start(Action::DeauthCapture);
            }

            self.crack_controls(ui);
        });
        self.batch_and_queue(ui);
    }

    /// The crack shape lives next to the target it belongs to, not in a collapsed Settings
    /// sub-section. `show_target` already wrapped this in `add_enabled_ui(!busy)`.
    fn crack_controls(&mut self, ui: &mut Ui) {
        let p = Palette::of(ui);
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Offline crack").size(12.5).color(p.secondary));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.hyperlink_to(
                    RichText::new("Wordlist guide ↗").size(12.0),
                    WORDLIST_GUIDE,
                )
                .on_hover_text("Curated lists by language, and how to combine and mutate them.");
            });
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Attack").size(12.5));
            segmented(
                ui,
                &mut self.attack,
                &[(0, "Dictionary"), (1, "Two lists"), (3, "Mask")],
            );
        });
        let attack = self.attack;
        let native = self.native;

        let mut requested: Option<super::Pick> = None;
        let (word_summary, word_ok) = if native {
            requested = path_row(
                ui,
                "Wordlist",
                &mut self.local_wordlist,
                "path on this Mac",
                Some(super::Pick::Wordlist),
                Some(&super::default_wordlist()),
                false,
            )
            .or(requested);
            wordlist_state(&self.local_wordlist)
        } else {
            path_row(
                ui,
                "Wordlist",
                &mut self.wordlist,
                "path on the Kali guest",
                None,
                Some("/usr/share/wordlists/rockyou.txt"),
                false,
            );
            guest_wordlist_state(&self.wordlist)
        };
        ui.label(
            RichText::new(word_summary)
                .size(12.0)
                .color(if word_ok { p.secondary } else { p.error }),
        );

        let mut second_ok = true;
        if attack == 1 {
            let (summary, ok) = if native {
                requested = path_row(
                    ui,
                    "Second list",
                    &mut self.local_wordlist2,
                    "right-hand list",
                    Some(super::Pick::Wordlist),
                    None,
                    true,
                )
                .or(requested);
                wordlist_state(&self.local_wordlist2)
            } else {
                path_row(
                    ui,
                    "Second list",
                    &mut self.wordlist2,
                    "right-hand list",
                    None,
                    None,
                    true,
                );
                guest_wordlist_state(&self.wordlist2)
            };
            second_ok = ok;
            ui.label(
                RichText::new(summary)
                    .size(12.0)
                    .color(if ok { p.secondary } else { p.error }),
            );
        }

        let mut rules_ok = true;
        if attack != 3 {
            let (summary, ok) = if native {
                requested = path_row(
                    ui,
                    "Rules",
                    &mut self.local_rules,
                    "best64.rule, or your own",
                    Some(super::Pick::Rules),
                    Some(&super::default_rules()),
                    true,
                )
                .or(requested);
                rules_state(&self.local_rules)
            } else {
                path_row(
                    ui,
                    "Rules",
                    &mut self.rules,
                    "path on the Kali guest",
                    None,
                    Some("/usr/share/hashcat/rules/best64.rule"),
                    true,
                );
                rules_state(&self.rules)
            };
            rules_ok = ok;
            ui.label(
                RichText::new(summary)
                    .size(12.0)
                    .color(if ok { p.secondary } else { p.error }),
            );
        }

        let mut mask_ok = true;
        if attack == 3 {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Mask").size(12.5));
                let width = (ui.available_width() - 76.0).max(140.0);
                ui.add_sized(
                    [width, 30.0],
                    TextEdit::singleline(&mut self.mask)
                        .font(TextStyle::Monospace)
                        .vertical_align(Align::Center)
                        .margin(Margin::symmetric(8, 4))
                        .hint_text("?u?l?l?l?l?d?d"),
                );
                ui.menu_button("Preset", |ui| {
                    for (label, mask) in [
                        ("8 digits", "?d?d?d?d?d?d?d?d"),
                        ("8 lowercase", "?l?l?l?l?l?l?l?l"),
                        ("Capital + 6 lower + 2 digits", "?u?l?l?l?l?l?l?d?d"),
                    ] {
                        if ui.button(label).clicked() {
                            self.mask = mask.into();
                            ui.close_menu();
                        }
                    }
                });
            });
            mask_ok = !self.mask.trim().is_empty();
            let mask_note = if mask_ok {
                "Hashcat mask syntax: ?u upper, ?l lower, ?d digit, ?s symbol."
            } else {
                "No mask set. Pick a preset or write one."
            };
            ui.label(
                RichText::new(mask_note)
                    .size(12.0)
                    .color(if mask_ok { p.secondary } else { p.error }),
            );
            ui.checkbox(&mut self.increment, "Try shorter masks first");
        }

        if let Some(pick) = requested {
            self.pick(pick);
        }

        let (cap_summary, cap_ok) = if native {
            capture_state(&self.local_out)
        } else {
            ("Capture folder is checked on the guest.".into(), true)
        };
        if !cap_ok {
            ui.label(RichText::new(cap_summary.as_str()).size(12.0).color(p.error));
        }
        let shape_ok = match attack {
            0 => word_ok,
            1 => word_ok && second_ok,
            3 => mask_ok,
            _ => false,
        } && rules_ok;
        let ready = shape_ok && cap_ok;
        let attack_hint = match attack {
            0 => "dictionary attack; a rules file mutates each candidate",
            1 => "combinator attack; hashcat joins the left and right lists",
            3 => "mask attack",
            _ => "unknown attack",
        };
        let crack = ui.add_enabled(
            ready,
            Button::new("Crack the capture").min_size(egui::vec2(230.0, 32.0)),
        );
        let crack = if ready {
            crack.on_hover_text(format!("hashcat -m 22000: {attack_hint}."))
        } else if !shape_ok {
            crack.on_disabled_hover_text("Fill the attack settings above first.")
        } else {
            crack.on_disabled_hover_text("Capture a handshake first, then crack.")
        };
        if crack.clicked() {
            self.start(Action::CrackLocal);
        }
        if cap_ok {
            ui.label(RichText::new(cap_summary.as_str()).size(11.5).color(p.secondary));
        }
    }

    /// Batch controls and the live queue. The deauth batch is limited to networks the operator has
    /// marked as theirs: the survey sees neighbours' access points too, and a queued attack on those
    /// is not something a button should be able to do by accident.
    fn batch_and_queue(&mut self, ui: &mut Ui) {
        let p = Palette::of(ui);
        ui.add_space(14.0);
        ui.label(RichText::new("BATCH").size(11.0).color(p.secondary));
        // Counted from the job builder itself, so the number on the button is the number that will run.
        let queued_deauths = super::deauth_jobs(&self.aps, &self.owned).len();
        let marked = self.owned.len();
        let busy = self.busy || !self.queue.is_empty();
        ui.add_enabled_ui(!busy, |ui| {
            if ui
                .add_sized([230.0, 30.0], Button::new(format!("Harvest every network ({})", self.aps.len())))
                .on_hover_text("One passive listen per AP, in sequence.")
                .clicked()
            {
                self.confirm_batch = Some(super::harvest_jobs(&self.aps));
            }
            if ui
                .add_sized(
                    [230.0, 30.0],
                    Button::new(format!("Deauth my networks ({queued_deauths})")),
                )
                .on_hover_text(if queued_deauths == 0 {
                    "Mark a network as yours first."
                } else {
                    "Four unicast deauths per marked AP, then a listen."
                })
                .clicked()
            {
                if queued_deauths == 0 {
                    self.push(format!(
                        "no deauth queued: {} marked, but a deauth needs a station address and none \
                         was observed on the marked access points",
                        marked
                    ));
                } else {
                    self.confirm_batch = Some(super::deauth_jobs(&self.aps, &self.owned));
                }
            }
        });

        // Confirmation is a list of exactly what will be transmitted, not a yes/no about a number.
        if let Some(jobs) = self.confirm_batch.clone() {
            ui.add_space(10.0);
            sheet(ui, |ui| {
                ui.label(title(&format!("Confirm {} jobs", jobs.len()), 17.0));
                ui.label(
                    RichText::new(if jobs.iter().all(|j| j.action == Action::Pmkid) {
                        "Passive listens. Nothing is transmitted."
                    } else {
                        "Each disconnects a station for a few seconds. Only marked networks are listed."
                    })
                    .color(p.secondary),
                );
                ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
                    for j in &jobs {
                        ui.label(RichText::new(&j.label).monospace().size(12.0));
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button("Run in sequence").clicked() {
                        self.confirm_batch = None;
                        self.enqueue(jobs);
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_batch = None;
                    }
                });
            });
        }

        if !self.queue.is_empty() {
            ui.add_space(12.0);
            ui.label(RichText::new("QUEUE").size(11.0).color(p.secondary));
            for (n, (job, st)) in self.queue.iter().enumerate() {
                let (glyph, colour) = match st {
                    super::JobState::Pending => ("·", p.secondary),
                    super::JobState::Running => ("▶", p.accent),
                    super::JobState::Done => ("✓", p.success),
                    super::JobState::Failed => ("!", p.error),
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(glyph).color(colour));
                    ui.label(
                        RichText::new(format!("{:>2}. {}", n + 1, job.label))
                            .monospace()
                            .size(12.0)
                            .color(if st == &super::JobState::Running { p.ink } else { p.secondary }),
                    );
                });
            }
        }
    }
    /// Settings > General > Updates. Sparkle only exists in the packaged app;
    /// a development build says so instead of offering a button that cannot work.
    #[cfg(target_os = "macos")]
    fn updates(&self, ui: &mut Ui) {
        let p = Palette::of(ui);
        sheet(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(title("Updates", 20.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("Version {}", super::updater::version()))
                            .size(13.0)
                            .color(p.secondary),
                    );
                });
            });
            ui.separator();
            ui.add_space(5.0);
            let Some(updater) = self.updater.as_ref() else {
                ui.label(
                    RichText::new(
                        "Sparkle ships inside WiFiBandit.app. This build has no framework, \
                         no Info.plist and no appcast, so it cannot update itself; \
                         rust/wifi-gui/package.sh builds the app that can.",
                    )
                    .size(13.0)
                    .color(p.secondary),
                );
                return;
            };
            setting_row(
                ui,
                "Automatic checks",
                "Once a day, in the background. Sparkle asks before downloading an update.",
                |ui, _| {
                    let mut automatic = updater.automatically_checks_for_updates();
                    if ui
                        .checkbox(&mut automatic, "Check for updates automatically")
                        .changed()
                    {
                        updater.set_automatically_checks_for_updates(automatic);
                    }
                    ui.add_space(4.0);
                    let can_check = updater.can_check_for_updates();
                    if ui
                        .add_enabled(can_check, Button::new("Check for Updates…"))
                        .clicked()
                    {
                        updater.check_for_updates();
                    }
                    if !can_check {
                        // Sparkle checks outside egui; poll, so the button returns.
                        ui.ctx()
                            .request_repaint_after(std::time::Duration::from_millis(500));
                    }
                },
            );
        });
    }

    fn settings(&mut self, ui: &mut Ui) {
        let p = Palette::of(ui);
        ui.label(
            RichText::new("Changes apply to the next job.")
                .color(p.secondary),
        );
        ui.add_space(12.0);
        segmented(ui, &mut self.advanced_settings, &[(false, "General"), (true, "Advanced")]);
        ui.add_space(8.0);
        if !self.advanced_settings {
            sheet(ui, |ui| {
                ui.label(title("Survey preferences", 20.0));
                ui.separator();
                ui.add_space(5.0);
                setting_row(
                    ui,
                    "Radio backend",
                    "Userspace mt76x2u driver. No VM, no root. PMKID is guest-only.",
                    |ui, _id| {
                        ui.add_enabled_ui(!self.busy && !self.live_radio_busy(), |ui| {
                            let old = self.native;
                            segmented(ui, &mut self.native, &[(true, "This Mac"), (false, "Kali guest")]);
                            if old != self.native { self.live = false; }
                        });
                    },
                );
                if self.native {
                    setting_row(
                        ui,
                        "Regulatory country",
                        "Two-letter code (PL). Blank leaves channels 12/13 passive.",
                        |ui, id| {
                            text_field(ui, &mut self.country, id);
                        },
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Live opens the adapter; other jobs run wifi-audit.")
                            .color(p.secondary)
                            .size(13.0),
                    );
                } else {
                    setting_row(
                        ui,
                        "Kali guest",
                        "SSH account and host running the survey.",
                        |ui, id| {
                            text_field(ui, &mut self.guest, id);
                        },
                    );
                }
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(5.0);
                setting_row(
                    ui,
                    "Survey duration",
                    "Listening time per scan.",
                    |ui, id| {
                        ui.add(egui::Slider::new(&mut self.seconds, 10..=180).suffix(" s"))
                            .labelled_by(id);
                    },
                );
            });
            #[cfg(target_os = "macos")]
            {
                ui.add_space(12.0);
                self.updates(ui);
                ui.add_space(12.0);
                sheet(ui, |ui| {
                    ui.label(title("Local USB diagnostics", 20.0));
                    ui.separator();
                    self.usb_check.show(ui);
                });
            }
            return;
        }
        let busy = self.busy || self.live_radio_busy();
        sheet(ui, |ui| {
            ui.label(title("Guest configuration", 20.0));
            ui.separator();
            setting_row(
                ui,
                "Wordlist on the Kali guest",
                "Path on the guest; not uploaded.",
                |ui, id| {
                    ui.horizontal(|ui| {
                        let w = (ui.available_width() - 92.0).max(140.0);
                        ui.add_sized(
                            [w, 34.0],
                            TextEdit::singleline(&mut self.wordlist)
                                .font(TextStyle::Monospace)
                                .vertical_align(Align::Center)
                                .margin(Margin::symmetric(8, 4)),
                        )
                        .labelled_by(id);
                        if ui.button("Default").clicked() {
                            self.wordlist = "/usr/share/wordlists/rockyou.txt".into();
                        }
                    });
                },
            );
            ui.collapsing("Guest paths", |ui| {
                setting(ui, "Audit binary", &mut self.audit_bin);
                setting(ui, "Output directory", &mut self.out_dir);
            });
            ui.collapsing("This Mac (native) paths", |ui| {
                setting(ui, "Audit binary", &mut self.audit_local);
                // Both paths get the system panel. A typed /tmp looks harmless and is then refused
                // by the tool, because a capture is a crackable digest and a world-writable
                // directory lets anyone else plant or read it. The picker cannot offer that mistake.
                setting_row(
                    ui,
                    "Output directory",
                    "Created 0700. A .22000 is a password under attack.",
                    |ui, id| {
                        let w = (ui.available_width() - 176.0).max(140.0);
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [w, 34.0],
                                TextEdit::singleline(&mut self.local_out)
                                    .font(TextStyle::Monospace)
                                    .vertical_align(Align::Center)
                                    .margin(Margin::symmetric(8, 4)),
                            )
                            .labelled_by(id);
                            if ui.button("Choose…").clicked() {
                                self.pick(super::Pick::OutDir);
                            }
                            if ui.button("Default").clicked() {
                                self.local_out = super::default_captures_dir();
                            }
                        });
                    },
                );
                setting_row(
                    ui,
                    "Wordlist",
                    "Used by Crack the capture.",
                    |ui, id| {
                        let w = (ui.available_width() - 176.0).max(140.0);
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [w, 34.0],
                                TextEdit::singleline(&mut self.local_wordlist)
                                    .font(TextStyle::Monospace)
                                    .vertical_align(Align::Center)
                                    .hint_text("path to a wordlist")
                                    .margin(Margin::symmetric(8, 4)),
                            )
                            .labelled_by(id);
                            if ui.button("Choose…").clicked() {
                                self.pick(super::Pick::Wordlist);
                            }
                            if ui.button("Default").clicked() {
                                self.local_wordlist = super::default_wordlist();
                            }
                        });
                        let (summary, ok) = wordlist_state(&self.local_wordlist);
                        ui.label(
                            RichText::new(summary)
                                .size(12.0)
                                .color(if ok { p.secondary } else { p.error }),
                        );
                    },
                );
                setting(ui, "Regulatory country", &mut self.country);
            });
        });
        ui.add_space(12.0);
        sheet(ui, |ui| {
            ui.collapsing("Remote GPU", |ui| {
                setting(ui, "Host", &mut self.remote_host);
                setting(ui, "Hashcat binary", &mut self.remote_hashcat_bin);
                setting(ui, "Wordlist", &mut self.remote_wordlist);
                if ui
                    .add_enabled(!busy, Button::new("Crack on remote GPU"))
                    .clicked()
                {
                    self.start(Action::CrackRemote);
                }
            });
        });
    }
}

#[cfg(target_os = "macos")]
fn live_results(ui: &mut Ui, session: &super::live_survey::Session) -> bool {
    let p = Palette::of(ui);
    let sample = session.snapshot();
    let now = session.ended.unwrap_or_else(std::time::Instant::now);
    let mut dismiss = false;
    ui.horizontal(|ui| {
        ui.heading(if session.duration.is_some() {
            "Network scan"
        } else if session.running() {
            "Live access points"
        } else {
            "Last live survey"
        });
        if !session.running() {
            dismiss = ui.button("Close results").clicked();
        }
    });
    if let Some(error) = &session.error {
        ui.colored_label(p.error, error);
    }
    if !sample.status.is_empty() {
        ui.label(sample.status);
    }
    if sample.networks.is_empty() {
        ui.label(if session.running() {
            "Waiting for network observations…"
        } else {
            "No networks observed."
        });
        return dismiss;
    }
    let name_width = (ui.available_width() - 360.0).clamp(115.0, 360.0);
    egui::Grid::new("live_beacons")
        .striped(true)
        .spacing([16.0, 8.0])
        .show(ui, |ui| {
            for label in [
                "Access point",
                "Channel",
                "Signal",
                "AP-reported clients",
                if session.running() {
                    "Last seen"
                } else {
                    "Age at stop"
                },
            ] {
                ui.strong(label);
            }
            ui.end_row();
            for (bssid, ap) in &sample.networks {
                ui.vertical(|ui| {
                    ui.set_width(name_width);
                    let name = if ap.name.is_empty() {
                        "Hidden network"
                    } else {
                        &ap.name
                    };
                    ui.add(egui::Label::new(name).truncate())
                        .on_hover_text(name);
                    ui.label(
                        RichText::new(bssid)
                            .monospace()
                            .size(12.0)
                            .color(p.secondary),
                    );
                });
                ui.label(ap.channel.map_or_else(|| "—".into(), |ch| ch.to_string()));
                ui.label(
                    ap.signal
                        .map_or_else(|| "—".into(), |dbm| format!("{dbm} dBm")),
                );
                ui.label(ap.associated_stations.map_or_else(|| "—".into(), |n| n.to_string()));
                ui.label(format!(
                    "{} s ago",
                    now.saturating_duration_since(ap.seen).as_secs()
                ));
                ui.end_row();
            }
        });
    if !sample.frequencies.is_empty() {
        ui.add_space(8.0);
        ui.collapsing("Last beacon by receive frequency", |ui| {
            for (mhz, seen) in &sample.frequencies {
                ui.label(format!(
                    "{mhz} MHz   ·   {} s ago",
                    now.saturating_duration_since(*seen).as_secs()
                ));
            }
        });
    }
    dismiss
}

fn segmented<T: Copy + PartialEq>(ui: &mut Ui, value: &mut T, choices: &[(T, &str)]) {
    let p = Palette::of(ui);
    Frame::new()
        .fill(p.chrome)
        .corner_radius(7)
        .inner_margin(2)
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.visuals_mut().selection.bg_fill = p.surface;
            ui.visuals_mut().selection.stroke = Stroke::new(1.0, p.ink);
            ui.horizontal(|ui| {
                for &(choice, label) in choices {
                    ui.selectable_value(value, choice, label);
                }
            });
        });
}

fn title(text: &str, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, egui::FontFamily::Name("headings".into())))
}

fn sheet(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    let p = Palette::of(ui);
    Frame::new()
        .inner_margin(20)
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.separator))
        .corner_radius(10)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            body(ui);
        });
}

fn setting_row(ui: &mut Ui, name: &str, hint: &str, mut control: impl FnMut(&mut Ui, egui::Id)) {
    let p = Palette::of(ui);
    let width = ui.available_width();
    let label = |ui: &mut Ui| {
        let id = ui.label(title(name, 15.0)).id;
        ui.label(RichText::new(hint).size(13.0).color(p.secondary));
        id
    };
    if width < 465.0 {
        let id = label(ui);
        control(ui, id);
    } else {
        ui.horizontal_top(|ui| {
            let left = width * 0.44;
            let id = ui
                .allocate_ui_with_layout(
                    egui::vec2(left, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(left);
                        label(ui)
                    },
                )
                .inner;
            ui.vertical(|ui| control(ui, id));
        });
    }
}

fn text_field(ui: &mut Ui, value: &mut String, id: egui::Id) {
    ui.add_sized(
        [ui.available_width(), 38.0],
        TextEdit::singleline(value)
            .font(TextStyle::Monospace)
            .vertical_align(Align::Center)
            .margin(Margin::symmetric(10, 5)),
    )
    .labelled_by(id);
}

fn setting(ui: &mut Ui, label: &str, value: &mut String) {
    let label = ui.label(label);
    text_field(ui, value, label.id);
}


/// One path row: label, monospace field, and whatever actions the enclosure allows. Returns
/// the picker to open, if any, so the caller can call `App::pick` after all field borrows end.
fn path_row(
    ui: &mut Ui,
    label: &str,
    path: &mut String,
    hint: &str,
    pick: Option<super::Pick>,
    default: Option<&str>,
    clear: bool,
) -> Option<super::Pick> {
    let mut requested = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(12.5));
        let buttons = pick.map_or(0.0, |_| 70.0)
            + default.map_or(0.0, |_| 60.0)
            + if clear { 48.0 } else { 0.0 };
        let width = (ui.available_width() - buttons).max(120.0);
        ui.add_sized(
            [width, 30.0],
            TextEdit::singleline(path)
                .font(TextStyle::Monospace)
                .vertical_align(Align::Center)
                .margin(Margin::symmetric(8, 4))
                .hint_text(hint),
        );
        if pick.is_some() && ui.button("Choose…").clicked() {
            requested = pick;
        }
        if let Some(d) = default
            && ui.button("Default").clicked()
        {
            path.clear();
            path.push_str(d);
        }
        if clear && ui.button("Clear").clicked() {
            path.clear();
        }
    });
    requested
}

/// Rules are optional; empty means "no mutation". A path that does not exist is an error,
/// unlike an empty one.
fn rules_state(path: &str) -> (String, bool) {
    let path = path.trim();
    if path.is_empty() {
        return ("No rules (optional).".into(), true);
    }
    let p = std::path::Path::new(path);
    if !p.is_file() {
        return ("Rule file not found.".into(), false);
    }
    let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let name = p
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    (format!("{name} · {}", human_size(size)), true)
}

/// A one-line answer to "will this path work?" The file is checked here, before the button
/// is enabled, because the CLI's own refusal ("no --wordlist given") arrives after the job
/// starts and only in the log. Size is enough for the panel; counting lines in a 140 MB
/// rockyou on every frame would not be.
fn wordlist_state(path: &str) -> (String, bool) {
    let path = path.trim();
    if path.is_empty() {
        return ("No wordlist selected - choose one, or use Default.".into(), false);
    }
    let p = std::path::Path::new(path);
    if !p.is_file() {
        return ("File not found - choose an existing wordlist.".into(), false);
    }
    let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let name = p
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    (format!("{name} · {}", human_size(size)), true)
}

/// Does the output folder already hold something hashcat can eat? A crack with no capture is
/// the other half of the dead-button problem: the wordlist can be perfect and the job still
/// has nothing to run against.
fn capture_state(dir: &str) -> (String, bool) {
    let dir = dir.trim();
    if dir.is_empty() {
        return ("No capture folder configured.".into(), false);
    }
    let mut count = 0u32;
    let mut newest: Option<(std::time::SystemTime, String)> = None;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "22000") {
                count += 1;
                if let Ok(modified) = entry.metadata().and_then(|m| m.modified())
                    && newest.as_ref().is_none_or(|(t, _)| modified > *t)
                    && let Some(name) = path.file_name()
                {
                    newest = Some((modified, name.to_string_lossy().into_owned()));
                }
            }
        }
    }
    if count == 0 {
        (
            "No .22000 capture in the output folder yet - run a capture first.".into(),
            false,
        )
    } else {
        let name = newest.map(|(_, name)| name).unwrap_or_default();
        (
            format!(
                "{count} capture{} · newest {name}",
                if count == 1 { "" } else { "s" }
            ),
            true,
        )
    }
}

fn guest_wordlist_state(path: &str) -> (String, bool) {
    let path = path.trim();
    if path.is_empty() {
        (
            "No wordlist selected - use Default or type a path on the guest.".into(),
            false,
        )
    } else {
        (
            format!("{path} · checked on the guest when the job runs"),
            true,
        )
    }
}

struct CaptureFile {
    path: PathBuf,
    name: String,
    bytes: u64,
    hashes: usize,
    ssids: Vec<String>,
    bssids: Vec<String>,
}

/// Read the small metadata a browser needs. The hash lines are tiny; even a large capture
/// directory stays cheap, and the list is only read while the Captures page is visible.
fn capture_files(dir: &str) -> Vec<CaptureFile> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("22000") {
            continue;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut hashes = 0usize;
        let mut ssids = std::collections::BTreeSet::new();
        let mut bssids = std::collections::BTreeSet::new();
        for line in text.lines() {
            if !line.starts_with("WPA*") {
                continue;
            }
            hashes += 1;
            let fields: Vec<&str> = line.split('*').collect();
            if fields.len() > 5 {
                if fields[3].len() == 12 {
                    bssids.insert(colon_mac(fields[3]));
                }
                let ssid = ssid_from_hex(fields[5]);
                if !ssid.is_empty() {
                    ssids.insert(ssid);
                }
            }
        }
        out.push(CaptureFile {
            path,
            name: entry.file_name().to_string_lossy().into_owned(),
            bytes,
            hashes,
            ssids: ssids.into_iter().collect(),
            bssids: bssids.into_iter().collect(),
        });
    }
    // The tool names captures hash.<ISO timestamp>..., so the name sorts newest first.
    out.sort_by(|a, b| b.name.cmp(&a.name));
    out
}

fn colon_mac(hex: &str) -> String {
    if hex.len() != 12 {
        return hex.to_string();
    }
    (0..6)
        .map(|i| hex[i * 2..i * 2 + 2].to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(":")
}

fn ssid_from_hex(hex: &str) -> String {
    if hex.is_empty() || hex.len() % 2 != 0 {
        return hex.to_string();
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let Ok(b) = u8::from_str_radix(&hex[i..i + 2], 16) else {
            return hex.to_string();
        };
        bytes.push(b);
    }
    let text: String = String::from_utf8_lossy(&bytes)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if text.is_empty() {
        hex.to_string()
    } else {
        text
    }
}

fn delete_capture(path: &Path, dir: &str) -> Result<(), String> {
    let root = Path::new(dir)
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let target = path.canonicalize().map_err(|e| e.to_string())?;
    if target.parent() != Some(root.as_path()) {
        return Err("not directly inside the capture folder".into());
    }
    if target.extension().and_then(|e| e.to_str()) != Some("22000") {
        return Err("not a .22000 file".into());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err("not a regular file".into());
    }
    std::fs::remove_file(&target).map_err(|e| e.to_string())
}

fn reveal(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .status();
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(dir) = path.parent() {
            open_folder(&dir.display().to_string());
        }
    }
}

fn open_folder(dir: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(dir).status();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = std::process::Command::new("xdg-open").arg(dir).status();
    }
}

fn human_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.0} KB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} bytes")
    }
}

/// How many of four bars this signal lights. Kept as a number rather than a string of block glyphs:
/// `▂▄▆█` render as empty boxes in the fonts this app actually loads, and a row of tofu is worse than
/// no indicator. The bars are painted as rectangles instead, which have no font dependency.
fn signal_level(dbm: Option<i64>) -> u8 {
    match dbm {
        Some(s) if s >= -50 => 4,
        Some(s) if s >= -60 => 3,
        Some(s) if s >= -70 => 2,
        Some(_) => 1,
        None => 0,
    }
}

/// Four ascending bars, filled up to the level. The dBm number stays printed next to them: this is an
/// instrument, and the glyph is a convenience, not a replacement for the measurement.
fn paint_signal(ui: &mut Ui, dbm: Option<i64>) {
    let p = Palette::of(ui);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(22.0, 14.0), egui::Sense::hover());
    let level = signal_level(dbm);
    for i in 0..4u8 {
        let h = 3.0 + f32::from(i) * 3.0;
        let x = rect.left() + f32::from(i) * 5.5;
        let r = egui::Rect::from_min_max(egui::pos2(x, rect.bottom() - h), egui::pos2(x + 4.0, rect.bottom()));
        ui.painter().rect_filled(r, 1.0, if i < level { p.accent } else { p.separator });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wifi-gui-captures-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn capture_browser_decodes_ssid_bssid_and_hash_count() {
        let dir = scratch("read");
        let path = dir.join("hash.20261227T000000Z.test.22000");
        std::fs::write(
            &path,
            "WPA*02*deadbeef*02005e1000a1*02005e2000d1*4c41425f57494649*abc*def*\n",
        )
        .unwrap();
        let files = capture_files(dir.to_str().unwrap());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].hashes, 1);
        assert_eq!(files[0].ssids, vec!["LAB_WIFI"]);
        assert_eq!(files[0].bssids, vec!["02:00:5e:10:00:a1"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_a_capture_stays_inside_the_folder_and_the_extension() {
        let dir = scratch("delete");
        let good = dir.join("hash.20261227T000000Z.good.22000");
        std::fs::write(&good, "WPA*01*deadbeef\n").unwrap();
        let outside = dir.parent().unwrap().join(format!(
            "wifi-gui-outside-{}.22000",
            std::process::id()
        ));
        std::fs::write(&outside, "WPA*01*deadbeef\n").unwrap();
        assert!(delete_capture(&outside, dir.to_str().unwrap()).is_err());
        assert!(delete_capture(&good, dir.to_str().unwrap()).is_ok());
        assert!(!good.exists());
        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wordlist_and_rule_states_say_when_a_path_is_missing() {
        let dir = scratch("paths");
        let list = dir.join("list.txt");
        std::fs::write(&list, "one\ntwo\n").unwrap();
        assert!(wordlist_state(list.to_str().unwrap()).1);
        assert!(!wordlist_state(dir.join("missing").to_str().unwrap()).1);
        assert!(!wordlist_state("").1);
        assert!(rules_state("").1, "rules are optional");
        assert!(rules_state(list.to_str().unwrap()).1);
        assert!(!rules_state(dir.join("missing").to_str().unwrap()).1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
