mod tools;
pub(super) use tools::AuditTools;

use super::{Action, Ap, App};
use eframe::egui::{
    self, Align, Button, Color32, FontId, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
    TextEdit, TextStyle, Ui,
    text::{LayoutJob, TextFormat},
};

const CANVAS: Color32 = Color32::from_rgb(245, 248, 248);
const RAIL: Color32 = Color32::from_rgb(22, 49, 54);
const INK: Color32 = Color32::from_rgb(23, 48, 52);
const MUTED: Color32 = Color32::from_rgb(75, 100, 104);
const BORDER: Color32 = Color32::from_rgb(193, 208, 209);
const TEAL: Color32 = Color32::from_rgb(0, 101, 90);
const TINT: Color32 = Color32::from_rgb(225, 242, 237);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum View {
    Survey,
    PasswordPolicy,
    FileCatalog,
    Activity,
    Settings,
}

impl View {
    fn title(self) -> &'static str {
        match self {
            Self::Survey => "Network survey",
            Self::PasswordPolicy => "Password policy",
            Self::FileCatalog => "File catalog",
            Self::Activity => "Activity",
            Self::Settings => "Settings",
        }
    }
}

pub(super) fn configure(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut headings = fonts.families[&egui::FontFamily::Proportional].clone();
    #[cfg(target_os = "macos")]
    if let Ok(bytes) = std::fs::read("/System/Library/Fonts/Supplemental/Arial Bold.ttf") {
        fonts.font_data.insert(
            "system-bold".into(),
            egui::FontData::from_owned(bytes).into(),
        );
        headings.insert(0, "system-bold".into());
    }
    fonts
        .families
        .insert(egui::FontFamily::Name("headings".into()), headings);
    ctx.set_fonts(fonts);
    ctx.set_theme(egui::Theme::Light);
    ctx.style_mut(|style| {
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(15.0));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(15.0));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(21.0));
        style.spacing.item_spacing = egui::vec2(9.0, 9.0);
        style.spacing.button_padding = egui::vec2(12.0, 7.0);
        style.spacing.interact_size.y = 34.0;
        let v = &mut style.visuals;
        v.panel_fill = CANVAS;
        v.extreme_bg_color = Color32::WHITE;
        v.widgets.noninteractive.fg_stroke.color = INK;
        v.widgets.noninteractive.bg_stroke.color = BORDER;
        v.widgets.inactive.weak_bg_fill = Color32::WHITE;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        v.widgets.hovered.weak_bg_fill = TINT;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, TEAL);
        v.selection.bg_fill = TINT;
        v.selection.stroke = Stroke::new(1.0, TEAL);
    });
}

// The same radio mark identifies the app and the empty survey surface.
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
        let compact = ctx.screen_rect().width() < 850.0;
        let nav_frame = Frame::new().fill(RAIL).inner_margin(Margin::same(16));
        if compact {
            egui::TopBottomPanel::top("navigation")
                .frame(nav_frame)
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        self.brand(ui);
                        self.navigation(ui);
                    });
                });
        } else {
            egui::SidePanel::left("navigation")
                .exact_width(186.0)
                .resizable(false)
                .frame(nav_frame)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| self.brand(ui));
                    ui.add_space(25.0);
                    ui.with_layout(Layout::top_down_justified(Align::Min), |ui| {
                        self.navigation(ui)
                    });
                });
        }

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(CANVAS)
                    .inner_margin(Margin::same(if compact { 18 } else { 28 })),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical().id_salt(self.view).show(ui, |ui| {
                    let width = match self.view {
                        View::Survey => ui.available_width(),
                        _ => ui.available_width().min(784.0),
                    };
                    ui.allocate_ui_with_layout(
                        egui::vec2(width, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(width);
                            ui.horizontal(|ui| {
                                ui.label(title(self.view.title(), 32.0));
                                if self.busy {
                                    ui.spinner();
                                }
                            });
                            match self.view {
                                View::Survey => {
                                    ui.separator();
                                    ui.add_space(7.0);
                                    self.survey(ui);
                                }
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
    }
}

impl App {
    fn brand(&self, ui: &mut Ui) {
        radio_mark(ui, 27.0, Color32::from_rgb(128, 225, 194));
        ui.label(
            RichText::new("Wi-Fi Audit")
                .size(19.0)
                .color(Color32::WHITE),
        );
    }

    fn navigation(&mut self, ui: &mut Ui) {
        ui.scope(|ui| {
            let v = ui.visuals_mut();
            v.widgets.inactive.weak_bg_fill = RAIL;
            v.widgets.inactive.bg_stroke = Stroke::NONE;
            v.widgets.hovered.weak_bg_fill = Color32::from_rgb(44, 80, 83);
            v.widgets.active.weak_bg_fill = Color32::from_rgb(54, 92, 91);
            v.selection.bg_fill = Color32::from_rgb(44, 83, 82);
            v.selection.stroke = Stroke::new(1.0, Color32::from_rgb(143, 205, 188));
            for page in [
                View::Survey,
                View::PasswordPolicy,
                View::FileCatalog,
                View::Activity,
                View::Settings,
            ] {
                if ui
                    .add(
                        Button::new(RichText::new(page.title()).color(Color32::WHITE))
                            .corner_radius(6)
                            .selected(self.view == page),
                    )
                    .clicked()
                {
                    if self.view == View::PasswordPolicy && self.view != page {
                        if let Some(tools) = &mut self.audit_tools {
                            tools.clear_sample();
                        }
                    }
                    self.view = page;
                }
            }
        });
    }

    fn survey(&mut self, ui: &mut Ui) {
        // In native mode there is no guest to name, so the host field must neither be shown as the
        // subject of the panel nor gate the button - that coupling is what made the guest the only
        // possible path.
        let label_text = if self.native { "Radio" } else { "Kali guest" };
        let label = ui.label(RichText::new(label_text).color(MUTED));
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 160.0).clamp(100.0, 360.0);
            if self.native {
                ui.add_sized([width, 36.0], egui::Label::new(RichText::new("This Mac · userspace mt76x2u · no root").color(MUTED)))
                .labelled_by(label.id);
            } else {
                ui.add_sized(
                    [width, 36.0],
                    TextEdit::singleline(&mut self.guest)
                        .vertical_align(Align::Center)
                        .margin(Margin::symmetric(8, 4))
                        .font(TextStyle::Monospace)
                        .hint_text("user@host"),
                )
                .labelled_by(label.id);
            }
            let enabled = !self.busy && (self.native || !self.guest.trim().is_empty());
            ui.scope(|ui| {
                let widgets = &mut ui.visuals_mut().widgets;
                widgets.inactive.weak_bg_fill = TEAL;
                widgets.hovered.weak_bg_fill = Color32::from_rgb(0, 82, 74);
                widgets.active.weak_bg_fill = RAIL;
                if ui
                    .add_enabled(
                        enabled,
                        Button::new(RichText::new("Scan networks").color(Color32::WHITE))
                            .min_size(egui::vec2(120.0, 36.0)),
                    )
                    .clicked()
                {
                    self.start(Action::Scan);
                }
            });
        });
        ui.add_space(12.0);
        if let Some(reason) = &self.survey_error {
            sheet(ui, |ui| {
                ui.label(title("Survey failed", 18.0));
                ui.label(reason);
                if ui.button("View activity").clicked() {
                    self.view = View::Activity;
                }
            });
            if self.aps.is_empty() {
                return;
            }
        }
        if self.aps.is_empty() {
            let (title, note) = if self.busy && self.last_action == Some(Action::Scan) {
                (
                    "Survey in progress",
                    "Waiting for results from the radio.",
                )
            } else if self.survey_guest.is_some() {
                (
                    "No networks found",
                    "The survey finished and returned zero networks.",
                )
            } else if self.native {
                (
                    "Ready for your first survey",
                    "Plug the MT7612U directly into the Mac, make sure no other driver holds it, then choose Scan networks.",
                )
            } else {
                (
                    "Ready for your first survey",
                    "Attach the Wi-Fi adapter to the Kali guest, then choose Scan networks.",
                )
            };
            Frame::new()
                .fill(Color32::WHITE)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(8)
                .inner_margin(24)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add_space(22.0);
                        radio_mark(ui, 54.0, TEAL);
                        ui.heading(title);
                        ui.label(RichText::new(note).color(MUTED));
                        ui.add_space(30.0);
                    });
                });
            return;
        }

        let count = self.aps.len();
        ui.heading(format!(
            "{count} {}",
            if count == 1 { "network" } else { "networks" }
        ));
        let width = ui.available_width();
        let list_height = (ui.ctx().screen_rect().height() * 0.52).max(160.0);
        if self.selected.is_some() && width >= 760.0 {
            let left = (width - 24.0) * 0.52;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 24.0;
                ui.allocate_ui_with_layout(
                    egui::vec2(left, list_height),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(left);
                        self.network_list(ui, list_height);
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
            self.network_list(ui, list_height);
            if self.selected.is_some() {
                ui.add_space(8.0);
                ui.separator();
                self.show_target(ui, self.selected);
            }
        }
    }

    fn network_list(&mut self, ui: &mut Ui, list_height: f32) {
        ScrollArea::vertical()
            .id_salt("network_rows")
            .max_height(list_height)
            .show(ui, |ui| {
                ui.with_layout(Layout::top_down_justified(Align::Min), |ui| {
                    for (i, ap) in self.aps.iter().enumerate() {
                        let row = Button::new(network_label(ap))
                            .wrap()
                            .corner_radius(5)
                            .selected(self.selected == Some(i));
                        if ui.add(row).clicked() && self.selected != Some(i) {
                            self.deauth_client.clear();
                            self.selected = Some(i);
                        }
                    }
                });
            });
    }

    fn activity(&self, ui: &mut Ui) {
        ui.label(RichText::new("Events from this app session, newest first.").color(MUTED));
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
                        .color(MUTED),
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
                        if index == 0 { TEAL } else { MUTED },
                    );
                    ui.label(
                        RichText::new(format!("{:02}:{:02}", secs / 60, secs % 60))
                            .monospace()
                            .color(MUTED),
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

    fn show_target(&mut self, ui: &mut Ui, pick: Option<usize>) {
        if let Some(ap) = pick.and_then(|index| self.aps.get(index)) {
            ui.label(RichText::new(network_name(ap)).strong());
            if ap.clients_macs.is_empty() {
                ui.label(RichText::new("No clients observed in the survey.").color(MUTED));
            } else {
                ui.label("Deauth client");
                ui.horizontal_wrapped(|ui| {
                    for mac in &ap.clients_macs {
                        if ui
                            .selectable_label(self.deauth_client == *mac, mac)
                            .clicked()
                        {
                            self.deauth_client.clone_from(mac);
                        }
                    }
                });
            }
        } else {
            ui.label(RichText::new("Select a network from the survey.").color(MUTED));
        }

        ui.add_space(10.0);
        let busy = self.busy;
        let native = self.native;
        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                // Disabled rather than erroring on click: on the native backend PMKID is not
                // implemented, and a click that silently did nothing was the exact bug class this
                // tool has already been bitten by (the silent no-op deauth).
                // In native mode this is a passive listen - no frames go out, and no PMKID is
                // injected (that RSNXE frame is unverified here and would fail silently).
                let label = if native { "Harvest (passive)" } else { "PMKID" };
                if ui
                    .add_enabled(true, Button::new(label))
                    .on_hover_text(if native {
                        "Listen on the target's channel and collect whatever handshake occurs naturally. Transmits nothing."
                    } else {
                        "PMKID capture on the guest, without a deauth."
                    })
                    .clicked()
                {
                    self.start(Action::Pmkid);
                }
                if ui
                    .add_sized([150.0, 30.0], Button::new("Deauth + capture"))
                    .clicked()
                {
                    self.start(Action::DeauthCapture);
                }
                if ui.add_sized([110.0, 30.0], Button::new("Crack")).clicked() {
                    self.start(Action::CrackLocal);
                }
            });
        });
    }
    fn settings(&mut self, ui: &mut Ui) {
        ui.label(
            RichText::new("Preferences for this session. Changes take effect on the next job.")
                .color(MUTED),
        );
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.advanced_settings, false, "General");
            ui.selectable_value(&mut self.advanced_settings, true, "Advanced");
        });
        ui.add_space(8.0);
        if !self.advanced_settings {
            sheet(ui, |ui| {
                ui.label(title("Survey preferences", 20.0));
                ui.separator();
                ui.add_space(5.0);
                setting_row(
                    ui,
                    "Radio backend",
                    "This Mac drives the MT7612U with the userspace mt76x2u driver: no VM, no root. PMKID stays on the guest.",
                    |ui, _id| {
                        ui.selectable_value(&mut self.native, true, "This Mac");
                        ui.selectable_value(&mut self.native, false, "Kali guest");
                    },
                );
                if self.native {
                    setting_row(
                        ui,
                        "Regulatory country",
                        "Two letters. Unlocks the local channels for this code (PL here); blank leaves them passive.",
                        |ui, id| {
                            text_field(ui, &mut self.country, id);
                        },
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Native mode runs the wifi-audit binary on this Mac. If a job reports \
                             \u{201c}Access denied\u{201d}, another driver owns the card \u{2013} see Local USB diagnostics below.",
                        )
                        .color(MUTED)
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
                sheet(ui, |ui| {
                    ui.label(title("Local USB diagnostics", 20.0));
                    ui.separator();
                    self.usb_check.show(ui);
                });
            }
            return;
        }
        let busy = self.busy;
        sheet(ui, |ui| {
            ui.label(title("Guest configuration", 20.0));
            ui.separator();
            setting(ui, "Guest wordlist", &mut self.wordlist);
            ui.collapsing("Guest paths", |ui| {
                setting(ui, "Audit binary", &mut self.audit_bin);
                setting(ui, "Output directory", &mut self.out_dir);
            });
            ui.collapsing("This Mac (native) paths", |ui| {
                setting(ui, "Audit binary", &mut self.audit_local);
                setting(ui, "Output directory", &mut self.local_out);
                setting(ui, "Wordlist", &mut self.local_wordlist);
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

fn title(text: &str, size: f32) -> RichText {
    RichText::new(text)
        .font(FontId::new(size, egui::FontFamily::Name("headings".into())))
        .color(INK)
}

fn sheet(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    Frame::new()
        .inner_margin(20)
        .fill(Color32::WHITE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(10)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            body(ui);
        });
}

fn setting_row(ui: &mut Ui, name: &str, hint: &str, mut control: impl FnMut(&mut Ui, egui::Id)) {
    let width = ui.available_width();
    let label = |ui: &mut Ui| {
        let id = ui.label(title(name, 15.0)).id;
        ui.label(RichText::new(hint).size(13.0).color(MUTED));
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

fn network_name(ap: &Ap) -> &str {
    if ap.essid.is_empty() {
        "Hidden network"
    } else {
        &ap.essid
    }
}

fn network_label(ap: &Ap) -> LayoutJob {
    let signal = ap.signal.map_or_else(
        || "Signal unavailable".into(),
        |value| format!("{value} dBm"),
    );
    let wpa3 = if ap.raw_akm.contains("SAE") {
        " · WPA3"
    } else {
        ""
    };
    let clients = if ap.clients == 1 { "client" } else { "clients" };
    let details = format!(
        "\nCh {} · {signal} · {} · {} {clients}{wpa3}",
        ap.channel, ap.privacy, ap.clients
    );
    let mut label = LayoutJob::single_section(
        network_name(ap).to_owned(),
        TextFormat::simple(FontId::proportional(15.0), INK),
    );
    label.append(
        &details,
        0.0,
        TextFormat::simple(FontId::proportional(12.0), MUTED),
    );
    label
}
