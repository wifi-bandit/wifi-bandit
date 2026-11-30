mod tools;
pub(super) use tools::AuditTools;

use super::{Action, App};
use eframe::egui::{
    self, Align, Button, Color32, FontId, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
    TextEdit, TextStyle, Ui,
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

        // A permanent strip with the three facts that change underneath the operator: which radio is
        // selected, whether it is free, and where output is going. The alternative was discovering
        // them from a failed job's exit message.
        egui::TopBottomPanel::bottom("status")
            .frame(
                Frame::new()
                    .fill(RAIL)
                    .inner_margin(Margin::symmetric(16, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let radio = if self.native {
                        "This Mac · mt76x2u"
                    } else {
                        "Kali guest"
                    };
                    ui.label(RichText::new(radio).size(12.0).color(Color32::from_rgb(190, 214, 208)));
                    ui.separator();
                    let state = if self.busy {
                        "radio busy"
                    } else {
                        "idle"
                    };
                    ui.label(RichText::new(state).size(12.0).color(Color32::from_rgb(190, 214, 208)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let dir = if self.native { &self.local_out } else { &self.out_dir };
                        ui.label(
                            RichText::new(format!("captures → {dir}"))
                                .size(12.0)
                                .monospace()
                                .color(Color32::from_rgb(190, 214, 208)),
                        );
                    });
                });
            });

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
                                ui.label(title(self.view.title(), 26.0));
                                if self.busy {
                                    ui.spinner();
                                }
                            });
                            // One line that says what the page does, so the heading is not carrying
                            // the whole explanation at 32 points.
                            ui.label(
                                RichText::new(match self.view {
                                    View::Survey => {
                                        "Passive survey of the radio, then what applies to a target"
                                    }
                                    View::PasswordPolicy => "Check candidate passwords against policy",
                                    View::FileCatalog => "Files this session produced",
                                    View::Activity => "What ran, when, and what it said",
                                    View::Settings => "Radio, regulatory code and paths",
                                })
                                .size(13.0)
                                .color(MUTED),
                            );
                            ui.add_space(10.0);
                            match self.view {
                                View::Survey => self.survey(ui),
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
        // One row that says what the radio is and lets you start it. In native mode there is no
        // guest to name, so the host field must neither be shown as the subject of the panel nor
        // gate the button - that coupling is what made the guest the only possible path.
        let (rail_fill, accent) = (Color32::from_rgb(0, 74, 68), TEAL);
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(if self.native { "RADIO" } else { "KALI GUEST" }).size(11.0).color(MUTED));
                if self.native {
                    ui.label(
                        RichText::new("This Mac · userspace mt76x2u · no root")
                            .size(15.0)
                            .color(INK),
                    );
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
                    RichText::new(format!(
                        "{} s window · captures to {}",
                        self.seconds,
                        if self.native {
                            if self.local_out.is_empty() { "the tool default".to_string() } else { self.local_out.clone() }
                        } else {
                            self.out_dir.clone()
                        }
                    ))
                    .size(12.0)
                    .color(MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let enabled = !self.busy && (self.native || !self.guest.trim().is_empty());
                // Live re-runs the whole survey window after window. It is a toggle with a stated
                // cost, not a background thread: the radio reloads its firmware between passes, so
                // the coverage has gaps, and pretending otherwise would misreport what was heard.
                let live_label = if self.live { "Live · running" } else { "Live" };
                if ui
                    .selectable_label(self.live, RichText::new(live_label).color(if self.live {
                        Color32::WHITE
                    } else {
                        INK
                    }))
                    .on_hover_text("Re-run the survey continuously. Each pass is a fresh capture window; a network that stops being heard disappears from the list.")
                    .clicked()
                {
                    self.live = !self.live;
                    if self.live && !self.busy {
                        self.start(Action::Scan);
                    } else if !self.live {
                        self.push("live survey stopped");
                    }
                }
                ui.scope(|ui| {
                    let widgets = &mut ui.visuals_mut().widgets;
                    widgets.inactive.weak_bg_fill = accent;
                    widgets.inactive.fg_stroke.color = Color32::WHITE;
                    widgets.hovered.weak_bg_fill = rail_fill;
                    widgets.active.weak_bg_fill = RAIL;
                    if ui
                        .add_enabled(
                            enabled,
                            Button::new(RichText::new("Scan networks").color(Color32::WHITE))
                                .min_size(egui::vec2(148.0, 38.0))
                                .corner_radius(7),
                        )
                        .clicked()
                    {
                        self.start(Action::Scan);
                    }
                });
            });
        });
        ui.add_space(14.0);
        if let Some(reason) = &self.survey_error {
            let reason = reason.clone();
            sheet(ui, |ui| {
                ui.horizontal_top(|ui| {
                    ui.label(RichText::new("!").size(20.0).strong().color(Color32::from_rgb(176, 58, 46)));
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
            let (title, note) = if self.busy && self.last_action == Some(Action::Scan) {
                ("Survey in progress", "Listening. The window closes and results appear together.")
            } else if self.survey_guest.is_some() {
                ("No networks found", "The survey finished and returned zero networks.")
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
                .corner_radius(10)
                .inner_margin(24)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add_space(22.0);
                        radio_mark(ui, 54.0, TEAL);
                        ui.add_space(10.0);
                        ui.heading(title);
                        ui.label(RichText::new(note).color(MUTED));
                        ui.add_space(30.0);
                    });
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
                    .color(MUTED),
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
                        .fill(if picked { TINT } else { Color32::WHITE })
                        .stroke(Stroke::new(if picked { 1.5 } else { 1.0 }, if picked { TEAL } else { BORDER }))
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
                            ui.label(RichText::new(g.name()).size(15.0).color(INK));
                            if g.nodes.len() > 1 {
                                ui.label(
                                    RichText::new(format!("{} nodes", g.nodes.len()))
                                        .size(11.5)
                                        .color(MUTED),
                                );
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                // The ownership mark is the gate on everything that transmits, so it
                                // is a separate click target from selecting the row.
                                let label = if mine { "mine" } else { "mark mine" };
                                let r = ui.button(label).on_hover_text(
                                    "Only networks marked as yours are offered to the batch deauth. \
                                     The survey also sees your neighbours' access points.",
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
                                .color(MUTED),
                            );
                        });
                    })
                    .response
                    .on_hover_text("Choose to see its access points and what applies to them")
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

    /// Everything about the chosen network: its access points, the station to aim at, the actions,
    /// and - when a batch is running - the queue itself, so the operator can see which network the
    /// radio is on and what is left.
    fn show_target(&mut self, ui: &mut Ui, _pick: Option<usize>) {
        let groups = super::groups_of(&self.aps);
        let gi = self.sel_group.filter(|g| (*g) < groups.len());
        ui.label(RichText::new("TARGET").size(11.0).color(MUTED));
        let Some(gi) = gi else {
            ui.label(RichText::new("Select a network to see its access points.").color(MUTED));
            self.batch_and_queue(ui);
            return;
        };
        let g = groups[gi].clone();
        ui.label(title(g.name(), 21.0));

        // --- access points of this SSID
        ui.label(RichText::new("Access point to aim at").size(12.5).color(MUTED));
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
                    INK
                }))
                .fill(if on { TEAL } else { Color32::WHITE })
                .stroke(Stroke::new(1.0, if on { TEAL } else { BORDER }))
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
                RichText::new("No client was observed on this access point in the survey window. A \
                               deauth needs a station address, so only the passive listen can run here.")
                    .color(MUTED),
            );
        } else {
            ui.label(RichText::new("Station to unicast the deauth to").size(12.5).color(MUTED));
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
                                    INK
                                }),
                            )
                            .fill(if on { TEAL } else { Color32::WHITE })
                            .stroke(Stroke::new(1.0, if on { TEAL } else { BORDER }))
                            .corner_radius(5);
                            if ui.add(btn).clicked() {
                                self.deauth_client = if on { String::new() } else { mac.clone() };
                            }
                        }
                    });
                });
            if chosen_mac.is_empty() {
                ui.label(
                    RichText::new("None chosen: the first station above is used.")
                        .size(12.0)
                        .color(MUTED),
                );
            }
        }

        ui.add_space(12.0);
        ui.separator();
        ui.add_space(4.0);
        let busy = self.busy;
        ui.add_enabled_ui(!busy, |ui| {
            ui.scope(|ui| {
                let w = &mut ui.visuals_mut().widgets;
                w.inactive.weak_bg_fill = TEAL;
                w.inactive.fg_stroke.color = Color32::WHITE;
                w.hovered.weak_bg_fill = Color32::from_rgb(0, 82, 74);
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
            if ui
                .add_sized([230.0, 32.0], Button::new("Crack the capture"))
                .on_hover_text("Runs hashcat -m 22000 offline against what is already captured.")
                .clicked()
            {
                self.start(Action::CrackLocal);
            }
        });
        self.batch_and_queue(ui);
    }

    /// Batch controls and the live queue. The deauth batch is limited to networks the operator has
    /// marked as theirs: the survey sees neighbours' access points too, and a queued attack on those
    /// is not something a button should be able to do by accident.
    fn batch_and_queue(&mut self, ui: &mut Ui) {
        ui.add_space(14.0);
        ui.label(RichText::new("BATCH").size(11.0).color(MUTED));
        // Counted from the job builder itself, so the number on the button is the number that will run.
        let queued_deauths = super::deauth_jobs(&self.aps, &self.owned).len();
        let marked = self.owned.len();
        let busy = self.busy || !self.queue.is_empty();
        ui.add_enabled_ui(!busy, |ui| {
            if ui
                .add_sized([230.0, 30.0], Button::new(format!("Harvest every network ({})", self.aps.len())))
                .on_hover_text("One passive listen per access point, in sequence. Transmits nothing.")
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
                    "No network is marked as yours. Mark one with the 'mine' button on its row first."
                } else {
                    "Four unicast deauths per marked access point, in sequence, each followed by a listen."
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
                        "Each of these disconnects a station for a few seconds. Only networks you \
                         marked are listed."
                    })
                    .color(MUTED),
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
            ui.label(RichText::new("QUEUE").size(11.0).color(MUTED));
            for (n, (job, st)) in self.queue.iter().enumerate() {
                let (glyph, colour) = match st {
                    super::JobState::Pending => ("·", MUTED),
                    super::JobState::Running => ("▶", TEAL),
                    super::JobState::Done => ("✓", Color32::from_rgb(0, 110, 80)),
                    super::JobState::Failed => ("!", Color32::from_rgb(176, 58, 46)),
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(glyph).color(colour));
                    ui.label(
                        RichText::new(format!("{:>2}. {}", n + 1, job.label))
                            .monospace()
                            .size(12.0)
                            .color(if st == &super::JobState::Running { INK } else { MUTED }),
                    );
                });
            }
        }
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
                // Both paths get the system panel. A typed /tmp looks harmless and is then refused
                // by the tool, because a capture is a crackable digest and a world-writable
                // directory lets anyone else plant or read it. The picker cannot offer that mistake.
                setting_row(
                    ui,
                    "Output directory",
                    "Captures and scoped digests. Created 0700 - a .22000 file is a password under attack.",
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
                    "Used by the offline dictionary attack on this Mac.",
                    |ui, id| {
                        let w = (ui.available_width() - 92.0).max(140.0);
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
                        });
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
    let (rect, _) = ui.allocate_exact_size(egui::vec2(22.0, 14.0), egui::Sense::hover());
    let level = signal_level(dbm);
    for i in 0..4u8 {
        let h = 3.0 + f32::from(i) * 3.0;
        let x = rect.left() + f32::from(i) * 5.5;
        let r = egui::Rect::from_min_max(egui::pos2(x, rect.bottom() - h), egui::pos2(x + 4.0, rect.bottom()));
        ui.painter().rect_filled(r, 1.0, if i < level { TEAL } else { BORDER });
    }
}

