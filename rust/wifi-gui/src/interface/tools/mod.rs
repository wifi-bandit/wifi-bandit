mod catalog;
mod policy;

use super::{Palette, segmented, sheet, title};
use catalog::{Entry, catalog_path, file_status};
use eframe::egui::{self, RichText, TextEdit, Ui};
use policy::{Policy, Spaces};
use std::{collections::BTreeSet, path::PathBuf};

#[derive(Default)]
struct Draft {
    original: Option<Entry>,
    path: String,
    tags: String,
}

pub(crate) struct AuditTools {
    policy: Policy,
    sample: String,
    location: Option<PathBuf>,
    entries: Vec<Entry>,
    statuses: Vec<&'static str>,
    filter: Option<String>,
    draft: Option<Draft>,
    notice: Option<String>,
}

impl AuditTools {
    pub(super) fn clear_sample(&mut self) {
        self.sample.clear();
    }

    pub(super) fn new() -> Self {
        let mut desk = Self {
            policy: Policy::default(),
            sample: String::new(),
            location: None,
            entries: vec![],
            statuses: vec![],
            filter: None,
            draft: None,
            notice: None,
        };
        desk.reload();
        desk
    }

    fn reload(&mut self) {
        match catalog_path().and_then(|p| {
            let entries = catalog::load(&p)?;
            Ok((p, entries))
        }) {
            Ok((p, entries)) => {
                self.location = Some(p);
                self.accept_entries(entries);
                self.draft = None;
                self.notice = None;
            }
            Err(e) => {
                self.location = None;
                self.notice = Some(format!("Could not load the file catalog. {e}"));
            }
        }
    }

    fn accept_entries(&mut self, entries: Vec<Entry>) {
        self.statuses = entries
            .iter()
            .map(|entry| file_status(&entry.path))
            .collect();
        if self
            .filter
            .as_ref()
            .is_some_and(|tag| !entries.iter().any(|e| e.tags.contains(tag)))
        {
            self.filter = None;
        }
        self.entries = entries;
    }

    pub(super) fn policy_page(&mut self, ui: &mut Ui) {
        let p = Palette::of(ui);
        description(
            ui,
            "Check a sample against the rules used by your organization.",
        );
        section(ui, "Policy rules", |ui| {
            ui.horizontal_wrapped(|ui| {
                let min = ui.label("Minimum length");
                ui.add(egui::DragValue::new(&mut self.policy.min).range(0..=self.policy.max))
                    .labelled_by(min.id);
                let max = ui.label("Maximum length");
                ui.add(
                    egui::DragValue::new(&mut self.policy.max).range(self.policy.min..=usize::MAX),
                )
                .labelled_by(max.id);
            });
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Whitespace");
                segmented(
                    ui,
                    &mut self.policy.spaces,
                    &[
                        (Spaces::Allow, "Allow"),
                        (Spaces::Require, "Require"),
                        (Spaces::Block, "Disallow"),
                    ],
                );
            });
            ui.label("Required characters");
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.policy.lower, "Lowercase");
                ui.checkbox(&mut self.policy.upper, "Uppercase");
                ui.checkbox(&mut self.policy.digit, "Digit (0–9)");
                ui.checkbox(&mut self.policy.symbol, "Symbol");
            });
        });
        ui.add_space(5.0);
        section(ui, "Test a sample", |ui| {
            let label = ui.label(
                RichText::new("Use a synthetic example. Length is counted in Unicode code points.")
                    .color(p.secondary),
            );
            ui.add_sized(
                [ui.available_width(), 38.0],
                TextEdit::singleline(&mut self.sample)
                    .password(true)
                    .hint_text("Enter sample password"),
            )
            .labelled_by(label.id);
            if self.sample.is_empty() {
                return;
            }
            let checks = self.policy.checks(&self.sample);
            let passes = checks.iter().all(|(_, ok)| *ok);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(if passes {
                        "Meets policy"
                    } else {
                        "Does not meet policy"
                    })
                    .strong()
                    .size(18.0)
                    .color(if passes { p.success } else { p.error }),
                );
                if ui.button("Clear sample").clicked() {
                    self.sample.clear();
                }
            });
            for (label, ok) in checks {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(if ok { "Pass" } else { "Fail" }).color(if ok {
                            p.success
                        } else {
                            p.error
                        }),
                    );
                    ui.label(label);
                });
            }
        });
    }

    pub(super) fn catalog_page(&mut self, ui: &mut Ui) {
        let p = Palette::of(ui);
        description(ui, "Organize local file references with tags.");
        let all_tags: BTreeSet<_> = self
            .entries
            .iter()
            .flat_map(|e| e.tags.iter().cloned())
            .collect();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.location.is_some() && self.draft.is_none(),
                    egui::Button::new("Add file"),
                )
                .clicked()
            {
                self.draft = Some(Draft::default());
                self.notice = None;
            }
            if ui
                .add_enabled(self.draft.is_none(), egui::Button::new("Reload"))
                .on_hover_text("Reload saved entries and check paths")
                .clicked()
            {
                self.reload();
            }
            ui.label("Tag");
            egui::ComboBox::from_id_salt("tag_filter")
                .selected_text(self.filter.as_deref().unwrap_or("All tags"))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.filter, None, "All tags");
                    for tag in all_tags {
                        ui.selectable_value(&mut self.filter, Some(tag.clone()), tag);
                    }
                });
        });
        if let Some(msg) = &self.notice {
            ui.label(RichText::new(msg).color(p.error));
        }
        if self.draft.is_some() {
            self.editor(ui);
        }
        if self.entries.is_empty() && self.draft.is_none() && self.location.is_some() {
            ui.add_space(8.0);
            section(ui, "Your catalog is empty", |ui| {
                ui.label("Choose Add file to register the first path.");
            });
        }
        let mut edit = None;
        for (i, entry) in self.entries.iter().enumerate() {
            if self
                .filter
                .as_ref()
                .is_some_and(|t| !entry.tags.contains(t))
            {
                continue;
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(entry.path.file_name().unwrap_or_default().to_string_lossy())
                        .size(17.0)
                        .strong(),
                );
                ui.label(RichText::new(self.statuses[i]).color(
                    if self.statuses[i] == "Available" {
                        p.success
                    } else {
                        p.error
                    },
                ));
                if ui
                    .add_enabled(self.draft.is_none(), egui::Button::new("Edit"))
                    .clicked()
                {
                    edit = Some(entry.clone());
                }
            });
            ui.label(
                RichText::new(entry.path.display().to_string())
                    .monospace()
                    .color(p.secondary),
            );
            if !entry.tags.is_empty() {
                ui.label(entry.tags.join("  ·  "));
            }
        }
        if let Some(entry) = edit {
            self.draft = Some(Draft {
                path: entry.path.display().to_string(),
                tags: entry.tags.join(", "),
                original: Some(entry),
            });
            self.notice = None;
        }
    }

    fn editor(&mut self, ui: &mut Ui) {
        let draft = self.draft.as_mut().unwrap();
        let mut save = false;
        let mut remove = false;
        let mut cancel = false;
        section(
            ui,
            if draft.original.is_some() {
                "Edit entry"
            } else {
                "New entry"
            },
            |ui| {
                let path_label = ui.label("File path");
                ui.add(
                    TextEdit::singleline(&mut draft.path)
                        .desired_width(ui.available_width())
                        .hint_text("Absolute path"),
                )
                .labelled_by(path_label.id);
                #[cfg(target_os = "macos")]
                if ui.button("Choose file…").clicked() {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        draft.path = path.display().to_string();
                    }
                }
                let tags_label = ui.label("Tags (comma-separated)");
                ui.add(TextEdit::singleline(&mut draft.tags).desired_width(ui.available_width()))
                    .labelled_by(tags_label.id);
                ui.horizontal_wrapped(|ui| {
                    save = ui
                        .add_enabled(
                            !draft.path.trim().is_empty(),
                            egui::Button::new("Save entry"),
                        )
                        .clicked();
                    cancel = ui.button("Cancel").clicked();
                    if draft.original.is_some() {
                        remove = ui.button("Remove from catalog").clicked();
                    }
                });
            },
        );
        if save || remove {
            let entry = save.then(|| Entry {
                path: PathBuf::from(&draft.path),
                tags: catalog::tags(&draft.tags),
            });
            if let Some(path) = &self.location {
                match catalog::save(path, draft.original.as_ref(), entry) {
                    Ok(entries) => {
                        self.accept_entries(entries);
                        self.draft = None;
                        self.notice = None;
                    }
                    Err(error) => {
                        self.notice = Some(format!("Could not save the catalog. {error}"));
                    }
                }
            }
        } else if cancel {
            self.draft = None;
            self.notice = None;
        }
    }
}

fn description(ui: &mut Ui, text: &str) {
    let p = Palette::of(ui);
    ui.label(RichText::new(text).color(p.secondary));
    ui.add_space(8.0);
}

fn section(ui: &mut Ui, label: &str, body: impl FnOnce(&mut Ui)) {
    sheet(ui, |ui| {
        ui.label(title(label, 20.0));
        ui.separator();
        body(ui);
    });
}
