use eframe::egui::{self, Color32, FontFamily, FontId, Stroke, TextStyle, Ui};

#[derive(Clone, Copy)]
pub(super) struct Palette {
    pub canvas: Color32,
    pub surface: Color32,
    pub chrome: Color32,
    pub ink: Color32,
    pub secondary: Color32,
    pub separator: Color32,
    pub tint: Color32,
    pub accent: Color32,
    pub success: Color32,
    pub error: Color32,
    pub warning: Color32,
}

// The filled accent carries white labels in both appearances.
pub(super) const BUTTON_BLUE: Color32 = Color32::from_rgb(0, 96, 207);
pub(super) const PRESSED_BLUE: Color32 = Color32::from_rgb(0, 76, 175);

impl Palette {
    pub fn of(ui: &Ui) -> Self {
        Self::new(ui.visuals().dark_mode)
    }

    fn new(dark: bool) -> Self {
        let rgb = Color32::from_rgb;
        if dark {
            Self {
                canvas: rgb(30, 30, 32),
                surface: rgb(43, 43, 46),
                chrome: rgb(38, 38, 40),
                ink: rgb(244, 244, 246),
                secondary: rgb(181, 181, 189),
                separator: rgb(74, 74, 79),
                tint: rgb(40, 66, 97),
                accent: rgb(115, 184, 255),
                success: rgb(115, 211, 152),
                error: rgb(255, 141, 132),
                warning: rgb(255, 186, 100),
            }
        } else {
            Self {
                canvas: rgb(246, 246, 248),
                surface: Color32::WHITE,
                chrome: rgb(237, 237, 240),
                ink: rgb(30, 30, 33),
                secondary: rgb(91, 91, 100),
                separator: rgb(207, 207, 213),
                tint: rgb(221, 235, 252),
                accent: BUTTON_BLUE,
                success: rgb(32, 114, 67),
                error: rgb(172, 48, 43),
                warning: rgb(144, 79, 10),
            }
        }
    }
}

pub(crate) fn configure(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let headings = FontFamily::Name("headings".into());
    fonts.families.insert(
        headings.clone(),
        fonts.families[&FontFamily::Proportional].clone(),
    );
    #[cfg(target_os = "macos")]
    for (family, file, index) in [
        (FontFamily::Proportional, "SFNS.ttf", 0),
        (headings.clone(), "HelveticaNeue.ttc", 1), // Helvetica Neue Bold
    ] {
        if let Ok(bytes) = std::fs::read(std::path::Path::new("/System/Library/Fonts").join(file)) {
            let mut face = egui::FontData::from_owned(bytes);
            face.index = index;
            fonts.font_data.insert(file.into(), face.into());
            fonts
                .families
                .get_mut(&family)
                .unwrap()
                .insert(0, file.into());
        }
    }
    ctx.set_fonts(fonts);
    ctx.set_theme(egui::ThemePreference::System);
    ctx.all_styles_mut(|style| {
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(13.0));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::new(19.0, headings.clone()));
        style.spacing.item_spacing = egui::vec2(8.0, 7.0);
        style.spacing.button_padding = egui::vec2(10.0, 4.0);
        style.spacing.interact_size.y = 26.0;

        let v = &mut style.visuals;
        let p = Palette::new(v.dark_mode);
        v.panel_fill = p.canvas;
        v.window_fill = p.surface;
        v.extreme_bg_color = p.surface;
        v.faint_bg_color = p.chrome;
        v.hyperlink_color = p.accent;
        v.error_fg_color = p.error;
        v.warn_fg_color = p.warning;
        v.selection.bg_fill = p.tint;
        v.selection.stroke = Stroke::new(1.0, p.accent);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.separator);
        for (widget, fill, border) in [
            (&mut v.widgets.inactive, p.surface, p.separator),
            (&mut v.widgets.hovered, p.chrome, p.secondary),
            (&mut v.widgets.active, p.tint, p.accent),
            (&mut v.widgets.open, p.tint, p.accent),
        ] {
            widget.weak_bg_fill = fill;
            widget.bg_fill = fill;
            widget.fg_stroke.color = p.ink;
            widget.bg_stroke = Stroke::new(1.0, border);
            widget.corner_radius = 4.into();
        }
        v.widgets.noninteractive.fg_stroke.color = p.ink;
    });
}
