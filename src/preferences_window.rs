//! Persistent preferences in an independent native window.
use crate::{code_fonts::CodeFont, code_view::CodeTheme};
use eframe::egui;

pub fn viewport_id() -> egui::ViewportId {
    egui::ViewportId::from_hash_of("rdx_preferences")
}

pub(crate) const FALLBACK_EXPLANATION: &str = "Used when RDX cannot decompile a method. The selected decompiler tries to reconstruct that method instead. None keeps the original DEX output. Alternate output is unverified.";

pub(crate) fn fallback_label(ui: &mut egui::Ui) -> egui::Response {
    ui.add(egui::Label::new("Fallback decompiler:").wrap_mode(egui::TextWrapMode::Extend))
        .on_hover_text(FALLBACK_EXPLANATION)
}

/// Width needed by the right-hand toolbar group, including its descriptive label.
pub(crate) fn toolbar_controls_width(ui: &egui::Ui) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let text_width = ui.fonts(|fonts| {
        ["Fallback decompiler:", "Autohide"]
            .into_iter()
            .map(|label| {
                fonts
                    .layout_no_wrap(label.into(), font.clone(), egui::Color32::WHITE)
                    .size()
                    .x
            })
            .sum::<f32>()
    });
    text_width
        + 105.0
        + 62.0
        + ui.spacing().icon_width
        + ui.spacing().icon_spacing
        + 5.0 * ui.spacing().item_spacing.x
        + 2.0 * ui.spacing().button_padding.x
}

/// Both controls edit the same setting and expose the same platform/worker limits.
pub(crate) fn fallback_selector(
    ui: &mut egui::Ui,
    id: &'static str,
    selected: &mut rdx::alternate_source::FallbackEngine,
    busy: bool,
) -> egui::Response {
    ui.add_enabled_ui(!busy, |ui| {
        egui::ComboBox::from_id_salt(id)
            .width(105.0)
            .selected_text(selected.label())
            .show_ui(ui, |ui| {
                for engine in rdx::alternate_source::FallbackEngine::ALL {
                    let supported = !engine.enabled() || cfg!(any(target_os = "macos", target_os = "linux"));
                    ui.add_enabled_ui(supported, |ui| {
                        ui.selectable_value(selected, engine, engine.label())
                    }).inner.on_disabled_hover_text(rdx::alternate_source::availability_for(engine));
                }
            }).response
            .on_hover_ui(|ui| {
                ui.set_max_width(400.0);
                ui.strong("Fallback decompiler");
                ui.label(FALLBACK_EXPLANATION);
                ui.label(rdx::alternate_source::availability_for(*selected));
                ui.label("Tries the selected decompiler for failed methods while browsing classes. Each attempt stops after 30 seconds.");
                if let Some(path) = rdx::alternate_source::helper_path_for(*selected) {
                    ui.small(format!("Decompiler executable: {}", path.display()));
                }
            })
            .on_disabled_hover_text("Fallback decompiler is available when the current loading operation finishes.")
    }).inner
}

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Tab {
    #[default]
    Appearance,
    Decompilation,
    Scanning,
    Memory,
    General,
}

#[derive(Default)]
pub struct PreferencesWindow {
    pub visible: bool,
    pub adjusting: bool,
    tab: Tab,
}

pub struct Controls<'a> {
    pub dex_memory: &'a mut crate::dex_memory::Preference,
    pub active_dex_bytes: Option<usize>,
    pub theme: &'a mut CodeTheme,
    pub font: &'a mut CodeFont,
    pub font_size: &'a mut f32,
    pub fallback: &'a mut rdx::alternate_source::FallbackEngine,
    pub workers: &'a mut usize,
    pub background_indexing: &'a mut bool,
    pub tabs_auto_hide: &'a mut bool,
    pub menu_auto_hide: &'a mut bool,
    pub busy: bool,
}

impl PreferencesWindow {
    pub fn show(&mut self, ctx: &egui::Context, mut controls: Controls<'_>) {
        if !self.visible {
            return;
        }
        ctx.show_viewport_immediate(
            viewport_id(),
            egui::ViewportBuilder::default()
                .with_title("RDX — Preferences")
                .with_inner_size([640.0, 410.0])
                .with_min_inner_size([520.0, 320.0]),
            |ctx, _| self.contents(ctx, &mut controls),
        );
    }

    fn contents(&mut self, ctx: &egui::Context, controls: &mut Controls<'_>) {
        if ctx.input(|i| i.viewport().close_requested()) {
            self.visible = false;
            self.adjusting = false;
            ctx.request_repaint_of(egui::ViewportId::ROOT);
            return;
        }
        let was_adjusting = self.adjusting;
        self.adjusting = ctx.input(|i| i.pointer.primary_down());
        let before = (
            *controls.dex_memory,
            *controls.theme,
            *controls.font,
            *controls.font_size,
            *controls.fallback,
            *controls.workers,
            *controls.background_indexing,
            *controls.tabs_auto_hide,
            *controls.menu_auto_hide,
            ctx.options(|o| o.theme_preference),
        );
        egui::TopBottomPanel::top("preferences_tabs").show(ctx, |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                crate::icons::small(ui, crate::icons::Icon::Settings);
                ui.strong("Preferences");
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                for (tab, label) in [
                    (Tab::Appearance, "Appearance"),
                    (Tab::Decompilation, "Decompilation"),
                    (Tab::Scanning, "Search & Scanning"),
                    (Tab::Memory, "Memory"),
                    (Tab::General, "General"),
                ] {
                    ui.selectable_value(&mut self.tab, tab, label);
                }
            });
            ui.add_space(8.0);
        });
        egui::TopBottomPanel::bottom("preferences_footer").show(ctx, |ui| {
            ui.add_space(5.0);
            ui.weak("Changes save automatically.");
            ui.add_space(5.0);
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(8.0);
                match self.tab {
                    Tab::Appearance => {
                        ui.heading("Appearance");
                        ui.weak("Changes apply immediately to open views.");
                        ui.add_space(12.0);
                        egui::Grid::new("appearance_preferences")
                            .spacing([24.0, 14.0])
                            .show(ui, |ui| {
                                ui.label("Interface theme");
                                let mut appearance = ctx.options(|o| o.theme_preference);
                                egui::ComboBox::from_id_salt("interface_theme")
                                    .selected_text(match appearance {
                                        egui::ThemePreference::System => "System",
                                        egui::ThemePreference::Light => "Light",
                                        egui::ThemePreference::Dark => "Dark",
                                    })
                                    .show_ui(ui, |ui| {
                                        for (value, label) in [
                                            (egui::ThemePreference::System, "System"),
                                            (egui::ThemePreference::Light, "Light"),
                                            (egui::ThemePreference::Dark, "Dark"),
                                        ] {
                                            if ui.selectable_value(&mut appearance, value, label).changed() {
                                                ctx.set_theme(appearance);
                                            }
                                        }
                                    });
                                ui.end_row();
                                ui.label("Code theme");
                                egui::ComboBox::from_id_salt("code_theme")
                                    .selected_text(controls.theme.label())
                                    .show_ui(ui, |ui| {
                                        for (light, label) in [(true, "Light"), (false, "Dark")] {
                                            ui.weak(label);
                                            for theme in CodeTheme::ALL.into_iter().filter(|t| t.is_light() == light) {
                                                ui.selectable_value(controls.theme, theme, theme.label());
                                            }
                                        }
                                    });
                                ui.end_row();
                                ui.label("Code font");
                                egui::ComboBox::from_id_salt("code_font")
                                    .selected_text(controls.font.label())
                                    .show_ui(ui, |ui| {
                                        for font in CodeFont::ALL {
                                            ui.selectable_value(controls.font, font, font.label());
                                        }
                                    });
                                ui.end_row();
                                ui.label("Code font size");
                                ui.add(egui::DragValue::new(controls.font_size).range(10.0..=28.0).speed(0.5).suffix(" px"));
                                ui.end_row();
                            });
                    }
                    Tab::Decompilation => {
                        ui.heading("Decompilation");
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            fallback_label(ui);
                            fallback_selector(ui, "preferences_fallback_decompiler", controls.fallback, controls.busy);
                        });
                        ui.weak("Changing fallback refreshes the current class.");
                        if controls.busy {
                            ui.weak("Available when the current loading operation finishes.");
                        }
                    }
                    Tab::Scanning => {
                        ui.heading("Search & Scanning");
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            ui.label("Code search workers");
                            ui.add(crate::ui::search_workers_control(controls.workers));
                        });
                        ui.weak(format!("Auto uses {} workers on this machine. Applies to the next search.", rdx::search::resolve_workers(0)));
                        ui.add_space(8.0);
                        ui.label("More workers can speed up code searches while using more CPU and memory.");
                        ui.add_space(12.0);
                        ui.checkbox(
                            controls.background_indexing,
                            "Index code in the background",
                        )
                        .on_hover_text(
                            "Prepares code search results while you browse. Indexing yields to interactive operations and uses the existing search cache.",
                        );
                    }
                    Tab::Memory => controls.dex_memory.show(ui, controls.active_dex_bytes),
                    Tab::General => {
                        ui.heading("General");
                        ui.weak("Changes apply immediately.");
                        ui.add_space(12.0);
                        ui.checkbox(controls.tabs_auto_hide, "Autohide tabs");
                        ui.checkbox(controls.menu_auto_hide, "Autohide menu");
                        ui.weak("Move the pointer to the top of the main window to reveal hidden controls.");
                    }
                }
            });
        });
        // Preference edits must redraw the main code view as well as this window.
        let after = (
            *controls.dex_memory,
            *controls.theme,
            *controls.font,
            *controls.font_size,
            *controls.fallback,
            *controls.workers,
            *controls.background_indexing,
            *controls.tabs_auto_hide,
            *controls.menu_auto_hide,
            ctx.options(|o| o.theme_preference),
        );
        if before != after || was_adjusting != self.adjusting {
            ctx.request_repaint_of(egui::ViewportId::ROOT);
        }
    }
}
