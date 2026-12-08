//! Application identity in an independent About window.
use eframe::egui;

const REPOSITORY: &str = "https://github.com/Ch0pin/rdx";

pub fn viewport_id() -> egui::ViewportId {
    egui::ViewportId::from_hash_of("rdx_about")
}

#[derive(Default)]
pub struct AboutWindow {
    pub visible: bool,
    icon: Option<egui::TextureHandle>,
}

impl AboutWindow {
    pub fn show(&mut self, ctx: &egui::Context) {
        if !self.visible {
            return;
        }
        ctx.show_viewport_immediate(
            viewport_id(),
            egui::ViewportBuilder::default()
                .with_title("About Rdx")
                .with_inner_size([500.0, 180.0])
                .with_resizable(false)
                .with_maximize_button(false),
            |ctx, _| self.contents(ctx),
        );
    }

    fn contents(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested() || i.key_pressed(egui::Key::Escape)) {
            self.visible = false;
            ctx.request_repaint_of(egui::ViewportId::ROOT);
            return;
        }
        let icon = self.icon.get_or_insert_with(|| {
            let image = image::load_from_memory(include_bytes!("../assets/icons/rdx.png"))
                .expect("bundled RDX icon")
                .resize_exact(192, 192, image::imageops::FilterType::Lanczos3)
                .to_rgba8();
            ctx.load_texture(
                "rdx-about-icon",
                egui::ColorImage::from_rgba_unmultiplied([192, 192], &image),
                egui::TextureOptions::LINEAR,
            )
        });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(ctx.style().visuals.window_fill)
                    .inner_margin(24),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.image((icon.id(), egui::vec2(96.0, 96.0)));
                    ui.add_space(16.0);
                    ui.vertical(|ui| {
                        ui.heading(egui::RichText::new("RDX").size(26.0).strong());
                        ui.add_space(6.0);
                        ui.label("By Dimitrios Valsamaras and Contributors");
                        ui.add_space(4.0);
                        ui.weak(format!("Build {}", env!("CARGO_PKG_VERSION")));
                        ui.add_space(12.0);
                        ui.hyperlink_to(REPOSITORY, REPOSITORY);
                    });
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_shows_identity_and_closes_with_escape() {
        let ctx = egui::Context::default();
        let mut window = AboutWindow {
            visible: true,
            ..Default::default()
        };
        let output = ctx.run(egui::RawInput::default(), |ctx| window.contents(ctx));
        let texts: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.job.text.as_str()),
                _ => None,
            })
            .collect();
        assert!(texts.contains(&"By Dimitrios Valsamaras and Contributors"));
        assert!(texts.contains(&format!("Build {}", env!("CARGO_PKG_VERSION")).as_str()));
        assert!(texts.contains(&REPOSITORY));
        let _ = ctx.run(
            egui::RawInput {
                events: vec![egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| window.contents(ctx),
        );
        assert!(!window.visible);
    }
}
