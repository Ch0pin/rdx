//! Built-in icon sets. Each egui context owns its selection and its tiny, lazy
//! texture atlases. Native child viewports share the context with the main UI.
use super::{ALL_ICONS, Icon, paint_classic, pixel, vector};
use eframe::egui::{self, Color32, Pos2, Rect, Vec2};

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IconTheme {
    Outline,
    Duotone,
    Pixel,
    #[default]
    #[serde(other)]
    Classic,
}

pub(super) const COLUMNS: usize = 7;
const ROWS: usize = ALL_ICONS.len().div_ceil(COLUMNS);
const THEME_KEY: &str = "rdx_icon_theme";

impl IconTheme {
    pub const ALL: [Self; 4] = [Self::Classic, Self::Outline, Self::Duotone, Self::Pixel];

    pub fn label(self) -> &'static str {
        match self {
            Self::Classic => "Classic",
            Self::Outline => "Outline",
            Self::Duotone => "Duotone",
            Self::Pixel => "Pixel",
        }
    }

    pub fn current(ctx: &egui::Context) -> Self {
        ctx.data(|d| d.get_temp(egui::Id::new(THEME_KEY)))
            .unwrap_or_default()
    }

    pub fn install(self, ctx: &egui::Context) {
        ctx.data_mut(|d| d.insert_temp(egui::Id::new(THEME_KEY), self));
    }

    fn rasterize(self, dark: bool) -> Option<egui::ColorImage> {
        match self {
            Self::Classic => None,
            Self::Outline | Self::Duotone => {
                vector::atlas(COLUMNS, ROWS, self == Self::Duotone, dark)
            }
            Self::Pixel => Some(pixel::atlas(COLUMNS, ROWS, dark)),
        }
    }

    fn texture(self, ctx: &egui::Context, dark: bool) -> Option<egui::TextureHandle> {
        // Fixed resolution keeps the cache bounded across zoom and monitor changes.
        let key = egui::Id::new(("rdx_icon_atlas", self, dark));
        if let Some(cached) = ctx.data(|d| d.get_temp(key)) {
            return cached;
        }
        let texture = self.rasterize(dark).map(|image| {
            let sampling = if self == Self::Pixel {
                egui::TextureOptions::NEAREST
            } else {
                egui::TextureOptions::LINEAR
            };
            ctx.load_texture(self.label(), image, sampling)
        });
        ctx.data_mut(|d| d.insert_temp(key, texture.clone()));
        texture
    }

    pub fn paint(self, ui: &egui::Ui, rect: Rect, icon: Icon) {
        if self == Self::Classic {
            return paint_classic(ui, rect, icon);
        }
        let Some(texture) = self.texture(ui.ctx(), ui.visuals().dark_mode) else {
            return paint_classic(ui, rect, icon);
        };
        let index = icon as usize;
        let tile = Vec2::new(1.0 / COLUMNS as f32, 1.0 / ROWS as f32);
        let uv = Rect::from_min_size(
            Pos2::new(
                (index % COLUMNS) as f32 * tile.x,
                (index / COLUMNS) as f32 * tile.y,
            ),
            tile,
        );
        let scale = ui.ctx().pixels_per_point();
        let mut size = (rect.width().min(rect.height()) * scale).round();
        if self == Self::Pixel {
            // Prefer whole pixel multiples while respecting compact hit boxes.
            let step = pixel::SIDE as f32;
            size = (((size + 2.0) / step).floor() * step).clamp(size * 0.75, size + 2.0);
        }
        let min = (rect.center().to_vec2() * scale - Vec2::splat(size / 2.)).round() / scale;
        let square = Rect::from_min_size(min.to_pos2(), Vec2::splat(size / scale));
        let tint = if ui.is_enabled() {
            Color32::WHITE
        } else {
            Color32::from_white_alpha(110)
        };
        ui.painter().image(texture.id(), square, uv, tint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn each_tile_has_artwork_and_a_transparent_gutter() {
        for theme in IconTheme::ALL {
            if theme == IconTheme::Classic {
                continue;
            }
            for dark in [false, true] {
                let atlas = theme.rasterize(dark).expect("bundled atlas");
                let side = atlas.width() / COLUMNS;
                let mut tiles = HashSet::new();
                for (i, icon) in ALL_ICONS.into_iter().enumerate() {
                    assert_eq!(i, icon as usize);
                    let mut tile = Vec::new();
                    for y in 0..side {
                        for x in 0..side {
                            let pixel = atlas[(i % COLUMNS * side + x, i / COLUMNS * side + y)];
                            if x == 0 || y == 0 || x + 1 == side || y + 1 == side {
                                assert_eq!(pixel.a(), 0, "{theme:?} {icon:?} at {x},{y}");
                            }
                            tile.push(pixel);
                        }
                    }
                    assert!(
                        tile.iter().filter(|p| p.a() > 120).count() > side,
                        "{theme:?} {icon:?}"
                    );
                    assert!(tiles.insert(tile), "{theme:?} duplicate {icon:?}");
                }
            }
        }
    }

    #[test]
    fn selection_is_local_and_reuses_textures_across_frames() {
        let ctx = egui::Context::default();
        for theme in IconTheme::ALL {
            theme.install(&ctx);
            assert_eq!(IconTheme::current(&ctx), theme);
            assert_eq!(
                IconTheme::current(&egui::Context::default()),
                IconTheme::Classic
            );
            if theme == IconTheme::Classic {
                continue;
            }
            let mut ids = Vec::new();
            for dark in [false, true] {
                ctx.set_visuals(if dark {
                    egui::Visuals::dark()
                } else {
                    egui::Visuals::light()
                });
                let texture = theme.texture(&ctx, dark).unwrap();
                ids.push(texture.id());
                for enabled in [true, false] {
                    let output = ctx.run(Default::default(), |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            ui.add_enabled_ui(enabled, |ui| {
                                for icon in ALL_ICONS {
                                    super::super::small(ui, icon);
                                }
                            });
                        });
                    });
                    assert_eq!(output.shapes.iter().filter(|s| matches!(&s.shape, egui::Shape::Mesh(mesh) if mesh.texture_id == texture.id())).count(), ALL_ICONS.len());
                    assert_eq!(theme.texture(&ctx, dark).unwrap().id(), texture.id());
                    if !enabled {
                        assert!(
                            output
                                .textures_delta
                                .set
                                .iter()
                                .all(|(id, _)| *id != texture.id())
                        );
                    }
                }
            }
            assert_ne!(ids[0], ids[1]);
        }
    }
}
