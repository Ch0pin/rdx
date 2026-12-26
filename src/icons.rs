use eframe::egui::{self, Color32, Pos2, Rect, Sense, Shape, Stroke, Vec2};

mod pixel;
mod themes;
mod vector;
pub use themes::IconTheme;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Search,
    Open,
    Reload,
    Back,
    Forward,
    Pin,
    Bookmark,
    Settings,
    Classes,
    Package,
    Assets,
    Resources,
    Manifest,
    Libraries,
    Dex,
    Signature,
    Folder,
    File,
    Image,
    Code,
    Plugin,
    Copy,
    Tip,
    Memory,
    ThemeLight,
    ThemeDark,
}

const ALL_ICONS: [Icon; 26] = [
    Icon::Search,
    Icon::Open,
    Icon::Reload,
    Icon::Back,
    Icon::Forward,
    Icon::Pin,
    Icon::Bookmark,
    Icon::Settings,
    Icon::Classes,
    Icon::Package,
    Icon::Assets,
    Icon::Resources,
    Icon::Manifest,
    Icon::Libraries,
    Icon::Dex,
    Icon::Signature,
    Icon::Folder,
    Icon::File,
    Icon::Image,
    Icon::Code,
    Icon::Plugin,
    Icon::Copy,
    Icon::Tip,
    Icon::Memory,
    Icon::ThemeLight,
    Icon::ThemeDark,
];

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (f32::from(a) + (f32::from(b) - f32::from(a)) * t.clamp(0.0, 1.0)).round() as u8
}

fn mix_color(a: Color32, b: Color32, t: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(
        lerp_u8(a.r(), b.r(), t),
        lerp_u8(a.g(), b.g(), t),
        lerp_u8(a.b(), b.b(), t),
        lerp_u8(a.a(), b.a(), t),
    )
}

fn lighten(c: Color32, amount: f32) -> Color32 {
    mix_color(c, Color32::WHITE, amount)
}

fn darken(c: Color32, amount: f32) -> Color32 {
    mix_color(c, Color32::BLACK, amount)
}

fn with_alpha(c: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}

fn is_steel_toolbar(icon: Icon) -> bool {
    matches!(
        icon,
        Icon::Open
            | Icon::Reload
            | Icon::Back
            | Icon::Forward
            | Icon::Plugin
            | Icon::Search
            | Icon::Copy
            | Icon::Settings
            | Icon::File
    )
}

fn base_palette(icon: Icon, dark: bool) -> Color32 {
    if is_steel_toolbar(icon) {
        // Polished cool steel-slate (brighter metallic contrast, not flat mud gray).
        return if dark {
            Color32::from_rgb(162, 178, 198)
        } else {
            Color32::from_rgb(104, 120, 144)
        };
    }
    // Tasteful muted accents for project tree items & small status/tab badges.
    let rgb = match icon {
        Icon::Classes | Icon::Code => (91, 153, 220),
        Icon::Dex => (108, 188, 86),
        Icon::Assets | Icon::Image => (61, 173, 150),
        Icon::Resources | Icon::Folder | Icon::Package => (202, 158, 76),
        Icon::Manifest | Icon::Signature => (100, 168, 110),
        Icon::Libraries => (162, 130, 206),
        Icon::Pin => (210, 102, 102),
        Icon::Bookmark => (218, 156, 74),
        Icon::Tip => (232, 188, 72),
        Icon::Memory => (84, 168, 116),
        Icon::ThemeLight => (240, 192, 68),
        Icon::ThemeDark => (138, 166, 214),
        _ => (135, 150, 169),
    };
    let raw = Color32::from_rgb(rgb.0, rgb.1, rgb.2);
    if dark { raw } else { darken(raw, 0.14) }
}

pub fn paint(ui: &egui::Ui, rect: Rect, icon: Icon) {
    IconTheme::current(ui.ctx()).paint(ui, rect, icon);
}

/// A compact, font-independent 3D vector icon drawn in a shared 24-unit coordinate space
/// with extruded thickness, two-stage cast shadows, bevel lighting, and specular highlights.
fn paint_classic(ui: &egui::Ui, rect: Rect, icon: Icon) {
    let painter = ui.painter();
    let dark = ui.visuals().dark_mode;
    let enabled = ui.is_enabled();
    // Slight inset + upper-left bias reserves room for deeper bottom-right 3D extrusion & shadow.
    let scale = rect.width().min(rect.height()) / 25.5;
    let origin = rect.center() - Vec2::new(12.55, 12.75) * scale;
    let point = |x: f32, y: f32| origin + Vec2::new(x, y) * scale;

    // 3D depth vectors: solid extruded side wall -> crisp contact shadow -> soft ambient bloom.
    let extrude_off = Vec2::new(0.65, 1.15) * scale;
    let shadow_near = Vec2::new(1.35, 2.05) * scale;
    let shadow_far = Vec2::new(2.15, 3.05) * scale;

    let base_raw = base_palette(icon, dark);
    let tint = if enabled {
        base_raw
    } else {
        let muted = ui.visuals().weak_text_color();
        mix_color(muted, base_raw, 0.15).gamma_multiply(0.45)
    };

    let shadow_near_col = if enabled {
        Color32::from_black_alpha(if dark { 155 } else { 96 })
    } else {
        Color32::from_black_alpha(26)
    };
    let shadow_far_col = if enabled {
        Color32::from_black_alpha(if dark { 78 } else { 44 })
    } else {
        Color32::from_black_alpha(12)
    };
    let spec_color = if enabled {
        Color32::from_white_alpha(if dark { 168 } else { 195 })
    } else {
        Color32::from_white_alpha(30)
    };
    let rim_width = (1.1 * scale).max(0.85);
    let bold_width = (1.85 * scale).max(1.1);
    let rim_color = |c: Color32| darken(c, if dark { 0.50 } else { 0.42 });
    let extrude_color = |c: Color32| darken(c, if dark { 0.46 } else { 0.38 });

    let pts =
        |coords: &[(f32, f32)]| -> Vec<Pos2> { coords.iter().map(|&(x, y)| point(x, y)).collect() };
    let pts_off = |coords: &[(f32, f32)], off: Vec2| -> Vec<Pos2> {
        coords.iter().map(|&(x, y)| point(x, y) + off).collect()
    };

    // Two-stage soft cast drop shadow + optional solid 3D extruded underside wall.
    let poly_depth = |coords: &[(f32, f32)], wall_color: Option<Color32>| {
        painter.add(Shape::convex_polygon(
            pts_off(coords, shadow_far),
            shadow_far_col,
            Stroke::NONE,
        ));
        painter.add(Shape::convex_polygon(
            pts_off(coords, shadow_near),
            shadow_near_col,
            Stroke::NONE,
        ));
        if let Some(wall) = wall_color {
            painter.add(Shape::convex_polygon(
                pts_off(coords, extrude_off),
                wall,
                Stroke::NONE,
            ));
        }
    };

    let poly_fill = |coords: &[(f32, f32)], fill: Color32, stroke: Stroke| {
        painter.add(Shape::convex_polygon(pts(coords), fill, stroke));
    };

    // Chunky 3D extruded rounded block with dual cast shadow, visible thickness wall,
    // 3-step vertical sheen, bright upper bevel, and crisp darkened rim.
    let box_3d = |x: f32, y: f32, w: f32, h: f32, rounding: f32, color: Color32| {
        let r = Rect::from_min_size(point(x, y), Vec2::new(w, h) * scale);
        let rad = rounding * scale;
        painter.rect_filled(r.translate(shadow_far), rad + 0.6 * scale, shadow_far_col);
        painter.rect_filled(r.translate(shadow_near), rad, shadow_near_col);
        painter.rect_filled(r.translate(extrude_off), rad, extrude_color(color));
        painter.rect_filled(r, rad, darken(color, 0.24));
        let mid_rect =
            Rect::from_min_size(r.min, Vec2::new(r.width(), (r.height() * 0.72).max(1.0)));
        painter.rect_filled(mid_rect, rad, color);
        let top_rect =
            Rect::from_min_size(r.min, Vec2::new(r.width(), (r.height() * 0.42).max(1.0)));
        painter.rect_filled(top_rect, rad, lighten(color, 0.24));
        let hi_y = r.top() + (1.0 * scale).max(0.75);
        let inset = (rad * 0.55).max(1.0 * scale);
        if r.width() > inset * 2.0 + 1.0 {
            painter.line_segment(
                [
                    Pos2::new(r.left() + inset, hi_y),
                    Pos2::new(r.right() - inset, hi_y),
                ],
                Stroke::new((1.05 * scale).max(0.75), spec_color),
            );
        }
        if r.height() > inset * 2.0 + 2.0 {
            let hi_x = r.left() + (0.95 * scale).max(0.7);
            painter.line_segment(
                [
                    Pos2::new(hi_x, r.top() + inset),
                    Pos2::new(hi_x, r.bottom() - inset),
                ],
                Stroke::new((0.8 * scale).max(0.55), with_alpha(spec_color, 110)),
            );
        }
        painter.rect_stroke(
            r,
            rad,
            Stroke::new(rim_width, rim_color(color)),
            egui::StrokeKind::Inside,
        );
    };

    // Deeply shaded 3D sphere with dual cast shadow, terminator core & specular glint.
    let sphere_3d = |cx: f32, cy: f32, radius: f32, color: Color32| {
        let c = point(cx, cy);
        let r = radius * scale;
        painter.circle_filled(c + shadow_far * 0.85, r * 1.04, shadow_far_col);
        painter.circle_filled(c + shadow_near * 0.85, r, shadow_near_col);
        painter.circle_filled(c, r, darken(color, 0.30));
        painter.circle_filled(
            c - Vec2::new(r * 0.14, r * 0.16),
            r * 0.82,
            lighten(color, 0.06),
        );
        painter.circle_filled(
            c - Vec2::new(r * 0.24, r * 0.26),
            r * 0.52,
            lighten(color, 0.28),
        );
        painter.circle_filled(
            c - Vec2::new(r * 0.34, r * 0.36),
            (r * 0.24).max(0.8),
            spec_color,
        );
        painter.circle_stroke(c, r, Stroke::new(rim_width, rim_color(color)));
    };

    // Chunky 3D extruded stroke with dual drop shadow, dark underside thickness, lit body & top glint.
    let stroke_3d = |coords: &[(f32, f32)], width: f32, color: Color32| {
        let w = (width * scale).max(1.2);
        painter.add(Shape::line(
            pts_off(coords, shadow_far * 0.78),
            Stroke::new(w * 1.12, shadow_far_col),
        ));
        painter.add(Shape::line(
            pts_off(coords, shadow_near * 0.78),
            Stroke::new(w * 1.02, shadow_near_col),
        ));
        painter.add(Shape::line(
            pts_off(coords, extrude_off * 0.78),
            Stroke::new(w, extrude_color(color)),
        ));
        painter.add(Shape::line(
            pts(coords),
            Stroke::new(w, lighten(color, 0.08)),
        ));
        painter.add(Shape::line(
            pts_off(coords, Vec2::new(-0.3, -0.5) * scale),
            Stroke::new((w * 0.36).max(0.65), spec_color),
        ));
    };

    // 3D lifted paper sheet with deep cast shadow, page edge thickness, gradient & folded corner.
    let document_3d = |paper_tint: Color32, fold_tint: Color32| {
        let body = [
            (4.6, 2.2),
            (13.8, 2.2),
            (19.4, 7.8),
            (19.4, 21.0),
            (4.6, 21.0),
        ];
        poly_depth(&body, Some(darken(paper_tint, 0.34)));
        poly_fill(&body, darken(paper_tint, 0.14), Stroke::NONE);
        poly_fill(
            &[
                (4.6, 2.2),
                (13.8, 2.2),
                (19.4, 7.8),
                (19.4, 14.5),
                (4.6, 14.5),
            ],
            paper_tint,
            Stroke::NONE,
        );
        poly_fill(
            &[
                (4.6, 2.2),
                (13.8, 2.2),
                (18.2, 6.6),
                (18.2, 8.6),
                (4.6, 8.6),
            ],
            lighten(paper_tint, 0.16),
            Stroke::NONE,
        );
        poly_fill(
            &[(13.8, 7.8), (19.4, 7.8), (19.4, 11.0), (14.6, 9.8)],
            Color32::from_black_alpha(if dark { 115 } else { 72 }),
            Stroke::NONE,
        );
        let flap = [(13.8, 2.2), (19.4, 7.8), (13.8, 7.8)];
        poly_fill(
            &flap,
            lighten(fold_tint, 0.22),
            Stroke::new(rim_width * 0.85, rim_color(fold_tint)),
        );
        painter.add(Shape::closed_line(
            pts(&body),
            Stroke::new(rim_width, rim_color(fold_tint)),
        ));
        painter.line_segment(
            [point(5.8, 3.3), point(13.0, 3.3)],
            Stroke::new((0.95 * scale).max(0.65), spec_color),
        );
    };

    let paper_color = if enabled {
        if dark {
            Color32::from_rgb(218, 226, 238)
        } else {
            Color32::from_rgb(244, 247, 252)
        }
    } else {
        tint
    };

    match icon {
        Icon::Tip => {
            if enabled {
                painter.circle_filled(point(11.8, 8.8), 7.8 * scale, with_alpha(tint, 34));
            }
            sphere_3d(11.8, 8.8, 5.8, tint);
            let metal = if enabled {
                Color32::from_rgb(154, 168, 184)
            } else {
                tint
            };
            box_3d(8.4, 14.0, 6.8, 3.8, 1.1, metal);
            box_3d(9.4, 18.0, 4.8, 2.3, 1.0, darken(metal, 0.16));
            painter.line_segment(
                [point(9.2, 15.8), point(14.4, 15.8)],
                Stroke::new((0.95 * scale).max(0.7), rim_color(metal)),
            );
        }
        Icon::Memory => {
            let pin_col = if enabled {
                Color32::from_rgb(218, 178, 76)
            } else {
                tint
            };
            for x in [4.8, 8.4, 12.0, 15.6, 18.2] {
                let pin_r = Rect::from_min_size(point(x - 0.8, 15.6), Vec2::new(1.7, 3.9) * scale);
                painter.rect_filled(
                    pin_r.translate(shadow_near * 0.7),
                    0.5 * scale,
                    shadow_near_col,
                );
                painter.rect_filled(pin_r, 0.5 * scale, pin_col);
                painter.rect_stroke(
                    pin_r,
                    0.5 * scale,
                    Stroke::new(0.75 * scale, rim_color(pin_col)),
                    egui::StrokeKind::Inside,
                );
            }
            box_3d(2.0, 5.4, 19.6, 10.6, 2.0, tint);
            let chip = if enabled {
                Color32::from_rgb(56, 66, 80)
            } else {
                darken(tint, 0.24)
            };
            box_3d(4.6, 7.8, 5.4, 5.6, 1.0, chip);
            box_3d(13.6, 7.8, 5.4, 5.6, 1.0, chip);
        }
        Icon::Open => {
            // Brushed metallic slate-gray 3D open folder.
            let back = [
                (2.2, 18.6),
                (2.2, 4.8),
                (9.0, 4.8),
                (11.0, 7.2),
                (19.8, 7.2),
                (19.8, 18.6),
            ];
            poly_depth(&back, Some(extrude_color(tint)));
            poly_fill(
                &back,
                darken(tint, 0.24),
                Stroke::new(rim_width, rim_color(tint)),
            );
            box_3d(5.2, 8.0, 12.6, 6.4, 1.0, paper_color);
            let flap = [(2.2, 18.8), (5.2, 11.0), (21.6, 11.0), (18.6, 18.8)];
            poly_depth(&flap, Some(extrude_color(tint)));
            poly_fill(&flap, darken(tint, 0.14), Stroke::NONE);
            poly_fill(
                &[(3.7, 14.9), (5.2, 11.0), (21.6, 11.0), (20.1, 14.9)],
                lighten(tint, 0.24),
                Stroke::NONE,
            );
            painter.line_segment(
                [point(5.9, 11.9), point(20.4, 11.9)],
                Stroke::new((1.05 * scale).max(0.75), spec_color),
            );
            painter.add(Shape::closed_line(
                pts(&flap),
                Stroke::new(rim_width, rim_color(tint)),
            ));
        }
        Icon::Folder => {
            let back = [
                (2.2, 18.6),
                (2.2, 4.8),
                (9.2, 4.8),
                (11.2, 7.2),
                (20.2, 7.2),
                (20.2, 18.6),
            ];
            poly_depth(&back, Some(extrude_color(tint)));
            poly_fill(
                &back,
                darken(tint, 0.26),
                Stroke::new(rim_width, rim_color(tint)),
            );
            box_3d(2.2, 8.4, 18.8, 10.6, 2.0, tint);
        }
        Icon::Reload => {
            let arc: Vec<Pos2> = (0..=26)
                .map(|i| {
                    let angle = 0.55 + i as f32 / 26.0 * 4.85;
                    point(11.8 + angle.cos() * 7.1, 11.8 + angle.sin() * 7.1)
                })
                .collect();
            let arc_far: Vec<Pos2> = arc.iter().map(|&p| p + shadow_far * 0.72).collect();
            let arc_near: Vec<Pos2> = arc.iter().map(|&p| p + shadow_near * 0.72).collect();
            let arc_ext: Vec<Pos2> = arc.iter().map(|&p| p + extrude_off * 0.72).collect();
            let arc_hi: Vec<Pos2> = arc
                .iter()
                .map(|&p| p - Vec2::new(0.3, 0.55) * scale)
                .collect();
            painter.add(Shape::line(
                arc_far,
                Stroke::new((3.4 * scale).max(1.9), shadow_far_col),
            ));
            painter.add(Shape::line(
                arc_near,
                Stroke::new((3.0 * scale).max(1.7), shadow_near_col),
            ));
            painter.add(Shape::line(
                arc_ext,
                Stroke::new((3.0 * scale).max(1.7), extrude_color(tint)),
            ));
            painter.add(Shape::line(
                arc.clone(),
                Stroke::new((3.0 * scale).max(1.7), rim_color(tint)),
            ));
            painter.add(Shape::line(
                arc,
                Stroke::new((2.0 * scale).max(1.1), lighten(tint, 0.18)),
            ));
            painter.add(Shape::line(
                arc_hi,
                Stroke::new((0.8 * scale).max(0.55), spec_color),
            ));
            let head = [(14.2, 2.4), (20.2, 7.4), (13.4, 8.6)];
            poly_depth(&head, Some(extrude_color(tint)));
            poly_fill(
                &head,
                lighten(tint, 0.22),
                Stroke::new(rim_width, rim_color(tint)),
            );
        }
        Icon::Back => {
            let head = [(2.4, 11.8), (11.0, 4.4), (11.0, 19.2)];
            let shaft = [(10.0, 9.0), (20.8, 9.0), (20.8, 14.6), (10.0, 14.6)];
            poly_depth(&head, Some(extrude_color(tint)));
            poly_depth(&shaft, Some(extrude_color(tint)));
            poly_fill(&shaft, darken(tint, 0.20), Stroke::NONE);
            poly_fill(
                &[(10.0, 9.0), (20.8, 9.0), (20.8, 11.8), (10.0, 11.8)],
                lighten(tint, 0.24),
                Stroke::NONE,
            );
            poly_fill(&head, darken(tint, 0.18), Stroke::NONE);
            poly_fill(
                &[(2.4, 11.8), (11.0, 4.4), (11.0, 11.8)],
                lighten(tint, 0.28),
                Stroke::NONE,
            );
            let outline = [
                (2.4, 11.8),
                (11.0, 4.4),
                (11.0, 9.0),
                (20.8, 9.0),
                (20.8, 14.6),
                (11.0, 14.6),
                (11.0, 19.2),
            ];
            painter.add(Shape::closed_line(
                pts(&outline),
                Stroke::new(rim_width, rim_color(tint)),
            ));
            painter.line_segment(
                [point(11.2, 9.9), point(19.8, 9.9)],
                Stroke::new((0.95 * scale).max(0.65), spec_color),
            );
        }
        Icon::Forward => {
            let head = [(21.0, 11.8), (12.4, 4.4), (12.4, 19.2)];
            let shaft = [(2.6, 9.0), (13.4, 9.0), (13.4, 14.6), (2.6, 14.6)];
            poly_depth(&head, Some(extrude_color(tint)));
            poly_depth(&shaft, Some(extrude_color(tint)));
            poly_fill(&shaft, darken(tint, 0.20), Stroke::NONE);
            poly_fill(
                &[(2.6, 9.0), (13.4, 9.0), (13.4, 11.8), (2.6, 11.8)],
                lighten(tint, 0.24),
                Stroke::NONE,
            );
            poly_fill(&head, darken(tint, 0.18), Stroke::NONE);
            poly_fill(
                &[(21.0, 11.8), (12.4, 4.4), (12.4, 11.8)],
                lighten(tint, 0.28),
                Stroke::NONE,
            );
            let outline = [
                (21.0, 11.8),
                (12.4, 4.4),
                (12.4, 9.0),
                (2.6, 9.0),
                (2.6, 14.6),
                (12.4, 14.6),
                (12.4, 19.2),
            ];
            painter.add(Shape::closed_line(
                pts(&outline),
                Stroke::new(rim_width, rim_color(tint)),
            ));
            painter.line_segment(
                [point(3.6, 9.9), point(12.2, 9.9)],
                Stroke::new((0.95 * scale).max(0.65), spec_color),
            );
        }
        Icon::Pin => {
            let steel = if enabled {
                Color32::from_rgb(164, 178, 196)
            } else {
                tint
            };
            stroke_3d(&[(11.8, 14.8), (11.8, 21.6)], 2.0, steel);
            let collar = [(5.0, 15.0), (8.6, 11.0), (15.0, 11.0), (18.6, 15.0)];
            poly_depth(&collar, Some(extrude_color(tint)));
            poly_fill(
                &collar,
                darken(tint, 0.14),
                Stroke::new(rim_width, rim_color(tint)),
            );
            poly_fill(
                &[(5.6, 14.8), (8.8, 11.2), (11.8, 11.2), (11.3, 14.8)],
                lighten(tint, 0.24),
                Stroke::NONE,
            );
            box_3d(8.0, 4.0, 7.6, 7.2, 1.0, tint);
            box_3d(6.6, 2.2, 10.4, 3.0, 1.4, lighten(tint, 0.14));
        }
        Icon::Bookmark => {
            let left_half = [(5.6, 2.4), (11.8, 2.4), (11.8, 15.8), (5.6, 21.0)];
            let right_half = [(11.8, 2.4), (18.0, 2.4), (18.0, 21.0), (11.8, 15.8)];
            poly_depth(&left_half, Some(extrude_color(tint)));
            poly_depth(&right_half, Some(extrude_color(tint)));
            poly_fill(&left_half, lighten(tint, 0.20), Stroke::NONE);
            poly_fill(&right_half, darken(tint, 0.20), Stroke::NONE);
            painter.line_segment(
                [point(7.0, 3.6), point(16.6, 3.6)],
                Stroke::new((1.05 * scale).max(0.75), spec_color),
            );
            let outline = [
                (5.6, 2.4),
                (18.0, 2.4),
                (18.0, 21.0),
                (11.8, 15.8),
                (5.6, 21.0),
            ];
            painter.add(Shape::closed_line(
                pts(&outline),
                Stroke::new(rim_width, rim_color(tint)),
            ));
        }
        Icon::Settings => {
            let track_color = darken(tint, 0.36);
            let track_hi = lighten(tint, 0.22);
            for (y, x, shade) in [
                (5.6, 8.0, lighten(tint, 0.14)),
                (11.8, 15.8, tint),
                (18.0, 10.0, lighten(tint, 0.08)),
            ] {
                let bar = Rect::from_min_size(point(2.2, y - 1.05), Vec2::new(19.0, 2.1) * scale);
                painter.rect_filled(
                    bar.translate(Vec2::new(0.0, 0.7) * scale),
                    1.0 * scale,
                    with_alpha(track_hi, 90),
                );
                painter.rect_filled(bar, 1.0 * scale, track_color);
                sphere_3d(x, y, 2.75, shade);
            }
        }
        Icon::Classes => {
            box_3d(7.0, 5.4, 13.8, 15.2, 2.2, darken(tint, 0.24));
            box_3d(2.6, 2.2, 14.2, 15.4, 2.2, tint);
            let c_pts = [
                (12.2, 6.6),
                (8.2, 6.6),
                (6.4, 9.8),
                (8.2, 13.0),
                (12.2, 13.0),
            ];
            painter.add(Shape::line(
                pts_off(&c_pts, Vec2::new(0.7, 1.1) * scale),
                Stroke::new(bold_width, shadow_near_col),
            ));
            painter.add(Shape::line(
                pts(&c_pts),
                Stroke::new(
                    bold_width,
                    if enabled {
                        Color32::WHITE
                    } else {
                        lighten(tint, 0.35)
                    },
                ),
            ));
        }
        Icon::Package => {
            let full = [
                (11.8, 2.2),
                (21.0, 7.4),
                (21.0, 16.8),
                (11.8, 21.8),
                (2.6, 16.8),
                (2.6, 7.4),
            ];
            poly_depth(&full, None);
            let top_face = [(11.8, 2.2), (21.0, 7.4), (11.8, 12.4), (2.6, 7.4)];
            let left_face = [(2.6, 7.4), (11.8, 12.4), (11.8, 21.8), (2.6, 16.8)];
            let right_face = [(11.8, 12.4), (21.0, 7.4), (21.0, 16.8), (11.8, 21.8)];
            poly_fill(&top_face, lighten(tint, 0.36), Stroke::NONE);
            poly_fill(&left_face, tint, Stroke::NONE);
            poly_fill(&right_face, darken(tint, 0.34), Stroke::NONE);
            let tape = [(6.9, 4.9), (9.1, 3.7), (18.2, 8.9), (16.0, 10.1)];
            poly_fill(
                &tape,
                lighten(tint, 0.54),
                Stroke::new(rim_width * 0.65, rim_color(tint)),
            );
            painter.line_segment(
                [point(3.4, 7.6), point(11.8, 12.2)],
                Stroke::new((1.0 * scale).max(0.7), spec_color),
            );
            painter.line_segment(
                [point(11.8, 12.2), point(20.2, 7.6)],
                Stroke::new((1.0 * scale).max(0.7), spec_color),
            );
            painter.line_segment(
                [point(11.8, 12.4), point(11.8, 21.4)],
                Stroke::new(rim_width, rim_color(tint)),
            );
            painter.add(Shape::closed_line(
                pts(&full),
                Stroke::new(rim_width, rim_color(tint)),
            ));
        }
        Icon::Assets => {
            // Cohesive tonal teal 3D shapes (clean, not rainbow).
            box_3d(2.2, 2.2, 7.8, 7.8, 1.8, lighten(tint, 0.12));
            sphere_3d(17.2, 6.2, 4.1, tint);
            let tri = [(6.2, 13.0), (10.2, 20.8), (2.2, 20.8)];
            poly_depth(&tri, Some(extrude_color(tint)));
            poly_fill(
                &[(6.2, 13.0), (6.2, 20.8), (2.2, 20.8)],
                lighten(tint, 0.22),
                Stroke::NONE,
            );
            poly_fill(
                &[(6.2, 13.0), (10.2, 20.8), (6.2, 20.8)],
                darken(tint, 0.24),
                Stroke::NONE,
            );
            painter.add(Shape::closed_line(
                pts(&tri),
                Stroke::new(rim_width, rim_color(tint)),
            ));
            box_3d(13.2, 13.2, 7.8, 7.8, 1.8, darken(tint, 0.10));
        }
        Icon::Resources => {
            // Cohesive warm bronze/gold 3D tiles and bars.
            let row_shades = [lighten(tint, 0.12), tint, darken(tint, 0.10)];
            for (idx, y) in [3.0, 9.2, 15.4].into_iter().enumerate() {
                box_3d(2.2, y, 5.4, 5.2, 1.3, row_shades[idx]);
                box_3d(9.8, y + 0.5, 11.2, 2.0, 0.9, lighten(tint, 0.08));
                box_3d(9.8, y + 3.2, 8.0, 1.6, 0.8, darken(tint, 0.14));
            }
        }
        Icon::Manifest => {
            document_3d(paper_color, tint);
            let emblem = if enabled { darken(tint, 0.16) } else { tint };
            let w = (1.6 * scale).max(1.0);
            let left_b = [(9.0, 11.4), (7.0, 13.8), (9.0, 16.2)];
            let right_b = [(14.8, 11.4), (16.8, 13.8), (14.8, 16.2)];
            let slash = [(12.9, 10.8), (10.9, 16.8)];
            for seg in [left_b.as_slice(), right_b.as_slice(), slash.as_slice()] {
                painter.add(Shape::line(
                    pts_off(seg, Vec2::new(0.45, 0.7) * scale),
                    Stroke::new(w, Color32::from_black_alpha(if dark { 75 } else { 42 })),
                ));
                painter.add(Shape::line(pts(seg), Stroke::new(w, emblem)));
            }
        }
        Icon::Libraries => {
            // Cohesive tonal violet 3D books.
            let books = [
                (2.2, 15.4, lighten(tint, 0.12)),
                (8.6, 18.6, tint),
                (15.0, 13.4, darken(tint, 0.12)),
            ];
            for (x, h, col) in books {
                let y = 21.0 - h;
                box_3d(x, y, 5.6, h, 1.3, col);
                painter.line_segment(
                    [point(x + 1.1, y + 3.2), point(x + 4.5, y + 3.2)],
                    Stroke::new((1.15 * scale).max(0.8), spec_color),
                );
                painter.line_segment(
                    [point(x + 1.1, 17.8), point(x + 4.5, 17.8)],
                    Stroke::new((1.15 * scale).max(0.8), spec_color),
                );
            }
        }
        Icon::Dex => {
            stroke_3d(&[(8.2, 5.2), (6.3, 2.2)], 1.65, tint);
            stroke_3d(&[(15.4, 5.2), (17.3, 2.2)], 1.65, tint);
            let dome = [
                point(5.4, 10.0),
                point(5.4, 2.0),
                point(18.2, 2.0),
                point(18.2, 10.0),
            ];
            let shift_dome =
                |off: Vec2| [dome[0] + off, dome[1] + off, dome[2] + off, dome[3] + off];
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                shift_dome(shadow_far * 0.72),
                true,
                shadow_far_col,
                Stroke::NONE,
            ));
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                shift_dome(shadow_near * 0.72),
                true,
                shadow_near_col,
                Stroke::NONE,
            ));
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                shift_dome(extrude_off * 0.72),
                true,
                extrude_color(tint),
                Stroke::NONE,
            ));
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                dome,
                true,
                tint,
                Stroke::new(rim_width * 0.9, rim_color(tint)),
            ));
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                [
                    point(7.2, 7.4),
                    point(8.0, 4.1),
                    point(12.0, 3.7),
                    point(14.0, 4.7),
                ],
                false,
                Color32::TRANSPARENT,
                Stroke::new((1.25 * scale).max(0.85), spec_color),
            ));
            box_3d(5.6, 10.8, 12.4, 7.2, 1.5, tint);
            box_3d(2.0, 10.8, 2.8, 7.2, 1.3, tint);
            box_3d(18.8, 10.8, 2.8, 7.2, 1.3, tint);
            box_3d(7.6, 17.2, 3.0, 4.3, 1.3, darken(tint, 0.10));
            box_3d(13.0, 17.2, 3.0, 4.3, 1.3, darken(tint, 0.10));
            let eye = if enabled {
                Color32::WHITE
            } else {
                ui.visuals().panel_fill
            };
            for x in [9.0, 14.6] {
                painter.circle_filled(point(x + 0.25, 7.65), 1.0 * scale, shadow_near_col);
                painter.circle_filled(point(x, 7.4), 0.95 * scale, eye);
            }
        }
        Icon::Signature => {
            let full = [
                (11.8, 2.2),
                (20.0, 5.4),
                (19.0, 14.0),
                (15.8, 18.2),
                (11.8, 21.4),
                (7.8, 18.2),
                (4.6, 14.0),
                (3.6, 5.4),
            ];
            let left_facet = [
                (11.8, 2.2),
                (11.8, 21.4),
                (7.8, 18.2),
                (4.6, 14.0),
                (3.6, 5.4),
            ];
            let right_facet = [
                (11.8, 2.2),
                (20.0, 5.4),
                (19.0, 14.0),
                (15.8, 18.2),
                (11.8, 21.4),
            ];
            poly_depth(&full, Some(extrude_color(tint)));
            poly_fill(&left_facet, lighten(tint, 0.22), Stroke::NONE);
            poly_fill(&right_facet, darken(tint, 0.24), Stroke::NONE);
            painter.line_segment(
                [point(4.6, 6.0), point(11.4, 3.3)],
                Stroke::new((1.05 * scale).max(0.75), spec_color),
            );
            painter.add(Shape::closed_line(
                pts(&full),
                Stroke::new(rim_width, rim_color(tint)),
            ));
            let check = [(7.8, 12.0), (10.8, 15.2), (16.2, 9.0)];
            painter.add(Shape::line(
                pts_off(&check, Vec2::new(0.7, 1.1) * scale),
                Stroke::new(bold_width, shadow_near_col),
            ));
            painter.add(Shape::line(
                pts(&check),
                Stroke::new(
                    bold_width,
                    if enabled {
                        Color32::WHITE
                    } else {
                        lighten(tint, 0.35)
                    },
                ),
            ));
        }
        Icon::File => {
            document_3d(paper_color, tint);
            let line_col = darken(tint, 0.16);
            for (y, x2) in [(11.4, 16.2), (14.6, 16.2), (17.8, 13.4)] {
                painter.line_segment(
                    [point(7.6, y + 0.55), point(x2, y + 0.55)],
                    Stroke::new((1.2 * scale).max(0.8), Color32::from_white_alpha(95)),
                );
                painter.line_segment(
                    [point(7.6, y), point(x2, y)],
                    Stroke::new((1.35 * scale).max(0.9), line_col),
                );
            }
        }
        Icon::Image => {
            let frame_col = darken(tint, 0.08);
            box_3d(2.0, 3.2, 19.2, 16.8, 2.2, frame_col);
            let sky_r = Rect::from_min_size(point(3.8, 5.0), Vec2::new(15.6, 13.2) * scale);
            painter.rect_filled(sky_r, 1.0 * scale, lighten(tint, 0.42));
            painter.line_segment(
                [
                    Pos2::new(sky_r.left(), sky_r.top() + 0.7 * scale),
                    Pos2::new(sky_r.right(), sky_r.top() + 0.7 * scale),
                ],
                Stroke::new((1.1 * scale).max(0.7), Color32::from_black_alpha(65)),
            );
            sphere_3d(8.0, 8.6, 2.1, lighten(tint, 0.55));
            poly_fill(
                &[(9.8, 18.2), (15.2, 10.2), (19.4, 18.2)],
                darken(tint, 0.26),
                Stroke::NONE,
            );
            poly_fill(
                &[(3.8, 18.2), (9.0, 11.8), (14.0, 18.2)],
                tint,
                Stroke::NONE,
            );
            painter.rect_stroke(
                sky_r,
                1.0 * scale,
                Stroke::new(rim_width * 0.75, rim_color(frame_col)),
                egui::StrokeKind::Inside,
            );
        }
        Icon::Code => {
            stroke_3d(&[(8.0, 5.8), (2.2, 11.8), (8.0, 17.8)], 2.5, tint);
            stroke_3d(&[(15.6, 5.8), (21.4, 11.8), (15.6, 17.8)], 2.5, tint);
            stroke_3d(&[(14.0, 4.0), (9.6, 19.6)], 2.2, lighten(tint, 0.16));
        }
        Icon::Search => {
            // Brushed metallic magnifying glass with subtle sky-tinted glass lens.
            stroke_3d(&[(14.2, 14.2), (20.8, 20.8)], 3.3, darken(tint, 0.08));
            let c = point(9.8, 9.8);
            let r = 6.5 * scale;
            painter.circle_filled(c + shadow_far * 0.82, r * 1.04, shadow_far_col);
            painter.circle_filled(c + shadow_near * 0.82, r, shadow_near_col);
            painter.circle_stroke(
                c + extrude_off * 0.75,
                r,
                Stroke::new((2.3 * scale).max(1.4), extrude_color(tint)),
            );
            let glass = if enabled {
                Color32::from_rgba_unmultiplied(128, 188, 240, 118)
            } else {
                with_alpha(lighten(tint, 0.40), 40)
            };
            painter.circle_filled(c, r, glass);
            painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                [
                    point(5.9, 9.4),
                    point(6.1, 6.0),
                    point(9.4, 5.2),
                    point(11.4, 6.0),
                ],
                false,
                Color32::TRANSPARENT,
                Stroke::new((1.55 * scale).max(0.95), spec_color),
            ));
            painter.circle_stroke(c, r, Stroke::new((2.2 * scale).max(1.35), rim_color(tint)));
            painter.circle_stroke(
                c,
                r - 0.55 * scale,
                Stroke::new((1.05 * scale).max(0.75), lighten(tint, 0.30)),
            );
        }
        Icon::Plugin => {
            // Polished metallic 3D plug with subtle steel-violet grip accent.
            let prong = lighten(tint, 0.30);
            box_3d(7.4, 2.2, 2.5, 5.8, 0.9, prong);
            box_3d(13.6, 2.2, 2.5, 5.8, 0.9, prong);
            stroke_3d(
                &[(11.8, 16.6), (11.8, 20.6), (17.2, 20.6)],
                2.2,
                darken(tint, 0.14),
            );
            box_3d(5.0, 7.2, 13.6, 9.6, 2.4, tint);
            let grip = if enabled {
                Color32::from_rgb(168, 148, 212)
            } else {
                spec_color
            };
            painter.line_segment(
                [point(7.8, 12.2), point(15.8, 12.2)],
                Stroke::new((1.5 * scale).max(1.0), grip),
            );
        }
        Icon::Copy => {
            // Rear cool steel sheet + crisp bright paper front sheet.
            box_3d(2.6, 2.2, 12.4, 14.0, 1.8, tint);
            box_3d(8.0, 6.8, 12.6, 14.2, 1.8, paper_color);
            let line_col = rim_color(tint);
            for y in [11.2, 14.2, 17.2] {
                painter.line_segment(
                    [point(10.6, y), point(17.8, y)],
                    Stroke::new((1.15 * scale).max(0.8), with_alpha(line_col, 175)),
                );
            }
        }
        Icon::ThemeLight => {
            // 3D sun with 8 beveled rays and warm glossy core.
            let center = (11.8_f32, 11.8_f32);
            for idx in 0..8 {
                let angle = idx as f32 * std::f32::consts::FRAC_PI_4;
                let (s, c) = angle.sin_cos();
                let r1 = 6.9;
                let r2 = 9.8;
                stroke_3d(
                    &[
                        (center.0 + c * r1, center.1 + s * r1),
                        (center.0 + c * r2, center.1 + s * r2),
                    ],
                    1.8,
                    tint,
                );
            }
            sphere_3d(center.0, center.1, 4.9, tint);
        }
        Icon::ThemeDark => {
            // Raw egui meshes are not anti-aliased and offset shadow copies fork at the horns,
            // so the crescent is rasterized from an exact signed-distance field instead.
            paint_moon_sdf(ui, rect, tint, dark, enabled);
        }
    }
}

/// Anti-aliased 3D crescent moon rasterized from a signed-distance field and cached as a
/// texture per (pixel size, tint, theme, enabled) so it costs nothing after the first frame.
fn paint_moon_sdf(ui: &egui::Ui, rect: Rect, tint: Color32, dark: bool, enabled: bool) {
    let ctx = ui.ctx();
    let side = rect.width().min(rect.height());
    let n = ((side * ctx.pixels_per_point()).round() as usize).clamp(8, 256);
    let key = egui::Id::new(("rdx_moon_icon", n, tint.to_array(), dark, enabled));
    let texture = ctx
        .data(|d| d.get_temp::<egui::TextureHandle>(key))
        .unwrap_or_else(|| {
            let image = rasterize_moon(n, tint, dark, enabled);
            let handle = ctx.load_texture("rdx_moon_icon", image, egui::TextureOptions::LINEAR);
            ctx.data_mut(|d| d.insert_temp(key, handle.clone()));
            handle
        });
    let square = Rect::from_center_size(rect.center(), Vec2::splat(side));
    ui.painter().image(
        texture.id(),
        square,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::WHITE,
    );
}

fn rasterize_moon(n: usize, tint: Color32, dark: bool, enabled: bool) -> egui::ColorImage {
    // Same 25.5-unit design space as the vector icons.
    let (o1x, o1y, r1) = (12.2_f32, 12.2_f32, 7.3_f32);
    let (o2x, o2y, r2) = (16.0_f32, 9.6_f32, 5.7_f32);
    let sdf = |x: f32, y: f32| {
        let outer = (x - o1x).hypot(y - o1y) - r1;
        let bite = r2 - (x - o2x).hypot(y - o2y);
        outer.max(bite)
    };
    let px_world = 25.5 / n as f32;
    let coverage = |d: f32| (0.5 - d / px_world).clamp(0.0, 1.0);
    let shadow_alpha = if !enabled {
        0.08
    } else if dark {
        0.45
    } else {
        0.24
    };
    let rim = darken(tint, if dark { 0.42 } else { 0.34 });
    let mut pixels = Vec::with_capacity(n * n);
    for py in 0..n {
        for px in 0..n {
            let x = (px as f32 + 0.5) * px_world - 0.2;
            let y = (py as f32 + 0.5) * px_world;
            // Soft drop shadow toward the bottom-right.
            let sd_shadow = sdf(x - 0.85, y - 1.35);
            let mut a = ((1.6 - sd_shadow) / 2.6).clamp(0.0, 1.0) * shadow_alpha;
            let mut rgb = [0.0_f32; 3];
            // Body: directional top-left light + darker rim near the silhouette.
            let d = sdf(x, y);
            let body_a = coverage(d);
            if body_a > 0.0 {
                let t = (((x - 5.2) * 0.55 + (y - 5.2) * 0.85) / 13.5).clamp(0.0, 1.0);
                let mut col = if t < 0.45 {
                    lighten(tint, (0.45 - t) * 0.72)
                } else {
                    darken(tint, (t - 0.45) * 0.48)
                };
                if d > -0.65 {
                    col = mix_color(col, rim, ((d + 0.65) / 0.65).clamp(0.0, 1.0) * 0.7);
                }
                let src = [col.r() as f32, col.g() as f32, col.b() as f32];
                let out_a = body_a + a * (1.0 - body_a);
                for c in 0..3 {
                    rgb[c] = if out_a > 0.0 {
                        src[c] * body_a / out_a
                    } else {
                        0.0
                    };
                }
                a = out_a;
            }
            pixels.push(Color32::from_rgba_unmultiplied(
                rgb[0].round() as u8,
                rgb[1].round() as u8,
                rgb[2].round() as u8,
                (a * 255.0).round() as u8,
            ));
        }
    }
    egui::ColorImage {
        size: [n, n],
        pixels,
    }
}

pub fn small(ui: &mut egui::Ui, icon: Icon) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
    paint(ui, rect, icon);
}

pub fn button(ui: &mut egui::Ui, icon: Icon, tooltip: &str, enabled: bool) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| {
        let (rect, response) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
        response
            .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, tooltip));
        let visuals = ui.style().interact(&response);
        let dark = ui.visuals().dark_mode;
        let pressed = response.is_pointer_button_down_on();
        if response.hovered() || response.has_focus() || pressed {
            if !pressed {
                ui.painter().rect_filled(
                    rect.translate(Vec2::new(0.0, 1.2)),
                    5.0,
                    Color32::from_black_alpha(if dark { 85 } else { 42 }),
                );
            }
            let fill = if pressed {
                darken(visuals.weak_bg_fill, 0.14)
            } else {
                visuals.weak_bg_fill
            };
            ui.painter().rect_filled(rect, 5.0, fill);
            let border = if response.has_focus() {
                visuals.bg_stroke
            } else {
                Stroke::new(1.0_f32, ui.visuals().widgets.noninteractive.bg_stroke.color)
            };
            ui.painter()
                .rect_stroke(rect, 5.0, border, egui::StrokeKind::Inside);
        }
        let icon_center = if pressed {
            response.rect.center() + Vec2::new(0.0, 0.9)
        } else {
            response.rect.center()
        };
        paint(
            ui,
            Rect::from_center_size(icon_center, Vec2::splat(20.0)),
            icon,
        );
        response.on_hover_text(tooltip)
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_3d_icons_paint_in_dark_light_and_disabled_modes() {
        for dark in [true, false] {
            for enabled in [true, false] {
                let ctx = egui::Context::default();
                ctx.set_visuals(if dark {
                    egui::Visuals::dark()
                } else {
                    egui::Visuals::light()
                });
                let output = ctx.run(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.add_enabled_ui(enabled, |ui| {
                            for icon in ALL_ICONS {
                                small(ui, icon);
                                let _ = button(ui, icon, "test", enabled);
                            }
                        });
                    });
                });
                assert!(
                    !output.shapes.is_empty(),
                    "expected painted icon shapes for dark={dark}, enabled={enabled}"
                );
            }
        }
    }

    #[test]
    fn all_3d_icons_stay_within_bounds_without_tessellation_spikes() {
        let icon_rect = Rect::from_min_size(Pos2::new(40.0, 40.0), Vec2::splat(20.0));
        let allowed = icon_rect.expand(4.0);
        for icon in ALL_ICONS {
            let ctx = egui::Context::default();
            let output = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    paint(ui, icon_rect, icon);
                });
            });
            let primitives = ctx.tessellate(output.shapes, 2.0);
            for clipped in primitives {
                if let egui::epaint::Primitive::Mesh(mesh) = clipped.primitive {
                    // Skip full-panel background rect.
                    let bounds = mesh.calc_bounds();
                    if bounds.width() > 200.0 && bounds.height() > 200.0 {
                        continue;
                    }
                    for v in &mesh.vertices {
                        assert!(
                            allowed.contains(v.pos),
                            "icon {icon:?} produced out-of-bounds vertex {:?} outside {:?}",
                            v.pos,
                            allowed
                        );
                    }
                }
            }
        }
    }
}
