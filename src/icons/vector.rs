//! Original 24-unit drawings. Outline uses the contours and details in a
//! single ink. Duotone also paints the interior and a contrasting detail.
use super::{ALL_ICONS, Icon};
use eframe::egui;
use resvg::{tiny_skia, usvg};
use std::fmt::Write;

enum Tone {
    Blue,
    Violet,
    Gold,
    Jade,
    Coral,
    Cyan,
}

impl Tone {
    // Primary, detail and wash. Use opaque fills so a selected tree row
    // doesn't change the apparent color of the icon.
    fn colors(&self, dark: bool) -> (&'static str, &'static str, &'static str) {
        use Tone::*;
        match (self, dark) {
            (Blue, false) => ("#2453ba", "#117eac", "#c5e1ff"),
            (Blue, true) => ("#91baff", "#6ae0ff", "#243f72"),
            (Violet, false) => ("#6841bf", "#b12c8d", "#e4d8ff"),
            (Violet, true) => ("#c7abff", "#f898ce", "#473071"),
            (Gold, false) => ("#a1520d", "#c66900", "#ffda83"),
            (Gold, true) => ("#ffce70", "#ff9d59", "#70441c"),
            (Jade, false) => ("#08715c", "#12835f", "#9debcf"),
            (Jade, true) => ("#58e0ba", "#aff395", "#125443"),
            (Coral, false) => ("#b62d50", "#cc452f", "#ffcbcb"),
            (Coral, true) => ("#ff90a7", "#ffb08d", "#702a41"),
            (Cyan, false) => ("#006a8a", "#3255c8", "#a9e8f5"),
            (Cyan, true) => ("#66def5", "#9dafff", "#124b66"),
        }
    }
}

// (color, filled area, main contour, detail). Separate strokes preserve
// open shapes like the folder tab, the stacked sheets and the plug pins.
fn paths(icon: Icon) -> (Tone, &'static str, &'static str, &'static str) {
    use Tone::*;
    match icon {
        Icon::Search => (
            Blue,
            "M17 10a7 7 0 1 1-14 0a7 7 0 1 1 14 0",
            "M17 10a7 7 0 1 1-14 0a7 7 0 1 1 14 0",
            "M15.2 15.2 21 21",
        ),
        Icon::Open => (
            Gold,
            "M2 19V6Q2 4 4 4H9L12 7H18Q20 7 20 9V10H6L3 19Z",
            "M3 19.5Q2 19 2 17V6Q2 4 4 4H9L12 7H18Q20 7 20 9V10",
            "M3 19.5 6 10H22L19 19.5Z",
        ),
        Icon::Reload => (Jade, "", "M20 9A8.3 8.3 0 1 0 20 15", "M20 3.5V9H14.5"),
        Icon::Back => (Blue, "", "M21 12H3", "M11 4 3 12 11 20"),
        Icon::Forward => (Blue, "", "M3 12H21", "M13 4 21 12 13 20"),
        Icon::Pin => (
            Coral,
            "M4 13 8 11 13 6 12 3 14 2 22 10 21 12 18 11 13 16 11 20Z",
            "M4 13 8 11 13 6 12 3 14 2 22 10 21 12 18 11 13 16 11 20Z",
            "M7.5 16.5 2.5 21.5",
        ),
        Icon::Bookmark => (
            Coral,
            "M5 21V5Q5 3 7 3H17Q19 3 19 5V21L12 16Z",
            "M5 21V5Q5 3 7 3H17Q19 3 19 5V21L12 16Z",
            "M9 8H15",
        ),
        Icon::Settings => (
            Violet,
            "M12 7a3 3 0 1 1-6 0a3 3 0 1 1 6 0M18 17a3 3 0 1 1-6 0a3 3 0 1 1 6 0",
            "M2 7H6M12 7H22M2 17H12M18 17H22",
            "M12 7a3 3 0 1 1-6 0a3 3 0 1 1 6 0M18 17a3 3 0 1 1-6 0a3 3 0 1 1 6 0",
        ),
        Icon::Classes => (
            Blue,
            "M12 2 21 7V17L12 22 3 17V7Z",
            "M12 2 21 7V17L12 22 3 17V7Z",
            "M15 9A4 4 0 1 0 15 15",
        ),
        Icon::Package => (
            Gold,
            "M12 2 21 7 12 12 3 7ZM3 7 12 12V22L3 17Z",
            "M12 2 21 7V17L12 22 3 17V7ZM3 7 12 12 21 7M12 12V22",
            "M7.5 4.5 16.5 9.5V13",
        ),
        Icon::Assets => (
            Jade,
            "M12 2 17.5 10H6.5ZM10 17a4 4 0 1 1-8 0a4 4 0 1 1 8 0",
            "M12 2 17.5 10H6.5ZM21 13H14V20.5H21Z",
            "M10 17a4 4 0 1 1-8 0a4 4 0 1 1 8 0",
        ),
        Icon::Resources => (
            Violet,
            "M2 8 12 3 22 8 12 13Z",
            "M2 8 12 3 22 8 12 13ZM2 16 12 21 22 16",
            "M2 12 12 17 22 12",
        ),
        Icon::Manifest => (
            Jade,
            "M5 2.5H15L20 7.5V21.5H5Z",
            "M5 2.5H15L20 7.5V21.5H5ZM14 3V8H20",
            "M9 14 11.5 16.5 16 11.5",
        ),
        Icon::Libraries => (
            Violet,
            "M3 4H8V20H3ZM13 5 17 4 21 19 17 20Z",
            "M3 4H8V20H3ZM11 4V20",
            "M13 5 17 4 21 19 17 20ZM16 15 20 14",
        ),
        Icon::Dex => (
            Jade,
            "M3 6H21V18H3Z",
            "M3 6H21V18H3ZM8 3V6M12 3V6M16 3V6M8 18V21M12 18V21M16 18V21",
            "M8 10 10 12 8 14M13 14H16",
        ),
        Icon::Signature => (
            Cyan,
            "M12 2 20.5 5V11Q20.5 18 12 22Q3.5 18 3.5 11V5Z",
            "M12 2 20.5 5V11Q20.5 18 12 22Q3.5 18 3.5 11V5Z",
            "M8 11.5 11 14.5 16 9.5",
        ),
        Icon::Folder => (
            Gold,
            "M2 9H22V18Q22 20 20 20H4Q2 20 2 18Z",
            "M2 18V6Q2 4 4 4H9L12 7H20Q22 7 22 9V18Q22 20 20 20H4Q2 20 2 18Z",
            "M2 10H22",
        ),
        Icon::File => (
            Blue,
            "M14 2H5V21.5H19.5V8Z",
            "M14 2H5V21.5H19.5V8ZM14 2V8H19.5",
            "M9 12H15M9 16H13",
        ),
        Icon::Image => (
            Cyan,
            "M3 18 9 12 13 16 17 11 21 16V20H3Z",
            "M5 4H19Q21 4 21 6V18Q21 20 19 20H5Q3 20 3 18V6Q3 4 5 4Z",
            "M3 18 9 12 13 16 17 11 21 16M11 8.5a1 1 0 1 1-2 0a1 1 0 1 1 2 0",
        ),
        Icon::Code => (Blue, "", "M7 6 2 12 7 18M17 6 22 12 17 18", "M14 3 10 21"),
        Icon::Plugin => (
            Violet,
            "M5 8H19V11A7 7 0 0 1 5 11Z",
            "M5 8H19V11A7 7 0 0 1 5 11ZM12 18V22",
            "M8 8V3M16 8V3M10 12H14",
        ),
        Icon::Copy => (Cyan, "M8 8H21V21H8Z", "M8 8H21V21H8Z", "M4 16H3V3H16V4"),
        Icon::Tip => (
            Gold,
            "M9 17V15Q5 12 5 9A7 7 0 1 1 19 9Q19 12 15 15V17Z",
            "M9 17V15Q5 12 5 9A7 7 0 1 1 19 9Q19 12 15 15V17ZM10 21H14",
            "M10 10 12 12 14 10M12 12V16",
        ),
        Icon::Memory => (
            Jade,
            "M2 5H22V17H2Z",
            "M2 5H22V17H2ZM5 17V20M10 17V20M14 17V20M19 17V20",
            "M7 9V13M12 9V13M17 9V13",
        ),
        Icon::ThemeLight => (
            Gold,
            "M17 12a5 5 0 1 1-10 0a5 5 0 1 1 10 0",
            "M17 12a5 5 0 1 1-10 0a5 5 0 1 1 10 0",
            "M12 2V4M12 20V22M2 12H4M20 12H22M5 5 6.5 6.5M17.5 17.5 19 19M5 19 6.5 17.5M17.5 6.5 19 5",
        ),
        Icon::ThemeDark => (
            Violet,
            "M11 3A9 9 0 1 0 21 13A8 8 0 0 1 11 3Z",
            "M11 3A9 9 0 1 0 21 13A8 8 0 0 1 11 3Z",
            "M17 3V7M15 5H19",
        ),
    }
}

pub(super) fn atlas(
    columns: usize,
    rows: usize,
    duotone: bool,
    dark: bool,
) -> Option<egui::ColorImage> {
    let (width, height) = (columns * 24, rows * 24);
    let mut svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" fill="none">"#
    );
    let ink = if dark { "#d8e2f1" } else { "#39485e" };
    for (i, icon) in ALL_ICONS.into_iter().enumerate() {
        let (tone, fill, contour, detail) = paths(icon);
        let (primary, secondary, wash) = tone.colors(dark);
        let (x, y) = (24 * (i % columns), 24 * (i / columns));
        write!(svg, r#"<g transform="translate({x} {y})">"#).ok()?;
        if duotone && !fill.is_empty() {
            write!(svg, r#"<path fill="{wash}" d="{fill}"/>"#).ok()?;
        }
        for (d, color) in [(contour, primary), (detail, secondary)] {
            let stroke = if duotone { color } else { ink };
            write!(svg, r#"<path stroke="{stroke}" d="{d}"/>"#).ok()?;
        }
        svg.push_str("</g>");
    }
    svg.push_str("</svg>");
    let tree = usvg::Tree::from_str(&svg, &usvg::Options::default()).ok()?;
    let mut map = tiny_skia::Pixmap::new(2 * width as u32, 2 * height as u32)?;
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(2., 2.),
        &mut map.as_mut(),
    );
    Some(egui::ColorImage::from_rgba_premultiplied(
        [width * 2, height * 2],
        map.data(),
    ))
}
