//! Each named sprite is a 14 × 14 grid with a one-pixel transparent gutter.
use super::{ALL_ICONS, Icon, darken, lighten};
use eframe::egui::{Color32, ColorImage};

const SHEET: &str = include_str!("../../assets/icons/pixel.txt");
pub(super) const SIDE: usize = 16;

fn accent(icon: Icon) -> Color32 {
    use Icon::*;
    match icon {
        Open | Folder | Package | Tip | ThemeLight => Color32::from_rgb(255, 184, 47),
        Plugin | Resources | Libraries | ThemeDark => Color32::from_rgb(163, 128, 255),
        Reload | Manifest | Signature | Memory | Dex => Color32::from_rgb(51, 191, 131),
        Pin | Bookmark => Color32::from_rgb(251, 94, 110),
        Classes | Back | Forward | File | Copy => Color32::from_rgb(61, 138, 244),
        Search | Image | Code | Assets | Settings => Color32::from_rgb(38, 189, 215),
    }
}

pub(super) fn atlas(columns: usize, rows: usize, dark: bool) -> ColorImage {
    let mut image = ColorImage::new([columns * SIDE, rows * SIDE], Color32::TRANSPARENT);
    let ink = Color32::from_rgb(31, 40, 67);
    let edge = if dark {
        Color32::from_rgb(189, 204, 229)
    } else {
        ink
    };
    let grid = SIDE - 2;
    for (line, strip) in SHEET.lines().filter(|s| !s.is_empty()).enumerate() {
        let row = line / (grid + 1);
        let y = line % (grid + 1);
        if y == 0 {
            continue;
        } // Column labels.
        for (col, glyph) in strip.split_ascii_whitespace().enumerate() {
            let base = accent(ALL_ICONS[row * columns + col]);
            let shine = lighten(base, 0.53);
            let shade = darken(base, 0.32);
            for (x, pixel) in glyph.bytes().enumerate() {
                image[(col * SIDE + x + 1, row * SIDE + y)] = match pixel {
                    b'X' => edge,
                    b'x' => ink,
                    b'o' => base,
                    b'+' => shine,
                    b'-' => shade,
                    b'w' => Color32::WHITE,
                    b'g' => Color32::from_rgb(255, 187, 52),
                    _ => Color32::TRANSPARENT,
                };
            }
        }
    }
    image
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sprite_names_sizes_and_palette_match_the_icon_table() {
        let mut lines = SHEET.lines().filter(|s| !s.is_empty());
        for group in ALL_ICONS.chunks(super::super::themes::COLUMNS) {
            assert!(
                lines
                    .next()
                    .unwrap()
                    .split_ascii_whitespace()
                    .eq(group.iter().map(|icon| format!("{icon:?}")))
            );
            for _ in 0..SIDE - 2 {
                let row = lines.next().unwrap();
                assert_eq!(row.split_ascii_whitespace().count(), group.len());
                for glyph in row.split_ascii_whitespace() {
                    assert_eq!(glyph.len(), SIDE - 2);
                    assert!(glyph.bytes().all(|c| b".Xxo+-wg".contains(&c)));
                }
            }
        }
        assert!(lines.next().is_none());
    }
}
