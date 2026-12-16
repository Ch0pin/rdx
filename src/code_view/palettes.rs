//! Native Syntect palettes: four MIT-licensed adaptations (see third_party/themes/README.md)
//! and ten original RDX light/dark palettes designed for WCAG AA (>= 4.5:1) readability.
use syntect::highlighting::{
    Color, FontStyle, StyleModifier, Theme, ThemeItem, ThemeSet, ThemeSettings,
};

fn rgb(value: u32) -> Color {
    Color {
        r: (value >> 16) as u8,
        g: (value >> 8) as u8,
        b: value as u8,
        a: 255,
    }
}

pub(super) fn extend(set: &mut ThemeSet) {
    // Background, foreground, comments, keyword, string, number, type, function, variable.
    for (name, colors) in [
        (
            "Atom One Light",
            [
                0xfafafa, 0x383a42, 0x6a6b70, 0xa626a4, 0x397f32, 0x986801, 0x986801, 0x3568d4,
                0xb43e44,
            ],
        ),
        (
            "Quiet Light",
            [
                0xf5f5f5, 0x333333, 0x707070, 0x4b69c6, 0x3d7b23, 0x9c5d27, 0x7a3e9d, 0xaa3731,
                0x7a3e9d,
            ],
        ),
        (
            "Paper Light",
            [
                0xffffff, 0x24292f, 0x57606a, 0x7c3aed, 0x116329, 0x953800, 0x0c6b63, 0x0969da,
                0xcf222e,
            ],
        ),
        (
            "Parchment",
            [
                0xf8f4e8, 0x2f2923, 0x675e53, 0x6f3b8c, 0x2c6b2f, 0x945200, 0x15616d, 0x2b50aa,
                0xa83226,
            ],
        ),
        (
            "Frost Light",
            [
                0xf2f6fa, 0x1f2d3d, 0x566577, 0x5b3ea6, 0x1e6b4f, 0x9a4b0f, 0x0e6b74, 0x1d56c2,
                0xb52b4c,
            ],
        ),
        (
            "Rose Dawn",
            [
                0xfaf4f2, 0x342c38, 0x6b5f6c, 0x7c328a, 0x2a6a4f, 0x9a4b10, 0x1e6073, 0x2b55a8,
                0xb03048,
            ],
        ),
        (
            "Meadow Light",
            [
                0xf4f7f2, 0x223026, 0x546458, 0x1e6b43, 0x6a5514, 0x9a4412, 0x1b606d, 0x2654a8,
                0xa93232,
            ],
        ),
        (
            "One Dark",
            [
                0x282c34, 0xabb2bf, 0x929aab, 0xc678dd, 0x98c379, 0xd19a66, 0xe5c07b, 0x61afef,
                0xe57780,
            ],
        ),
        (
            "Dracula",
            [
                0x282a36, 0xf8f8f2, 0x8797c8, 0xff79c6, 0xf1fa8c, 0xbd93f9, 0x8be9fd, 0x50fa7b,
                0xf8f8f2,
            ],
        ),
        (
            "Midnight",
            [
                0x161b26, 0xdbe4f3, 0x8494b2, 0xc099ff, 0x9ece6a, 0xff9e64, 0x7dcfff, 0x7aa2f7,
                0xf7768e,
            ],
        ),
        (
            "Obsidian",
            [
                0x111317, 0xe6edf3, 0x8b949e, 0xff7b72, 0x7ee787, 0x79c0ff, 0xf2cc60, 0xd2a8ff,
                0xffa657,
            ],
        ),
        (
            "Nordic Night",
            [
                0x242933, 0xe5e9f0, 0x92a0b8, 0x9aa8e8, 0xa3be8c, 0xd4a0c8, 0xebcb8b, 0x7fd1c9,
                0xeb848c,
            ],
        ),
        (
            "Espresso Dark",
            [
                0x24201c, 0xebdbb2, 0xa89984, 0xfb6f63, 0xb8bb26, 0xd3869b, 0xfabd2f, 0x8ec07c,
                0xfe8019,
            ],
        ),
        (
            "Forest Night",
            [
                0x1c2420, 0xdce6dd, 0x8ea193, 0xf2858e, 0xa7c080, 0xd699b6, 0xdbbc7f, 0x83c092,
                0x8cc2e0,
            ],
        ),
    ] {
        let mut theme = Theme {
            name: Some(name.into()),
            settings: ThemeSettings {
                background: Some(rgb(colors[0])),
                foreground: Some(rgb(colors[1])),
                ..Default::default()
            },
            ..Default::default()
        };
        for (scope, index) in [
            ("comment", 2),
            ("keyword, storage", 3),
            ("string", 4),
            ("constant.numeric, constant.language, constant.character", 5),
            (
                "entity.name.type, entity.name.class, support.type, support.class",
                6,
            ),
            ("entity.name.function, support.function", 7),
            ("variable, entity.other.attribute-name", 8),
            ("entity.name.tag", 3),
        ] {
            theme.scopes.push(ThemeItem {
                scope: scope.parse().expect("embedded theme scopes"),
                style: StyleModifier {
                    foreground: Some(rgb(colors[index])),
                    font_style: Some(if index == 2 {
                        FontStyle::ITALIC
                    } else {
                        FontStyle::empty()
                    }),
                    ..Default::default()
                },
            });
        }
        set.themes.insert(name.into(), theme);
    }
}
