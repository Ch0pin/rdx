//! Bundled editor fonts. Each named family retains egui's Unicode fallbacks.
use eframe::egui::{self, FontData, FontDefinitions, FontFamily, FontId};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CodeFont {
    #[default]
    Default,
    JetBrainsMono,
    FiraCode,
    SourceCodePro,
    IbmPlexMono,
    CascadiaMono,
    Hack,
    IntelOneMono,
    GeistMono,
    RobotoMono,
    Inconsolata,
    VictorMono,
    SpaceMono,
    DmMono,
}

impl CodeFont {
    pub const ALL: [Self; 14] = [
        Self::Default,
        Self::JetBrainsMono,
        Self::FiraCode,
        Self::SourceCodePro,
        Self::IbmPlexMono,
        Self::CascadiaMono,
        Self::Hack,
        Self::IntelOneMono,
        Self::GeistMono,
        Self::RobotoMono,
        Self::Inconsolata,
        Self::VictorMono,
        Self::SpaceMono,
        Self::DmMono,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Default monospace",
            Self::JetBrainsMono => "JetBrains Mono",
            Self::FiraCode => "Fira Code",
            Self::SourceCodePro => "Source Code Pro",
            Self::IbmPlexMono => "IBM Plex Mono",
            Self::CascadiaMono => "Cascadia Mono",
            Self::Hack => "Hack",
            Self::IntelOneMono => "Intel One Mono",
            Self::GeistMono => "Geist Mono",
            Self::RobotoMono => "Roboto Mono",
            Self::Inconsolata => "Inconsolata",
            Self::VictorMono => "Victor Mono",
            Self::SpaceMono => "Space Mono",
            Self::DmMono => "DM Mono",
        }
    }

    pub fn preference_key(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::JetBrainsMono => "jetbrains-mono",
            Self::FiraCode => "fira-code",
            Self::SourceCodePro => "source-code-pro",
            Self::IbmPlexMono => "ibm-plex-mono",
            Self::CascadiaMono => "cascadia-mono",
            Self::Hack => "hack",
            Self::IntelOneMono => "intel-one-mono",
            Self::GeistMono => "geist-mono",
            Self::RobotoMono => "roboto-mono",
            Self::Inconsolata => "inconsolata",
            Self::VictorMono => "victor-mono",
            Self::SpaceMono => "space-mono",
            Self::DmMono => "dm-mono",
        }
    }

    pub fn from_preference(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|font| font.preference_key() == value)
    }

    pub fn font_id(self, size: f32) -> FontId {
        FontId::new(size, self.family())
    }

    fn family(self) -> FontFamily {
        match self {
            Self::Default => FontFamily::Monospace,
            _ => FontFamily::Name(format!("rdx-code-{}", self.preference_key()).into()),
        }
    }
}

fn definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let fallback = fonts.families[&FontFamily::Monospace].clone();
    let bundled: [(CodeFont, &'static [u8]); 13] = [
        (
            CodeFont::JetBrainsMono,
            include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf"),
        ),
        (
            CodeFont::FiraCode,
            include_bytes!("../assets/fonts/FiraCode-Regular.ttf"),
        ),
        (
            CodeFont::SourceCodePro,
            include_bytes!("../assets/fonts/SourceCodePro-Regular.ttf"),
        ),
        (
            CodeFont::IbmPlexMono,
            include_bytes!("../assets/fonts/IBMPlexMono-Regular.ttf"),
        ),
        (
            CodeFont::CascadiaMono,
            include_bytes!("../assets/fonts/CascadiaMono-Regular.ttf"),
        ),
        (
            CodeFont::Hack,
            include_bytes!("../assets/fonts/Hack-Regular.ttf"),
        ),
        (
            CodeFont::IntelOneMono,
            include_bytes!("../assets/fonts/IntelOneMono-Regular.ttf"),
        ),
        (
            CodeFont::GeistMono,
            include_bytes!("../assets/fonts/GeistMono-Regular.ttf"),
        ),
        (
            CodeFont::RobotoMono,
            include_bytes!("../assets/fonts/RobotoMono-Regular.ttf"),
        ),
        (
            CodeFont::Inconsolata,
            include_bytes!("../assets/fonts/Inconsolata-Regular.ttf"),
        ),
        (
            CodeFont::VictorMono,
            include_bytes!("../assets/fonts/VictorMono-Regular.ttf"),
        ),
        (
            CodeFont::SpaceMono,
            include_bytes!("../assets/fonts/SpaceMono-Regular.ttf"),
        ),
        (
            CodeFont::DmMono,
            include_bytes!("../assets/fonts/DMMono-Regular.ttf"),
        ),
    ];
    for (font, bytes) in bundled {
        let name = font.preference_key().to_owned();
        fonts
            .font_data
            .insert(name.clone(), FontData::from_static(bytes).into());
        let mut members = vec![name];
        members.extend(fallback.iter().cloned());
        fonts.families.insert(font.family(), members);
    }
    fonts
}

/// Install once during application creation, before the first frame is rendered.
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(definitions());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_round_trip_and_unknown_values_are_rejected() {
        let mut seen_prefs = std::collections::HashSet::new();
        let mut seen_labels = std::collections::HashSet::new();
        for font in CodeFont::ALL {
            assert!(seen_prefs.insert(font.preference_key()));
            assert!(seen_labels.insert(font.label()));
            assert_eq!(CodeFont::from_preference(font.preference_key()), Some(font));
        }
        assert_eq!(CodeFont::ALL.len(), 14);
        assert_eq!(CodeFont::from_preference("missing-font"), None);
        assert_eq!(CodeFont::default(), CodeFont::Default);
    }

    #[test]
    fn custom_families_retain_default_unicode_fallbacks() {
        let fonts = definitions();
        let fallback = &fonts.families[&FontFamily::Monospace];
        for font in CodeFont::ALL.into_iter().skip(1) {
            let members = &fonts.families[&font.family()];
            assert_eq!(members[0], font.preference_key());
            assert_eq!(&members[1..], fallback.as_slice());
        }
    }

    #[test]
    fn bundled_fonts_parse_and_layout_monospace_source() {
        let ctx = egui::Context::default();
        install(&ctx);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            ctx.fonts(|fonts| {
                for font in CodeFont::ALL {
                    let id = font.font_id(16.0);
                    assert!(fonts.has_glyphs(&id, "public int café_λ = 42;"));
                    assert!(
                        (fonts.glyph_width(&id, 'i') - fonts.glyph_width(&id, 'W')).abs() < 0.01
                    );
                    let galley = fonts.layout_no_wrap(
                        "public int café_λ = 42;".into(),
                        id,
                        egui::Color32::WHITE,
                    );
                    assert!(galley.size().x > 0.0 && galley.size().y > 0.0);
                    assert_eq!(galley.rows.len(), 1);
                }
            });
        });
    }
}
