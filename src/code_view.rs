//! Bounded, selectable source previews. Original source is never normalized or edited.
use crate::code_fonts::CodeFont;
use rdx::engine::CodeLink;
use rdx::native_java::class_display::ClassNames;
mod large;
mod link_tooltip;
mod metadata_fold;
mod palettes;
use metadata_fold::MetadataFolds;
use std::{
    ops::Range,
    sync::{Arc, OnceLock},
};

use eframe::egui::{self, Color32, FontId, TextFormat, text::LayoutJob};
use syntect::{
    easy::HighlightLines, highlighting::ThemeSet, parsing::SyntaxSet, util::LinesWithEndings,
};

fn scroll_drag_selection(ui: &egui::Ui, output: &egui::text_edit::TextEditOutput) {
    // TextEdit updates the selection while dragging, but its cursor-following
    // scroll requests only cover keyboard edits. Drive the surrounding viewport
    // while the pointer is held at an edge, including frames with no mouse motion.
    if !output.response.dragged_by(egui::PointerButton::Primary) {
        return;
    }
    let Some(pointer) = ui.ctx().pointer_interact_pos() else {
        return;
    };
    let visible = output.text_clip_rect.intersect(ui.clip_rect());
    if !visible.is_positive() {
        return;
    }
    let edge = 24.0_f32.min(visible.height() / 4.0);
    let distance = if pointer.y < visible.top() + edge {
        pointer.y - (visible.top() + edge)
    } else if pointer.y > visible.bottom() - edge {
        pointer.y - (visible.bottom() - edge)
    } else {
        return;
    };
    let can_scroll = if distance < 0.0 {
        output.galley_pos.y < visible.top() - 0.5
    } else {
        output.galley_pos.y + output.galley.size().y > visible.bottom() + 0.5
    };
    if can_scroll {
        let dt = ui.input(|input| input.stable_dt).clamp(0.0, 0.05);
        let delta = -(distance / edge).clamp(-4.0, 4.0) * 360.0 * dt;
        ui.scroll_with_delta_animation(
            egui::vec2(0.0, delta),
            egui::style::ScrollAnimation::none(),
        );
        ui.ctx().request_repaint();
    }
}

fn exported_component_tint(theme: CodeTheme) -> Color32 {
    if theme.is_light() {
        Color32::from_rgba_unmultiplied(130, 65, 195, 45)
    } else {
        Color32::from_rgba_unmultiplied(190, 145, 255, 65)
    }
}

fn jump_accent(theme: CodeTheme) -> Color32 {
    if theme.is_light() {
        Color32::from_rgb(38, 91, 161)
    } else {
        Color32::from_rgb(125, 185, 245)
    }
}
fn jump_gutter_tint(theme: CodeTheme) -> Color32 {
    if theme.is_light() {
        Color32::from_rgba_unmultiplied(220, 70, 70, 40)
    } else {
        Color32::from_rgba_unmultiplied(255, 135, 135, 55)
    }
}
fn jump_tint(theme: CodeTheme) -> Color32 {
    let c = jump_accent(theme);
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 48)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CodeTheme {
    #[default]
    Ocean,
    Eighties,
    SolarizedDark,
    SolarizedLight,
    AtomOneLight,
    QuietLight,
    PaperLight,
    Parchment,
    FrostLight,
    RoseDawn,
    MeadowLight,
    OneDark,
    Dracula,
    Midnight,
    Obsidian,
    NordicNight,
    EspressoDark,
    ForestNight,
}
impl CodeTheme {
    pub const ALL: [Self; 18] = [
        Self::Ocean,
        Self::Eighties,
        Self::SolarizedDark,
        Self::SolarizedLight,
        Self::AtomOneLight,
        Self::QuietLight,
        Self::PaperLight,
        Self::Parchment,
        Self::FrostLight,
        Self::RoseDawn,
        Self::MeadowLight,
        Self::OneDark,
        Self::Dracula,
        Self::Midnight,
        Self::Obsidian,
        Self::NordicNight,
        Self::EspressoDark,
        Self::ForestNight,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Ocean => "Ocean dark",
            Self::Eighties => "Eighties dark",
            Self::SolarizedDark => "Solarized dark",
            Self::SolarizedLight => "Solarized light",
            Self::AtomOneLight => "Atom One Light",
            Self::QuietLight => "Quiet Light",
            Self::PaperLight => "Paper Light",
            Self::Parchment => "Parchment",
            Self::FrostLight => "Frost Light",
            Self::RoseDawn => "Rose Dawn",
            Self::MeadowLight => "Meadow Light",
            Self::OneDark => "One Dark",
            Self::Dracula => "Dracula",
            Self::Midnight => "Midnight",
            Self::Obsidian => "Obsidian",
            Self::NordicNight => "Nordic Night",
            Self::EspressoDark => "Espresso Dark",
            Self::ForestNight => "Forest Night",
        }
    }
    pub fn is_light(self) -> bool {
        matches!(
            self,
            Self::SolarizedLight
                | Self::AtomOneLight
                | Self::QuietLight
                | Self::PaperLight
                | Self::Parchment
                | Self::FrostLight
                | Self::RoseDawn
                | Self::MeadowLight
        )
    }
    pub fn preference_key(self) -> &'static str {
        match self {
            Self::Ocean => "ocean",
            Self::Eighties => "eighties",
            Self::SolarizedDark => "solarized_dark",
            Self::SolarizedLight => "solarized_light",
            Self::AtomOneLight => "atom-one-light",
            Self::QuietLight => "quiet-light",
            Self::PaperLight => "paper-light",
            Self::Parchment => "parchment",
            Self::FrostLight => "frost-light",
            Self::RoseDawn => "rose-dawn",
            Self::MeadowLight => "meadow-light",
            Self::OneDark => "one-dark",
            Self::Dracula => "dracula",
            Self::Midnight => "midnight",
            Self::Obsidian => "obsidian",
            Self::NordicNight => "nordic-night",
            Self::EspressoDark => "espresso-dark",
            Self::ForestNight => "forest-night",
        }
    }
    pub fn from_preference(key: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|theme| theme.preference_key() == key)
    }
    fn key(self) -> &'static str {
        match self {
            Self::Ocean => "base16-ocean.dark",
            Self::Eighties => "base16-eighties.dark",
            Self::SolarizedDark => "Solarized (dark)",
            Self::SolarizedLight => "Solarized (light)",
            Self::AtomOneLight => "Atom One Light",
            Self::QuietLight => "Quiet Light",
            Self::PaperLight => "Paper Light",
            Self::Parchment => "Parchment",
            Self::FrostLight => "Frost Light",
            Self::RoseDawn => "Rose Dawn",
            Self::MeadowLight => "Meadow Light",
            Self::OneDark => "One Dark",
            Self::Dracula => "Dracula",
            Self::Midnight => "Midnight",
            Self::Obsidian => "Obsidian",
            Self::NordicNight => "Nordic Night",
            Self::EspressoDark => "Espresso Dark",
            Self::ForestNight => "Forest Night",
        }
    }
}
fn syntax_set() -> &'static SyntaxSet {
    static SET: OnceLock<SyntaxSet> = OnceLock::new();
    SET.get_or_init(SyntaxSet::load_defaults_newlines)
}
fn themes() -> &'static ThemeSet {
    static SET: OnceLock<ThemeSet> = OnceLock::new();
    SET.get_or_init(|| {
        let mut set = ThemeSet::load_defaults();
        palettes::extend(&mut set);
        set
    })
}
fn color(c: syntect::highlighting::Color) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r, c.g, c.b, c.a)
}

/// Syntax-colored, bounded one-line search preview with an exact UTF-8 match range.
pub fn search_preview(text: &str, syntax: &str, matched: Range<usize>, dark: bool) -> LayoutJob {
    let set = syntax_set();
    let theme = if dark {
        CodeTheme::Ocean
    } else {
        CodeTheme::SolarizedLight
    };
    let palette = &themes().themes[theme.key()];
    let syntax = set
        .find_syntax_by_extension(syntax)
        .unwrap_or_else(|| set.find_syntax_plain_text());
    let mut highlighter = HighlightLines::new(syntax, palette);
    let parts = highlighter.highlight_line(text, set).unwrap_or_default();
    let mut job = LayoutJob::default();
    let mut offset = 0;
    for (style, part) in parts {
        let end = offset + part.len();
        let mut cuts = vec![offset, end];
        for point in [matched.start, matched.end] {
            if point > offset && point < end && text.is_char_boundary(point) {
                cuts.push(point);
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        for pair in cuts.windows(2) {
            let selected = pair[0] >= matched.start && pair[0] < matched.end;
            job.append(
                &text[pair[0]..pair[1]],
                0.0,
                TextFormat {
                    font_id: FontId::monospace(13.0),
                    color: if selected {
                        Color32::BLACK
                    } else {
                        color(style.foreground)
                    },
                    background: if selected {
                        Color32::from_rgb(255, 210, 65)
                    } else {
                        Color32::TRANSPARENT
                    },
                    ..Default::default()
                },
            );
        }
        offset = end;
    }
    job
}

fn galley_bytes(galley: &egui::Galley) -> usize {
    galley.job.text.capacity()
        + galley.job.sections.capacity() * std::mem::size_of::<egui::text::LayoutSection>()
        + galley.rows.capacity() * std::mem::size_of::<egui::epaint::text::Row>()
        + galley
            .rows
            .iter()
            .map(|row| {
                row.glyphs.capacity() * std::mem::size_of::<egui::epaint::text::Glyph>()
                    + row.visuals.mesh.vertices.capacity()
                        * std::mem::size_of::<egui::epaint::Vertex>()
                    + row.visuals.mesh.indices.capacity() * std::mem::size_of::<u32>()
            })
            .sum::<usize>()
}

struct Cache {
    theme: CodeTheme,
    size: f32,
    pixels_per_point: f32,
    // Glyph meshes refer to coordinates in this specific atlas. A replacement
    // atlas invalidates them even when font size and display scale are unchanged.
    font_atlas: std::sync::Weak<egui::epaint::mutex::Mutex<egui::epaint::TextureAtlas>>,
    galley: Arc<egui::Galley>,
    retained_bytes: usize,
    wrap_width: f32,
}

#[derive(Default)]
struct FileFind {
    open: bool,
    focus: bool,
    query: String,
    case_sensitive: bool,
    pattern: Option<regex::Regex>,
    total: usize,
    current: Option<(usize, Range<usize>)>, // byte offsets; converted only for display/navigation
}

pub struct CodeDocument {
    pub(crate) bytecode: crate::bytecode_view::State,
    link_tooltip: link_tooltip::LinkTooltip,
    selection_key: Option<(usize, usize, Option<Range<usize>>)>,
    selection_occurrences: Vec<Range<usize>>,
    clicked_word: Option<(usize, Range<usize>)>,
    find: FileFind,
    word_wrap: bool,
    code_font: CodeFont,
    // The editor and folds use visible names. Links, history, bytecode, hashes
    // and exports always address the engine's immutable Java source.
    source: rdx::source_text::SourceText,
    canonical: Option<rdx::source_text::SourceText>,
    names: ClassNames,
    metadata_fold: Option<MetadataFolds>,
    syntax: String,
    preview_end: usize,
    preview_start: usize,
    line_start: usize,
    links: Arc<Vec<CodeLink>>,
    exported_components: Vec<Range<usize>>,
    jump: Option<usize>,
    navigation_position: usize,
    last_navigation_cursor: Option<usize>,
    /// Rendered document body, below the find bar.
    document_body_rect: Option<egui::Rect>,
    highlight: Option<Range<usize>>,
    original_search_match: Option<Range<usize>>,
    export_requested: bool,
    usages_requested: Option<usize>,
    subclasses_requested: Option<usize>,
    implementations_requested: Option<usize>,
    call_graph_requested: Option<usize>,
    method_xrefs_requested: Option<(usize, bool)>,
    usages_enabled: bool,
    menu_link: Option<CodeLink>,
    menu_selection: Option<Range<usize>>,
    #[cfg(test)]
    menu_items: Vec<(String, egui::Rect, bool)>,
    #[cfg(test)]
    last_galley_pos: Option<egui::Pos2>,
    #[cfg(test)]
    last_editor_id: Option<egui::Id>,
    #[cfg(test)]
    last_editor_visible_rect: Option<egui::Rect>,
    cache: Option<Cache>,
    large: Option<Box<large::View>>,
}
impl CodeDocument {
    pub fn new(text: String, syntax: &str) -> Self {
        Self::from_shared(Arc::new(text), Arc::new(Vec::new()), syntax)
    }
    pub fn from_shared(text: Arc<String>, links: Arc<Vec<CodeLink>>, syntax: &str) -> Self {
        Self::from_backing(rdx::source_text::SourceText::new(text), links, syntax)
    }
    pub fn from_search(document: Arc<crate::search::SearchDocument>) -> Self {
        let links = Arc::new(document.links.clone());
        let syntax = document.syntax.clone();
        Self::from_backing(
            rdx::source_text::SourceText::Owner(document),
            links,
            &syntax,
        )
    }
    fn from_backing(
        text: rdx::source_text::SourceText,
        links: Arc<Vec<CodeLink>>,
        syntax: &str,
    ) -> Self {
        let end = text.len();
        let metadata_fold = MetadataFolds::detect(&text, syntax);
        let mut document = Self {
            bytecode: Default::default(),
            link_tooltip: link_tooltip::LinkTooltip::default(),
            selection_key: None,
            selection_occurrences: Vec::new(),
            clicked_word: None,
            find: FileFind::default(),
            word_wrap: false,
            code_font: CodeFont::default(),
            source: text,
            canonical: None,
            names: ClassNames::default(),
            metadata_fold,
            syntax: syntax.to_owned(),
            preview_end: end,
            preview_start: 0,
            line_start: 1,
            links: Arc::new(Vec::new()),
            exported_components: Vec::new(),
            jump: None,
            navigation_position: 0,
            last_navigation_cursor: None,
            document_body_rect: None,
            highlight: None,
            original_search_match: None,
            export_requested: false,
            usages_requested: None,
            subclasses_requested: None,
            implementations_requested: None,
            call_graph_requested: None,
            method_xrefs_requested: None,
            usages_enabled: true,
            menu_link: None,
            menu_selection: None,
            #[cfg(test)]
            menu_items: Vec::new(),
            #[cfg(test)]
            last_galley_pos: None,
            #[cfg(test)]
            last_editor_id: None,
            #[cfg(test)]
            last_editor_visible_rect: None,
            cache: None,
            large: None,
        };
        document.set_shared_links(links);
        document
    }
    pub fn show_class_tabs(
        &mut self,
        ui: &mut egui::Ui,
        project: &rdx::project_snapshot::ProjectSnapshot,
        name: &str,
        hash: &str,
    ) {
        if let Some(position) = self.bytecode.tabs(
            ui,
            crate::bytecode_view::Input {
                project,
                name,
                hash,
                source: self.canonical.as_deref().unwrap_or(&self.source),
                links: &self.links,
                position: self.names.original(self.navigation_position),
            },
        ) {
            let _ = self.jump_to(position);
        }
    }

    pub fn show_bytecode(
        &mut self,
        ui: &mut egui::Ui,
        class: &rdx::native_dex::DexClass,
        font: FontId,
    ) -> bool {
        match self.bytecode.show(ui, class, font) {
            crate::bytecode_view::Action::Java(position) => {
                if let Some(position) = position {
                    let _ = self.jump_to(position);
                }
                false
            }
            crate::bytecode_view::Action::Bytecode => true,
        }
    }

    pub fn open_find(&mut self) {
        if self.bytecode.open_find() {
            return;
        }
        self.find.open = true;
        self.find.focus = true;
        if self.find.current.is_some() {
            self.reveal_find();
        }
    }

    fn update_selection_occurrences(&mut self, selected: Option<Range<usize>>, preview: &str) {
        let key = (self.preview_start, self.preview_end, selected);
        if self.selection_key.as_ref() == Some(&key) {
            return;
        }
        self.selection_occurrences = key
            .2
            .clone()
            .and_then(|range| crate::word_occurrences::selected_word(preview, range))
            .map_or_else(Vec::new, |word| {
                crate::word_occurrences::occurrences(preview, &word)
            });
        self.selection_key = Some(key);
    }

    pub fn set_code_font(&mut self, font: CodeFont) {
        if self.code_font != font {
            self.code_font = font;
            self.cache = None;
            self.large = None;
        }
    }
    pub fn set_word_wrap(&mut self, enabled: bool) {
        if self.word_wrap != enabled {
            self.word_wrap = enabled;
            self.cache = None;
            self.large = None;
        }
    }

    fn update_find(&mut self) {
        self.find.pattern = if self.find.query.is_empty() {
            None
        } else {
            regex::RegexBuilder::new(&regex::escape(&self.find.query))
                .case_insensitive(!self.find.case_sensitive)
                .build()
                .ok()
        };
        let mut first = None;
        let mut total = 0;
        for matched in self.find_ranges() {
            if first.is_none() {
                first = Some((0, matched));
            }
            total += 1;
        }
        self.find.total = total;
        self.find.current = first;
        self.reveal_find();
    }

    fn find_ranges(&self) -> impl Iterator<Item = Range<usize>> + '_ {
        let mut text = self
            .find
            .pattern
            .iter()
            .flat_map(|pattern| pattern.find_iter(&self.source).map(|m| m.range()))
            .peekable();
        let mut resources;
        let links = if self.canonical.is_some()
            && rdx::resource_search::query_id(&self.find.query).is_some()
        {
            resources = self.resource_links();
            for link in &mut resources {
                link.start = self.names.display(link.start);
                link.end = self.names.display(link.end);
            }
            &resources
        } else {
            &self.links
        };
        let mut aliases = rdx::resource_search::byte_aliases(&self.source, links, &self.find.query)
            .into_iter()
            .peekable();
        std::iter::from_fn(move || match (text.peek(), aliases.peek()) {
            (Some(a), Some(b)) if a == b => {
                aliases.next();
                text.next()
            }
            (Some(a), Some(b)) if (a.start, a.end) <= (b.start, b.end) => text.next(),
            (Some(_), Some(_)) => aliases.next(),
            (Some(_), None) => text.next(),
            (None, Some(_)) => aliases.next(),
            (None, None) => None,
        })
    }

    fn reveal_find(&mut self) {
        if let Some((_, matched)) = &self.find.current {
            let start = self.source[..matched.start].chars().count();
            let end = start + self.source[matched.clone()].chars().count();
            let _ = self.jump_to_range(self.names.original(start), self.names.original(end));
        } else {
            self.highlight = None;
        }
    }

    fn step_find(&mut self, backwards: bool) {
        let Some((index, current)) = &self.find.current else {
            return;
        };
        let next = if backwards {
            self.find_ranges()
                .take_while(|m| m.start < current.start)
                .last()
                .map(|m| (index.saturating_sub(1), m))
                .or_else(|| self.find_ranges().last().map(|m| (self.find.total - 1, m)))
        } else if rdx::resource_search::query_id(&self.find.query).is_none() {
            self.find.pattern.as_ref().and_then(|pattern| {
                pattern
                    .find_at(&self.source, current.end)
                    .map(|m| (index + 1, m.range()))
                    .or_else(|| pattern.find(&self.source).map(|m| (0, m.range())))
            })
        } else {
            self.find_ranges()
                .find(|m| m.start >= current.end)
                .map(|m| (index + 1, m))
                .or_else(|| self.find_ranges().next().map(|m| (0, m)))
        };
        self.find.current = next;
        self.reveal_find();
    }

    fn find_bar(&mut self, ui: &mut egui::Ui) {
        if !self.find.open {
            return;
        }
        let mut previous = false;
        let mut next = false;
        let mut close = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        ui.horizontal_wrapped(|ui| {
            ui.label("Find in file");
            let id = ui.make_persistent_id("find_in_file_query");
            if ui.memory(|m| m.has_focus(id)) {
                previous =
                    ui.input_mut(|i| i.consume_key(egui::Modifiers::SHIFT, egui::Key::Enter));
                next = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
            }
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.find.query)
                    .id(id)
                    .hint_text("Text in this file…")
                    .desired_width(220.0),
            );
            if self.find.focus {
                response.request_focus();
                self.find.focus = false;
            }
            let changed = ui
                .checkbox(&mut self.find.case_sensitive, "Match case")
                .changed();
            if response.changed() || changed {
                self.update_find();
            }
            let position = self.find.current.as_ref().map_or(0, |(i, _)| i + 1);
            ui.label(format!("{position} / {}", self.find.total));
            previous |= ui
                .add_enabled(self.find.total > 0, egui::Button::new("Previous"))
                .clicked();
            next |= ui
                .add_enabled(self.find.total > 0, egui::Button::new("Next"))
                .clicked();
            close |= ui.button("Close").clicked();
        });
        if previous {
            self.step_find(true);
        }
        if next {
            self.step_find(false);
        }
        if close {
            self.find.open = false;
            self.highlight = None;
        }
        ui.separator();
    }
    pub fn take_export_request(&mut self) -> bool {
        std::mem::take(&mut self.export_requested)
    }
    pub fn take_usages_request(&mut self) -> Option<usize> {
        self.usages_requested.take()
    }
    pub fn take_method_xrefs_request(&mut self) -> Option<(usize, bool)> {
        self.method_xrefs_requested.take()
    }
    pub fn take_call_graph_request(&mut self) -> Option<usize> {
        self.call_graph_requested.take()
    }
    pub fn take_implementations_request(&mut self) -> Option<usize> {
        self.implementations_requested.take()
    }
    pub fn take_subclasses_request(&mut self) -> Option<usize> {
        self.subclasses_requested.take()
    }
    pub fn set_usages_enabled(&mut self, enabled: bool) {
        self.usages_enabled = enabled;
    }
    pub fn link_at(&self, position: usize) -> Option<&CodeLink> {
        self.links
            .iter()
            .find(|link| link.start <= position && position < link.end)
    }

    pub fn resource_links(&self) -> Vec<CodeLink> {
        self.links
            .iter()
            .filter(|link| link.label.starts_with(rdx::resource_table::PREFIX))
            .cloned()
            .collect()
    }
    pub fn set_links(&mut self, links: Vec<CodeLink>) {
        self.set_shared_links(Arc::new(links));
    }

    pub fn set_shared_links(&mut self, mut links: Arc<Vec<CodeLink>>) {
        if Arc::ptr_eq(&links, &self.links) {
            return;
        }
        let count = self.text().chars().count();
        if links
            .iter()
            .any(|link| link.start >= link.end || link.end > count)
            || !links.windows(2).all(|pair| pair[0].start <= pair[1].start)
        {
            let sorted = Arc::make_mut(&mut links);
            sorted.retain(|link| link.start < link.end && link.end <= count);
            sorted.sort_by_key(|link| link.start);
        }
        if self.canonical.is_some()
            && self.links.len() == links.len()
            && self
                .links
                .iter()
                .zip(links.iter())
                .all(|(a, b)| a.start == b.start && a.end == b.end && a.label == b.label)
        {
            return;
        }
        self.links = links;
        if self.syntax != "java" {
            return;
        }
        let projected = ClassNames::project(self.text(), &self.links);
        if projected.is_none() && self.canonical.is_none() {
            return;
        }
        let original = self.canonical.take().unwrap_or_else(|| self.source.clone());
        let names = if let Some((text, names)) = projected {
            self.canonical = Some(original);
            self.source = rdx::source_text::SourceText::new(Arc::new(text));
            names
        } else {
            self.source = original;
            ClassNames::default()
        };
        // A delayed metadata response may arrive after the initial search jump.
        let remap = |pos| names.display(self.names.original(pos));
        self.navigation_position = remap(self.navigation_position);
        self.jump = self.jump.map(remap);
        for span in [&mut self.highlight, &mut self.original_search_match]
            .into_iter()
            .flatten()
        {
            *span = remap(span.start)..remap(span.end);
        }
        self.names = names;
        self.preview_end = self.source.len();
        self.metadata_fold = MetadataFolds::detect(&self.source, &self.syntax);
        if let Some(range) = self.highlight.clone() {
            self.expand_for_range(range);
        }
        self.cache = None;
        self.large = None;
        self.selection_key = None;
        if self.find.open {
            self.update_find();
        }
    }
    pub fn page_out_source(&mut self) -> std::io::Result<bool> {
        self.discard_layout_cache();
        if let Some(original) = &mut self.canonical {
            original.page_out()?;
        }
        self.source.page_out()
    }
    pub fn set_exported_components(&mut self, mut ranges: Vec<Range<usize>>) {
        let count = self.source.chars().count();
        ranges.retain(|range| range.start < range.end && range.end <= count);
        ranges.sort_by_key(|range| (range.start, range.end));
        ranges.dedup();
        self.exported_components = ranges;
    }

    /// Replace a stale search snapshot with the annotated current source. Never
    /// transfer old offsets unless the entire matched line block is unique.
    pub fn refresh_search_source(&mut self, source: String, links: Vec<CodeLink>) -> bool {
        let old = self.text();
        let relocated = self.highlight.as_ref().and_then(|range| {
            let range = self.names.original(range.start)..self.names.original(range.end);
            let start = old.char_indices().nth(range.start)?.0;
            let end = if range.end == old.chars().count() {
                old.len()
            } else {
                old.char_indices().nth(range.end)?.0
            };
            let line_start = old[..start].rfind('\n').map_or(0, |i| i + 1);
            let line_end = old[end..].find('\n').map_or(old.len(), |i| end + i);
            let anchor = &old[line_start..line_end];
            if anchor.is_empty() {
                return None;
            }
            let mut candidates = source.match_indices(anchor).filter(|(offset, _)| {
                (*offset == 0 || source.as_bytes()[offset - 1] == b'\n')
                    && (*offset + anchor.len() == source.len()
                        || source.as_bytes()[offset + anchor.len()] == b'\n')
            });
            let offset = candidates.next()?.0;
            if candidates.next().is_some() {
                return None;
            }
            let new_start = source[..offset + start - line_start].chars().count();
            Some(new_start..new_start + range.end - range.start)
        });
        let mut current = Self::new(source, &self.syntax);
        current.word_wrap = self.word_wrap;
        current.code_font = self.code_font;
        current.find = std::mem::take(&mut self.find);
        current.set_links(links);
        let matched =
            relocated.is_some_and(|range| current.jump_to_range(range.start, range.end).is_ok());
        if current.find.open {
            current.update_find();
        }
        *self = current;
        matched
    }
    pub fn navigation_position(&self) -> usize {
        self.names.original(
            self.navigation_position
                .min(self.source.chars().count().saturating_sub(1)),
        )
    }

    /// Positions are Unicode scalar offsets, matching the engine protocol.
    pub fn jump_to(&mut self, position: usize) -> Result<(), String> {
        self.text()
            .chars()
            .nth(position)
            .ok_or_else(|| "Declaration position is outside the source".to_owned())?;
        self.bytecode.select_java();
        self.original_search_match = None;
        let position = self.names.display(position);
        self.navigation_position = position;
        self.jump = Some(position);
        self.highlight = Some(self.symbol_range(position));
        self.expand_for_range(self.highlight.clone().expect("jump highlight"));
        Ok(())
    }
    pub fn jump_to_range(&mut self, start: usize, end: usize) -> Result<(), String> {
        if start >= end || end > self.text().chars().count() {
            return Err("Search match is outside the source".into());
        }
        self.jump_to(start)?;
        let range = self.names.display_range(start..end);
        self.highlight = Some(range.clone());
        self.expand_for_range(range);
        Ok(())
    }
    /// Search navigation must reveal the matched text. A range that still
    /// lands in preserved DEX has no unambiguous counterpart in the Java.
    pub fn jump_to_search_range(&mut self, start: usize, end: usize) -> Result<bool, String> {
        self.jump_to_range(start, end)?;
        let visible = self.names.display_range(start..end);
        let in_dex = self.metadata_fold.as_ref().is_some_and(|group| {
            group.folds.iter().any(|fold| {
                matches!(fold.kind, metadata_fold::FoldKind::OriginalDex) && fold.overlaps(&visible)
            })
        });
        if in_dex {
            self.original_search_match = Some(visible);
        }
        Ok(in_dex)
    }
    #[cfg(test)]
    pub fn original_search_match(&self) -> Option<Range<usize>> {
        self.original_search_match.clone()
    }
    #[cfg(test)]
    pub fn original_search_is_collapsed(&self) -> bool {
        self.original_search_match.as_ref().is_some_and(|range| {
            self.metadata_fold.as_ref().is_some_and(|group| {
                group.folds.iter().any(|fold| {
                    matches!(fold.kind, metadata_fold::FoldKind::OriginalDex)
                        && fold.collapsed()
                        && fold.overlaps(range)
                })
            })
        })
    }
    pub fn clipboard_source(&self) -> String {
        self.copy_source_range(0..self.source.chars().count())
    }
    fn copy_display_range(&self, range: Range<usize>) -> String {
        self.metadata_fold.as_ref().map_or_else(
            || {
                self.source
                    .chars()
                    .skip(range.start)
                    .take(range.len())
                    .collect()
            },
            |group| group.copy_display_range(&self.source, range.clone()),
        )
    }
    fn copy_source_range(&self, range: Range<usize>) -> String {
        self.metadata_fold.as_ref().map_or_else(
            || {
                self.source
                    .chars()
                    .skip(range.start)
                    .take(range.len())
                    .collect()
            },
            |group| group.copy_source_range(&self.source, range.clone()),
        )
    }
    fn expand_for_range(&mut self, range: Range<usize>) {
        if let Some(group) = &mut self.metadata_fold {
            for fold in &mut group.folds {
                if fold.collapsed() && fold.overlaps(&range) {
                    fold.expanded = true;
                    self.cache = None;
                    self.large = None;
                }
            }
        }
    }

    fn source_to_display(&self, position: usize) -> usize {
        self.metadata_fold
            .as_ref()
            .map_or(position, |fold| fold.source_to_display(position))
    }
    fn display_to_source(&self, position: usize) -> Option<usize> {
        self.metadata_fold
            .as_ref()
            .map_or(Some(position), |fold| fold.display_to_source(position))
    }
    pub(crate) fn display_text(&self) -> std::borrow::Cow<'_, str> {
        match &self.metadata_fold {
            Some(fold) if fold.projected() => std::borrow::Cow::Owned(fold.display(&self.source)),
            _ => std::borrow::Cow::Borrowed(&self.source),
        }
    }
    fn symbol_range(&self, position: usize) -> Range<usize> {
        let original = self.names.original(position);
        let next = self.links.partition_point(|link| link.start <= original);
        if let Some(link) = next.checked_sub(1).and_then(|index| self.links.get(index))
            && original < link.end
        {
            return self.names.display_range(link.start..link.end);
        }
        // Some declarations do not have a usage annotation. Expand their actual
        // identifier in scalar coordinates, never bytes or UTF-16 code units.
        let identifier = |c: char| {
            c.is_alphanumeric()
                || c == '_'
                || c == '$'
                || matches!(c, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}'
                    | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
                    | '\u{fe20}'..='\u{fe2f}')
        };
        let byte = self
            .source
            .char_indices()
            .nth(position)
            .map(|(i, _)| i)
            .unwrap_or(self.source.len());
        if !self.source[byte..].chars().next().is_some_and(identifier) {
            return position..position + 1;
        }
        let before = self.source[..byte]
            .chars()
            .rev()
            .take_while(|c| identifier(*c))
            .count();
        let after = self.source[byte..]
            .chars()
            .take_while(|c| identifier(*c))
            .count();
        position - before..position + after
    }

    fn glyph_at_pointer(galley: &egui::Galley, position: egui::Vec2) -> Option<usize> {
        let nearest = galley.cursor_from_pos(position).ccursor.index;
        for index in [Some(nearest), nearest.checked_sub(1)]
            .into_iter()
            .flatten()
        {
            let begin = galley.pos_from_ccursor(egui::text::CCursor::new(index));
            let end = galley.pos_from_ccursor(egui::text::CCursor::new(index + 1));
            if begin.top() != end.top() {
                continue;
            }
            let bounds =
                egui::Rect::from_min_max(begin.min, egui::pos2(end.left(), begin.bottom()));
            if bounds.contains(position.to_pos2()) && bounds.width() > 0.0 {
                return Some(index);
            }
        }
        None
    }

    fn link_at_pointer(&self, galley: &egui::Galley, position: egui::Vec2) -> Option<&CodeLink> {
        let global = self.display_to_source(Self::glyph_at_pointer(galley, position)?)?;
        let global = self.names.original(global);
        let next = self.links.partition_point(|link| link.start <= global);
        next.checked_sub(1)
            .and_then(|index| self.links.get(index))
            .filter(|link| global < link.end)
    }
    pub fn text(&self) -> &str {
        self.canonical.as_deref().unwrap_or(&self.source)
    }
    /// Release rendered glyphs without losing source, selection, or navigation.
    pub fn discard_layout_cache(&mut self) {
        self.cache = None;
        self.large = None;
    }

    /// Source and navigation state survive eviction of rendered glyphs.
    pub fn source_bytes(&self) -> usize {
        self.source.heap_bytes()
            + self.names.heap_bytes()
            + self.canonical.as_ref().map_or(0, |text| text.heap_bytes())
            + self.bytecode.retained_bytes()
            + self.syntax.capacity()
            + self.find.query.capacity()
            + self.selection_occurrences.capacity() * std::mem::size_of::<Range<usize>>()
            + self.exported_components.capacity() * std::mem::size_of::<Range<usize>>()
            + self.links.capacity() * std::mem::size_of::<CodeLink>()
            + self
                .links
                .iter()
                .map(|link| link.label.capacity())
                .sum::<usize>()
    }

    /// Conservative accounting includes source, styled text, glyphs, and mesh buffers.
    pub fn retained_bytes(&self) -> usize {
        self.source_bytes()
            .saturating_add(self.cache.as_ref().map_or(0, |cache| cache.retained_bytes))
            .saturating_add(self.large.as_ref().map_or(0, |view| view.retained_bytes()))
    }
    fn job(&self, theme: CodeTheme, size: f32) -> LayoutJob {
        self.job_for_text(theme, size, &self.display_text())
    }

    fn job_for_text(&self, theme: CodeTheme, size: f32, text: &str) -> LayoutJob {
        let palette = &themes().themes[theme.key()];
        let foreground = palette
            .settings
            .foreground
            .map(color)
            .unwrap_or(Color32::LIGHT_GRAY);
        let format = |foreground| TextFormat {
            font_id: self.code_font.font_id(size),
            color: foreground,
            line_height: Some(size * 1.45),
            ..Default::default()
        };
        let mut job = LayoutJob::default();
        job.wrap.max_width = f32::INFINITY;
        let set = syntax_set();
        let extension = match self.syntax.to_lowercase().as_str() {
            "javascript" => "js",
            "typescript" => "ts",
            "text" | "plain" => "txt",
            _ => self.syntax.trim_start_matches('.'),
        };
        let syntax = set
            .find_syntax_by_extension(extension)
            .or_else(|| set.find_syntax_by_name(&self.syntax));
        if let Some(syntax) = syntax {
            let mut highlighter = HighlightLines::new(syntax, palette);
            for line in LinesWithEndings::from(text) {
                let highlighted = highlighter.highlight_line(line, set);
                if line
                    .trim()
                    .strip_prefix("// ")
                    .is_some_and(rdx::alternate_source::is_unverified_warning)
                {
                    let red = if theme.is_light() {
                        Color32::from_rgb(180, 25, 35)
                    } else {
                        Color32::from_rgb(255, 110, 110)
                    };
                    job.append(line, 0.0, format(red));
                    continue;
                }
                match highlighted {
                    Ok(parts) => {
                        for (style, part) in parts {
                            job.append(part, 0.0, format(color(style.foreground)));
                        }
                    }
                    Err(_) => job.append(line, 0.0, format(foreground)),
                }
            }
        } else {
            job.append(text, 0.0, format(foreground));
        }
        job
    }
    pub fn show(&mut self, ui: &mut egui::Ui, theme: CodeTheme, font_size: f32) -> Option<usize> {
        self.show_with_selection(ui, theme, font_size, true)
    }

    /// Hide selection paint for captured frames without changing cursor/copy state.
    pub fn show_with_selection(
        &mut self,
        ui: &mut egui::Ui,
        theme: CodeTheme,
        font_size: f32,
        paint_selection: bool,
    ) -> Option<usize> {
        self.find_bar(ui);
        let mut clicked = None;
        let size = font_size.clamp(10.0, 28.0);
        if self.syntax == "java" && self.source.len() > large::THRESHOLD {
            return self.show_large(ui, theme, size, paint_selection);
        }
        let lines = self.source[self.preview_start..self.preview_end]
            .bytes()
            .filter(|b| *b == b'\n')
            .count()
            + 1;
        let digits = (self.line_start + lines).max(1).ilog10() + 1;
        let disclosure_width = if self.metadata_fold.is_some() {
            size.max(12.0) + 4.0
        } else {
            0.0
        };
        let gutter_width = (digits as f32 + 1.0) * size * 0.65 + disclosure_width;
        let wrap_width = if self.word_wrap {
            (ui.available_width() - 16.0 - gutter_width - ui.spacing().item_spacing.x - 18.0)
                .max(40.0)
        } else {
            f32::INFINITY
        };
        let pixels_per_point = ui.ctx().pixels_per_point();
        let font_atlas = ui.fonts(|fonts| Arc::downgrade(&fonts.texture_atlas()));
        if self.cache.as_ref().is_none_or(|cache| {
            cache.theme != theme
                || cache.size != size
                || cache.pixels_per_point != pixels_per_point
                || !cache.font_atlas.ptr_eq(&font_atlas)
                || cache.wrap_width != wrap_width
        }) {
            let mut job = self.job(theme, size);
            job.wrap.max_width = wrap_width;
            let galley = ui.fonts(|fonts| fonts.layout_job(job));
            let retained_bytes = galley_bytes(&galley);
            self.cache = Some(Cache {
                theme,
                size,
                pixels_per_point,
                font_atlas,
                galley,
                retained_bytes,
                wrap_width,
            });
        }

        let palette = &themes().themes[theme.key()];
        let background = palette
            .settings
            .background
            .map(color)
            .unwrap_or(Color32::BLACK);
        let foreground = palette
            .settings
            .foreground
            .map(color)
            .unwrap_or(Color32::LIGHT_GRAY);
        let galley = Arc::clone(&self.cache.as_ref().expect("cache populated").galley);
        let display = &galley.job.text;
        let document_body = egui::Frame::NONE
            .fill(background)
            .inner_margin(8)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                ui.visuals_mut().override_text_color = Some(foreground);
                ui.visuals_mut().selection.bg_fill = if !paint_selection {
                    Color32::TRANSPARENT
                } else if theme.is_light() {
                    Color32::from_rgb(180, 211, 221)
                } else {
                    Color32::from_rgb(62, 83, 112)
                };
                if !paint_selection {
                    ui.visuals_mut().text_cursor.stroke = egui::Stroke::NONE;
                }
                let mut scroll =
                    egui::ScrollArea::new([!self.word_wrap, true]).auto_shrink([false, false]);
                if let Some(position) = self.jump {
                    let target = galley.pos_from_ccursor(egui::text::CCursor::new(
                        self.source_to_display(position),
                    ));
                    scroll = scroll.vertical_scroll_offset(
                        (target.center().y - ui.available_height() * 0.5).max(0.0),
                    );
                }
                let prior_navigation_cursor = self.last_navigation_cursor;
                scroll.show(ui, |ui| {
                    ui.horizontal_top(|ui| {
                        // Paint numbers at the actual laid-out row positions, avoiding font drift.
                        let width = gutter_width;
                        let (rect, _) = ui.allocate_exact_size(
                            egui::vec2(width, galley.size().y),
                            egui::Sense::hover(),
                        );
                        let gutter_highlight = ui.painter().add(egui::Shape::Noop);
                        let mut line = self.line_start;
                        let mut line_beginning = true;
                        let mut row_start = 0;
                        for row in &galley.rows {
                            let point = rect.min + egui::vec2(width - 4.0, row.rect.min.y);
                            if line_beginning
                                && ui.clip_rect().intersects(egui::Rect::from_min_size(
                                    point,
                                    egui::vec2(1.0, size * 1.45),
                                ))
                            {
                                ui.painter().text(
                                    point,
                                    egui::Align2::RIGHT_TOP,
                                    line.to_string(),
                                    self.code_font.font_id(size),
                                    foreground.gamma_multiply(0.65),
                                );
                            }
                            line_beginning = row.ends_with_newline;
                            if row.ends_with_newline {
                                line += self.metadata_fold.as_ref().map_or(1, |group| {
                                    1 + group
                                        .folds
                                        .iter()
                                        .filter(|fold| {
                                            let end = group.display_range(fold).end;
                                            fold.collapsed()
                                                && row_start <= end
                                                && end <= row_start + row.glyphs.len()
                                        })
                                        .map(|fold| {
                                            self.source[fold.bytes.clone()]
                                                .bytes()
                                                .filter(|b| *b == b'\n')
                                                .count()
                                        })
                                        .sum::<usize>()
                                });
                            }
                            row_start += row.glyphs.len() + usize::from(row.ends_with_newline);
                        }
                        let mut fold_clicked = None;
                        if let Some(group) = &self.metadata_fold {
                            for (index, fold) in group.folds.iter().enumerate() {
                                let position = galley.pos_from_ccursor(egui::text::CCursor::new(
                                    group.source_to_display(fold.chars.start),
                                ));
                                let button = egui::Rect::from_min_size(
                                    rect.min + egui::vec2(2.0, position.top()),
                                    egui::vec2(disclosure_width, position.height()),
                                );
                                let response = ui
                                    .interact(
                                        button,
                                        ui.make_persistent_id(("source_fold_disclosure", index)),
                                        egui::Sense::click(),
                                    )
                                    .on_hover_text(fold.tooltip());
                                ui.painter().text(
                                    button.left_center(),
                                    egui::Align2::LEFT_CENTER,
                                    if fold.expanded { "▼" } else { "▶" },
                                    self.code_font.font_id(size),
                                    foreground,
                                );
                                if response.clicked() {
                                    fold_clicked = Some(index);
                                }
                            }
                        }
                        let mut source = display.as_str();
                        let mut layouter = |_: &egui::Ui, _: &str, _: f32| Arc::clone(&galley);
                        let editor_id = ui.make_persistent_id("source_editor");
                        let preserve_selection = ui.input(|input| {
                            input.pointer.button_pressed(egui::PointerButton::Secondary)
                        });
                        let previous_selection =
                            egui::text_edit::TextEditState::load(ui.ctx(), editor_id)
                                .and_then(|state| state.cursor.char_range());
                        // Reserve a background slot before TextEdit paints selection and
                        // glyphs. Highlights must never cover the user's selection.
                        let highlight_layer = ui.painter().add(egui::Shape::Noop);
                        let mut highlight_shapes = Vec::new();
                        let mut output = egui::TextEdit::multiline(&mut source)
                            .id(editor_id)
                            .font(self.code_font.font_id(size))
                            .code_editor()
                            .frame(false)
                            .margin(0)
                            .desired_width(if self.word_wrap {
                                wrap_width
                            } else {
                                galley.size().x.max(ui.clip_rect().width() - width).max(1.0)
                            })
                            .min_size(egui::vec2(0.0, ui.clip_rect().height()))
                            .layouter(&mut layouter)
                            .show(ui);
                        scroll_drag_selection(ui, &output);
                        if fold_clicked.is_none()
                            && output.response.clicked_by(egui::PointerButton::Primary)
                            && let Some(position) = output
                                .response
                                .interact_pointer_pos()
                                .filter(|point| output.text_clip_rect.contains(*point))
                                .and_then(|point| {
                                    Self::glyph_at_pointer(
                                        &output.galley,
                                        point - output.galley_pos,
                                    )
                                })
                            && let Some(group) = &self.metadata_fold
                        {
                            fold_clicked = group.folds.iter().position(|fold| {
                                let range = group.display_range(fold);
                                let end = if fold.collapsed() {
                                    range.end
                                } else {
                                    range.start + fold.expanded_header_len(&self.source)
                                };
                                (range.start..end).contains(&position)
                            });
                        }
                        if preserve_selection {
                            output.state.cursor.set_char_range(previous_selection);
                            output.state.clone().store(ui.ctx(), editor_id);
                        }
                        // Cmd/Ctrl + right button is the region-screenshot gesture (see
                        // `screenshot.rs`); it must not open the context menu.
                        let screenshot_gesture = ui
                            .input(|i| crate::screenshot::modifier_held(&i.modifiers))
                            && output.response.secondary_clicked();
                        if output.response.secondary_clicked() && !screenshot_gesture {
                            self.menu_link = ui
                                .ctx()
                                .pointer_interact_pos()
                                .filter(|pointer| output.text_clip_rect.contains(*pointer))
                                .and_then(|pointer| {
                                    self.link_at_pointer(
                                        &output.galley,
                                        pointer - output.galley_pos,
                                    )
                                })
                                .cloned();
                            self.menu_selection = output
                                .state
                                .cursor
                                .char_range()
                                .map(|range| {
                                    let [start, end] = range.sorted();
                                    start.index..end.index
                                })
                                .filter(|range| !range.is_empty());
                        }
                        if !screenshot_gesture {
                            output
                                .response
                                .context_menu(|ui| self.source_menu(ui, &mut clicked));
                        }
                        #[cfg(test)]
                        {
                            self.last_galley_pos = Some(output.galley_pos);
                            self.last_editor_id = Some(editor_id);
                            self.last_editor_visible_rect =
                                Some(output.text_clip_rect.intersect(ui.clip_rect()));
                        }
                        if let Some(cursor) = output.state.cursor.char_range() {
                            let position = self
                                .metadata_fold
                                .as_ref()
                                .map_or(cursor.primary.index, |group| {
                                    group.source_boundary(cursor.primary.index, false)
                                });
                            if self.jump.is_none() && self.last_navigation_cursor != Some(position)
                            {
                                self.navigation_position = position;
                            }
                            self.last_navigation_cursor = Some(position);
                        }
                        let selected = output
                            .state
                            .cursor
                            .char_range()
                            .map(|range| {
                                let [start, end] = range.sorted();
                                start.index..end.index
                            })
                            .filter(|range| !range.is_empty());
                        if output.response.has_focus()
                            && ui.input(|input| {
                                input
                                    .events
                                    .iter()
                                    .any(|event| matches!(event, egui::Event::Copy))
                            })
                            && let Some(range) = &selected
                            && let Some(group) = &self.metadata_fold
                        {
                            ui.ctx()
                                .copy_text(group.copy_display_range(&self.source, range.clone()));
                        }
                        let caret = output
                            .state
                            .cursor
                            .char_range()
                            .map(|range| range.primary.index);
                        if selected.is_some()
                            || self
                                .clicked_word
                                .as_ref()
                                .is_some_and(|(position, _)| Some(*position) != caret)
                        {
                            self.clicked_word = None;
                        }
                        if selected.is_none()
                            && output.response.clicked_by(egui::PointerButton::Primary)
                        {
                            self.clicked_word = output
                                .response
                                .interact_pointer_pos()
                                .filter(|point| {
                                    output
                                        .text_clip_rect
                                        .intersect(ui.clip_rect())
                                        .contains(*point)
                                })
                                .and_then(|point| {
                                    Self::glyph_at_pointer(
                                        &output.galley,
                                        point - output.galley_pos,
                                    )
                                })
                                .and_then(|index| crate::word_occurrences::word_at(display, index))
                                .zip(caret)
                                .map(|(range, position)| (position, range));
                        }
                        let moved_focus = output.response.clicked_by(egui::PointerButton::Primary)
                            || output.response.dragged_by(egui::PointerButton::Primary)
                            || (output.response.has_focus()
                                && caret.is_some_and(|position| {
                                    prior_navigation_cursor != self.display_to_source(position)
                                })
                                && ui.input(|input| {
                                    input.events.iter().any(|event| {
                                        matches!(
                                            event,
                                            egui::Event::Key {
                                                key: egui::Key::ArrowUp
                                                    | egui::Key::ArrowDown
                                                    | egui::Key::ArrowLeft
                                                    | egui::Key::ArrowRight
                                                    | egui::Key::Home
                                                    | egui::Key::End
                                                    | egui::Key::PageUp
                                                    | egui::Key::PageDown,
                                                pressed: true,
                                                ..
                                            }
                                        )
                                    })
                                }));
                        if self.jump.is_none()
                            && moved_focus
                            && let (Some(caret), Some(target)) = (caret, &self.highlight)
                        {
                            let line =
                                |at| self.source.chars().take(at).filter(|c| *c == '\n').count();
                            if self
                                .display_to_source(caret)
                                .is_some_and(|caret| line(caret) != line(target.start))
                            {
                                self.highlight = None;
                            }
                        }
                        let occurrence_word = selected
                            .clone()
                            .or_else(|| self.clicked_word.as_ref().map(|(_, range)| range.clone()));
                        self.update_selection_occurrences(occurrence_word, display);
                        let painter = ui
                            .painter()
                            .with_clip_rect(output.text_clip_rect.intersect(ui.clip_rect()));
                        let tint = if theme.is_light() {
                            Color32::from_rgba_unmultiplied(40, 120, 180, 45)
                        } else {
                            Color32::from_rgba_unmultiplied(100, 190, 230, 55)
                        };
                        let mut hovered_exported = false;
                        let mut row_start = 0;
                        for row in &galley.rows {
                            let row_end = row_start + row.glyphs.len();
                            if painter
                                .clip_rect()
                                .intersects(row.rect.translate(output.galley_pos.to_vec2()))
                            {
                                let global_start =
                                    self.metadata_fold.as_ref().map_or(row_start, |group| {
                                        group.source_boundary(row_start, false)
                                    });
                                let global_end = self
                                    .metadata_fold
                                    .as_ref()
                                    .map_or(row_end, |group| group.source_boundary(row_end, true));
                                let first = self
                                    .exported_components
                                    .partition_point(|range| range.end <= global_start);
                                for range in self.exported_components[first..]
                                    .iter()
                                    .take_while(|range| range.start < global_end)
                                {
                                    let left = row.x_offset(
                                        self.source_to_display(range.start)
                                            .saturating_sub(row_start),
                                    );
                                    let right = row.x_offset(
                                        self.source_to_display(range.end.min(global_end))
                                            .saturating_sub(row_start),
                                    );
                                    let rect = egui::Rect::from_min_max(
                                        egui::pos2(left, row.rect.top()),
                                        egui::pos2(right, row.rect.bottom()),
                                    )
                                    .translate(output.galley_pos.to_vec2());
                                    highlight_shapes.push(egui::Shape::rect_filled(
                                        rect,
                                        2.0,
                                        exported_component_tint(theme),
                                    ));
                                    hovered_exported |=
                                        ui.ctx().pointer_hover_pos().is_some_and(|pointer| {
                                            rect.intersect(painter.clip_rect()).contains(pointer)
                                        });
                                }
                                let first = self
                                    .selection_occurrences
                                    .partition_point(|range| range.end <= row_start);
                                for range in self.selection_occurrences[first..]
                                    .iter()
                                    .take_while(|range| range.start < row_end)
                                    .filter(|_| paint_selection)
                                {
                                    if selected.as_ref() == Some(range) {
                                        continue;
                                    }
                                    let left = row.x_offset(range.start.saturating_sub(row_start));
                                    let right = row.x_offset(range.end.min(row_end) - row_start);
                                    let rect = egui::Rect::from_min_max(
                                        egui::pos2(left, row.rect.top()),
                                        egui::pos2(right, row.rect.bottom()),
                                    )
                                    .translate(output.galley_pos.to_vec2());
                                    highlight_shapes
                                        .push(egui::Shape::rect_filled(rect, 1.0, tint));
                                }
                            }
                            row_start = row_end + usize::from(row.ends_with_newline);
                        }
                        if let Some(target) = &self.highlight {
                            let local_start = self.source_to_display(target.start);
                            let local_end = self
                                .source_to_display(target.end)
                                .min(galley.job.text.chars().count());
                            let first = output
                                .galley
                                .pos_from_ccursor(egui::text::CCursor::new(local_start));
                            let last = output
                                .galley
                                .pos_from_ccursor(egui::text::CCursor::new(local_end));
                            for row in &output.galley.rows {
                                if row.rect.bottom() <= first.top() || row.rect.top() > last.top() {
                                    continue;
                                }
                                let left = if row.rect.top() <= first.top() {
                                    first.left()
                                } else {
                                    row.rect.left()
                                };
                                let right = if row.rect.top() >= last.top() {
                                    last.left()
                                } else {
                                    row.rect.right()
                                };
                                if right > left {
                                    let rect = egui::Rect::from_min_max(
                                        egui::pos2(left, row.rect.top()),
                                        egui::pos2(right, row.rect.bottom()),
                                    )
                                    .translate(output.galley_pos.to_vec2());
                                    highlight_shapes.push(egui::Shape::rect_filled(
                                        rect,
                                        1.0,
                                        jump_tint(theme),
                                    ));
                                }
                            }
                            // Mark the logical destination line, including wrapped lines.
                            let line_start = galley
                                .job
                                .text
                                .chars()
                                .take(local_start)
                                .enumerate()
                                .filter(|(_, c)| *c == '\n')
                                .map(|(i, _)| i + 1)
                                .last()
                                .unwrap_or(0);
                            let line_rect =
                                galley.pos_from_ccursor(egui::text::CCursor::new(line_start));
                            let marker = egui::Rect::from_min_max(
                                egui::pos2(rect.left(), rect.top() + line_rect.top()),
                                egui::pos2(rect.right(), rect.top() + line_rect.bottom()),
                            );
                            ui.painter().set(
                                gutter_highlight,
                                egui::Shape::rect_filled(marker, 2.0, jump_gutter_tint(theme)),
                            );
                        }
                        // Consume each jump once so later frames preserve manual scrolling.
                        if let Some(position) = self.jump.take() {
                            let position = self
                                .highlight
                                .as_ref()
                                .map_or(position, |range| range.start);
                            let target = output.galley.pos_from_ccursor(egui::text::CCursor::new(
                                self.source_to_display(position),
                            ));
                            ui.scroll_to_rect_animation(
                                target.translate(output.galley_pos.to_vec2()),
                                Some(egui::Align::Center),
                                egui::style::ScrollAnimation::none(),
                            );
                        }
                        ui.painter()
                            .with_clip_rect(painter.clip_rect())
                            .set(highlight_layer, egui::Shape::Vec(highlight_shapes));
                        let mut hovered_link = None;
                        if let Some(pointer) = ui.ctx().pointer_hover_pos()
                            && output.response.rect.contains(pointer)
                            && output.text_clip_rect.contains(pointer)
                            && let Some(link) =
                                self.link_at_pointer(&output.galley, pointer - output.galley_pos)
                        {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            let first = output.galley.pos_from_ccursor(egui::text::CCursor::new(
                                self.source_to_display(self.names.display(link.start)),
                            ));
                            let last = output.galley.pos_from_ccursor(egui::text::CCursor::new(
                                self.source_to_display(self.names.display(link.end)),
                            ));
                            if first.top() == last.top() {
                                ui.painter().line_segment(
                                    [
                                        output.galley_pos
                                            + egui::vec2(first.left(), first.bottom()),
                                        output.galley_pos + egui::vec2(last.left(), last.bottom()),
                                    ],
                                    egui::Stroke::new(1.0_f32, foreground),
                                );
                            }
                            if output.response.double_clicked() {
                                clicked = Some(link.start);
                            }
                            let label = if hovered_exported {
                                format!("{}\nExported Android component", link.label)
                            } else {
                                link.label.split_once(" | ").map_or_else(
                                    || link.label.clone(),
                                    |(_, preview)| preview.to_owned(),
                                )
                            };
                            if link.label.starts_with(rdx::resource_table::PREFIX) {
                                let token = egui::Rect::from_min_max(first.min, last.max)
                                    .translate(output.galley_pos.to_vec2())
                                    .intersect(output.text_clip_rect);
                                hovered_link = Some((link.start, token, label));
                            }
                        } else if hovered_exported {
                            output
                                .response
                                .clone()
                                .on_hover_text_at_pointer("Exported Android component");
                        }
                        self.link_tooltip
                            .show(ui, editor_id, output.galley_pos, hovered_link);
                        if let Some(index) = fold_clicked
                            && let Some(fold) = &mut self.metadata_fold
                        {
                            let before = fold.clone();
                            fold.folds[index].expanded = !fold.folds[index].expanded;
                            let selected = previous_selection.and_then(|range| {
                                let start = before.display_to_source(range.primary.index)?;
                                let end = before.display_to_source(range.secondary.index)?;
                                Some(egui::text::CCursorRange::two(
                                    egui::text::CCursor::new(fold.source_to_display(start)),
                                    egui::text::CCursor::new(fold.source_to_display(end)),
                                ))
                            });
                            output.state.cursor.set_char_range(selected.or_else(|| {
                                Some(egui::text::CCursorRange::one(egui::text::CCursor::new(
                                    fold.source_to_display(fold.folds[index].chars.start),
                                )))
                            }));
                            output.state.clone().store(ui.ctx(), editor_id);
                            self.clicked_word = None;
                            self.selection_key = None;
                            if self
                                .highlight
                                .as_ref()
                                .is_some_and(|range| fold.folds[index].overlaps(range))
                                && fold.folds[index].collapsed()
                            {
                                self.highlight = None;
                            }
                            if fold.folds[index].expanded
                                && let Some(range) = self
                                    .original_search_match
                                    .clone()
                                    .filter(|range| fold.folds[index].overlaps(range))
                            {
                                self.navigation_position = range.start;
                                self.jump = Some(range.start);
                                self.highlight = Some(range);
                            }
                            self.cache = None;
                        }
                    });
                });
            });
        self.document_body_rect = Some(document_body.response.rect.intersect(ui.clip_rect()));
        clicked
    }

    fn source_menu(&mut self, ui: &mut egui::Ui, clicked: &mut Option<usize>) {
        // Popup text follows the interface theme, independently of code colors.
        ui.visuals_mut().override_text_color = None;
        #[cfg(test)]
        self.menu_items.clear();
        ui.weak("Navigation");
        let go = ui.add_enabled(
                                self.menu_link.is_some(),
                                egui::Button::new("Go to declaration"),
                            ).on_disabled_hover_text("Select a linked symbol. For fallback methods, exact references are available under Original DEX.");
        #[cfg(test)]
        self.menu_items
            .push(("Go to declaration".into(), go.rect, go.enabled()));
        if go.clicked() {
            *clicked = self.menu_link.as_ref().map(|link| link.start);
            ui.close_menu();
        }
        ui.separator();
        ui.weak("X-Refs");
        let usages = ui.add_enabled(
            self.usages_enabled
                && self
                    .menu_link
                    .as_ref()
                    .is_some_and(|link| !link.label.starts_with(rdx::resource_table::PREFIX)),
            egui::Button::new("Find usages"),
        );
        #[cfg(test)]
        self.menu_items
            .push(("Find usages".into(), usages.rect, usages.enabled()));
        if usages.clicked() {
            self.usages_requested = self.menu_link.as_ref().map(|link| link.start);
            ui.close_menu();
        }
        let subclasses = ui.add_enabled(
                                self.usages_enabled && self.menu_link.as_ref()
                                    .is_some_and(|link| !link.label.contains(['(', ':'])),
                                egui::Button::new("Find direct subclasses"),
                            ).on_hover_text("Find classes whose immediate superclass is this type; excludes grandchildren and interface implementations.");
        #[cfg(test)]
        self.menu_items.push((
            "Find direct subclasses".into(),
            subclasses.rect,
            subclasses.enabled(),
        ));
        if subclasses.clicked() {
            self.subclasses_requested = self.menu_link.as_ref().map(|link| link.start);
            ui.close_menu();
        }
        let implementations = ui.add_enabled(
                                self.usages_enabled && self.menu_link.as_ref().is_some_and(|link|
                                    !link.label.contains(':') && !link.label.contains(".<init>(") && !link.label.contains(".<clinit>(")),
                                egui::Button::new("Find implementations"),
                            ).on_hover_text("Find concrete implementing classes or overriding method declarations across the loaded hierarchy.");
        #[cfg(test)]
        self.menu_items.push((
            "Find implementations".into(),
            implementations.rect,
            implementations.enabled(),
        ));
        if implementations.clicked() {
            self.implementations_requested = self.menu_link.as_ref().map(|link| link.start);
            ui.close_menu();
        }
        let method_enabled = self.usages_enabled
            && self.menu_link.as_ref().is_some_and(|link| {
                link.label.contains('(') && !link.label.starts_with(rdx::resource_table::PREFIX)
            });
        ui.add_enabled_ui(method_enabled, |ui| {
            let submenu = ui.menu_button("Method references", |ui| {
                let graph_action = ui.button("Call graph…");
                #[cfg(test)]
                self.menu_items.push((
                    "Call graph…".into(),
                    graph_action.rect,
                    graph_action.enabled(),
                ));
                if graph_action.clicked() {
                    self.call_graph_requested = self.menu_link.as_ref().map(|link| link.start);
                    ui.close_menu();
                }
                for (label, callers) in [("Callers", true), ("Callees", false)] {
                    let response = ui.button(label);
                    #[cfg(test)]
                    self.menu_items
                        .push((label.into(), response.rect, response.enabled()));
                    if response.clicked() {
                        self.method_xrefs_requested =
                            self.menu_link.as_ref().map(|link| (link.start, callers));
                        ui.close_menu();
                    }
                }
            });
            #[cfg(test)]
            self.menu_items.push((
                "Method references".into(),
                submenu.response.rect,
                submenu.response.enabled(),
            ));
            #[cfg(not(test))]
            let _ = submenu;
        });
        ui.separator();
        ui.weak("Copy");
        let symbol = ui.add_enabled(
            self.menu_link.is_some(),
            egui::Button::new("Copy symbol name"),
        );
        #[cfg(test)]
        self.menu_items
            .push(("Copy symbol name".into(), symbol.rect, symbol.enabled()));
        if symbol.clicked() {
            if let Some(link) = &self.menu_link {
                ui.ctx().copy_text(link.label.clone());
            }
            ui.close_menu();
        }
        let snippet = self
            .menu_link
            .as_ref()
            .and_then(|link| rdx::frida_snippet::for_method(&link.label));
        let frida = ui.add_enabled(
            snippet.is_some(),
            egui::Button::new("Copy as Frida snippet"),
        );
        #[cfg(test)]
        self.menu_items
            .push(("Copy as Frida snippet".into(), frida.rect, frida.enabled()));
        if frida.clicked() {
            if let Some(snippet) = snippet {
                ui.ctx().copy_text(snippet);
            }
            ui.close_menu();
        }
        ui.separator();
        let selection = ui.add_enabled(
            self.menu_selection.is_some(),
            egui::Button::new("Copy selection"),
        );
        #[cfg(test)]
        self.menu_items
            .push(("Copy selection".into(), selection.rect, selection.enabled()));
        if selection.clicked() {
            if let Some(range) = &self.menu_selection {
                ui.ctx().copy_text(self.copy_display_range(range.clone()));
            }
            ui.close_menu();
        }
        let export = ui.button("Export…");
        #[cfg(test)]
        self.menu_items
            .push(("Export…".into(), export.rect, export.enabled()));
        if export.clicked() {
            self.export_requested = true;
            ui.close_menu();
        }
        let source = ui.button("Copy source");
        #[cfg(test)]
        self.menu_items
            .push(("Copy source".into(), source.rect, source.enabled()));
        if source.clicked() {
            ui.ctx().copy_text(self.clipboard_source());
            ui.close_menu();
        }
    }
    pub fn document_body_rect(&self) -> Option<egui::Rect> {
        self.document_body_rect
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn actual_class_names_keep_engine_offsets_through_folds_find_and_reload() {
        use super::*;
        let raw = "package X;\nimport a.A;\nimport b.B;\n// é\nclass _rdx_30527453 {\n  _rdx_30527453() { target(); }\n}";
        let mut links = Vec::new();
        for ((byte, _), label) in raw
            .match_indices("_rdx_")
            .zip(["X.0RtS", "X.0RtS.<init>()V"])
        {
            let start = raw[..byte].chars().count();
            links.push(CodeLink {
                start,
                end: start + 13,
                label: label.into(),
            });
        }
        let call = raw[..raw.find("target").unwrap()].chars().count();
        links.push(CodeLink {
            start: call,
            end: call + 6,
            label: "X.0RtS.target()V".into(),
        });
        let mut doc = CodeDocument::new(raw.into(), "java");
        doc.jump_to_range(call, call + 6).unwrap();
        doc.set_links(links.clone());
        assert_eq!(doc.text(), raw);
        assert!(doc.display_text().contains("class 0RtS {"));
        assert!(doc.display_text().contains("0RtS() { target();"));
        assert_eq!(doc.clipboard_source(), raw.replace("_rdx_30527453", "0RtS"));
        assert_eq!(doc.navigation_position(), call);
        assert_eq!(
            doc.copy_source_range(doc.highlight.clone().unwrap()),
            "target"
        );
        for link in &links {
            doc.jump_to_range(link.start, link.end).unwrap();
            let shown = doc.highlight.clone().unwrap();
            assert_eq!(doc.navigation_position(), link.start);
            assert_eq!(doc.names.original(shown.start), link.start);
            assert_eq!(doc.names.original(shown.end), link.end);
            assert_eq!(
                doc.link_at(doc.navigation_position()).unwrap().label,
                link.label
            );
            assert_eq!(
                doc.copy_source_range(shown),
                if link.start == call { "target" } else { "0RtS" }
            );
        }
        doc.find.query = "0RtS".into();
        doc.update_find();
        assert_eq!(doc.find.total, 2);
        doc.step_find(false);
        assert_eq!(doc.navigation_position(), links[1].start);
        doc.page_out_source().unwrap();
        assert_eq!(doc.text(), raw);
        assert!(doc.display_text().contains("class 0RtS"));
        assert!(doc.refresh_search_source(raw.into(), links.clone()));
        assert_eq!(doc.navigation_position(), links[1].start);
    }

    #[test]
    fn memory_paging_preserves_text_links_find_folds_and_selection() {
        use super::*;
        let source =
            Arc::new("import a.A;\nimport b.B;\nclass Café { String value; }\n".repeat(1000));
        let links = Arc::new(vec![CodeLink {
            start: 7,
            end: 10,
            label: "a.A".into(),
        }]);
        let mut doc = CodeDocument::from_shared(source.clone(), links.clone(), "java");
        assert!(
            matches!(&doc.source, rdx::source_text::SourceText::Heap(s) if Arc::ptr_eq(s, &source))
        );
        assert!(Arc::ptr_eq(&doc.links, &links));
        doc.find.query = "Café".into();
        doc.update_find();
        doc.jump_to_range(7, 10).unwrap();
        let position = doc.navigation_position();
        let selected = doc.highlight.clone();
        let folds = format!("{:?}", doc.metadata_fold);
        let before = doc.source_bytes();
        assert!(doc.page_out_source().unwrap());
        assert_eq!(doc.text(), source.as_str());
        assert_eq!(doc.navigation_position(), position);
        assert_eq!(doc.highlight, selected);
        assert_eq!(format!("{:?}", doc.metadata_fold), folds);
        assert_eq!(doc.link_at(7).unwrap().label, "a.A");
        assert_eq!(doc.find_ranges().count(), 1000);
        assert!(before - doc.source_bytes() >= source.len());
        assert!(!doc.page_out_source().unwrap());
        // Rendering and copying continue to read the original UTF-8 text.
        assert!(!doc.job(CodeTheme::Ocean, 14.0).text.is_empty());
        assert_eq!(doc.text().to_owned(), *source);
    }
    #[test]
    fn cached_glyphs_follow_replaced_font_atlas_at_unchanged_scale() {
        use super::*;
        let context = egui::Context::default();
        let source = "class Demo { String name = \"café\"; }\n";
        let mut doc = CodeDocument::new(source.into(), "java");
        let render = |doc: &mut CodeDocument, max_texture_side| {
            let _ = context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(640.0, 480.0),
                    )),
                    max_texture_side: Some(max_texture_side),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 12.0);
                    });
                },
            );
        };
        render(&mut doc, 2048);
        let old_galley = doc.cache.as_ref().unwrap().galley.clone();
        let old_atlas = doc.cache.as_ref().unwrap().font_atlas.clone();
        let old_scale = doc.cache.as_ref().unwrap().pixels_per_point;
        render(&mut doc, 2048);
        assert!(Arc::ptr_eq(
            &old_galley,
            &doc.cache.as_ref().unwrap().galley
        ));

        // egui replaces its atlas when the backend's texture limit changes.
        // Theme, point size, scale, content and wrapping remain identical.
        render(&mut doc, 4096);
        let cache = doc.cache.as_ref().unwrap();
        let current_atlas = context.fonts(|fonts| Arc::downgrade(&fonts.texture_atlas()));
        assert!(!old_atlas.ptr_eq(&current_atlas));
        assert!(cache.font_atlas.ptr_eq(&current_atlas));
        assert_eq!(cache.pixels_per_point, old_scale);
        assert!(!Arc::ptr_eq(&old_galley, &cache.galley));
        let fresh = context.fonts(|fonts| fonts.layout_job((*cache.galley.job).clone()));
        assert!(Arc::ptr_eq(&fresh, &cache.galley));
        assert_eq!(cache.galley.job.text, source);
    }

    #[test]
    fn dragging_selection_scrolls_both_edges_with_stationary_pointer_and_copies_hidden_text() {
        use super::*;
        for wrap in [false, true] {
            for upwards in [false, true] {
                let source: String = (0..160)
                    .map(|line| {
                        format!("line_{line:03} αβ a fairly long line of source text to wrap\n")
                    })
                    .collect();
                let context = egui::Context::default();
                let mut doc = CodeDocument::new(source.clone(), "java");
                doc.set_word_wrap(wrap);
                let mut frame = 0;
                let mut render = |doc: &mut CodeDocument, events| {
                    frame += 1;
                    context.run(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(
                                egui::Pos2::ZERO,
                                egui::vec2(340.0, 240.0),
                            )),
                            time: Some(frame as f64 / 60.0),
                            events,
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                doc.show(ui, CodeTheme::Ocean, 14.0);
                            });
                        },
                    )
                };
                render(&mut doc, vec![]);
                if upwards {
                    let target = source[..source.find("line_080").unwrap()].chars().count();
                    doc.jump_to(target).unwrap();
                    render(&mut doc, vec![]);
                    render(&mut doc, vec![]);
                }
                let visible = doc.last_editor_visible_rect.unwrap();
                let start = egui::pos2(visible.left() + 40.0, visible.center().y);
                let button = |pos, pressed| egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                render(
                    &mut doc,
                    vec![egui::Event::PointerMoved(start), button(start, true)],
                );
                let id = doc.last_editor_id.unwrap();
                let selection = || {
                    egui::text_edit::TextEditState::load(&context, id)
                        .unwrap()
                        .cursor
                        .char_range()
                        .unwrap()
                };
                let anchor = selection().secondary.index;
                let edge = egui::pos2(
                    start.x,
                    if upwards {
                        visible.top() - 30.0
                    } else {
                        visible.bottom() + 30.0
                    },
                );
                let original_y = doc.last_galley_pos.unwrap().y;
                render(&mut doc, vec![egui::Event::PointerMoved(edge)]);
                let first_endpoint = selection().primary.index;
                for _ in 0..45 {
                    render(&mut doc, vec![]);
                }
                let extended = selection();
                assert_eq!(extended.secondary.index, anchor, "drag anchor changed");
                if upwards {
                    assert!(
                        doc.last_galley_pos.unwrap().y > original_y + 100.0,
                        "up scroll failed wrap={wrap}"
                    );
                    assert!(
                        extended.primary.index < first_endpoint,
                        "up selection stopped"
                    );
                } else {
                    assert!(
                        doc.last_galley_pos.unwrap().y < original_y - 100.0,
                        "down scroll failed wrap={wrap}"
                    );
                    assert!(
                        extended.primary.index > first_endpoint,
                        "down selection stopped"
                    );
                }
                render(&mut doc, vec![button(edge, false)]);
                render(&mut doc, vec![]);
                let stopped_y = doc.last_galley_pos.unwrap().y;
                let stopped = selection();
                for _ in 0..8 {
                    render(&mut doc, vec![]);
                }
                assert_eq!(selection(), stopped, "selection moved after release");
                assert!(
                    (doc.last_galley_pos.unwrap().y - stopped_y).abs() < 0.1,
                    "scroll continued after release"
                );
                let copied = render(&mut doc, vec![egui::Event::Copy]);
                let [start, end] = stopped.sorted();
                let expected: String = source
                    .chars()
                    .skip(start.index)
                    .take(end.index - start.index)
                    .collect();
                assert!(expected.lines().count() > 10);
                assert!(copied.platform_output.commands.iter().any(|command| matches!(command, egui::OutputCommand::CopyText(text) if text == &expected)));
            }
        }
    }

    #[test]
    fn pointer_held_outside_editor_does_not_start_autoscrolling() {
        use super::*;
        let context = egui::Context::default();
        let mut doc = CodeDocument::new("line\n".repeat(120), "java");
        let mut frame = 0;
        let mut render = |doc: &mut CodeDocument, events| {
            frame += 1;
            context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(340.0, 240.0),
                    )),
                    time: Some(frame as f64 / 60.0),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        render(&mut doc, vec![]);
        let original = doc.last_galley_pos.unwrap();
        let outside = egui::pos2(2.0, 238.0);
        render(
            &mut doc,
            vec![
                egui::Event::PointerMoved(outside),
                egui::Event::PointerButton {
                    pos: outside,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        for _ in 0..45 {
            render(&mut doc, vec![]);
        }
        assert_eq!(doc.last_galley_pos.unwrap(), original);
    }

    #[test]
    fn kotlin_metadata_row_clicks_and_search_jump_preserve_full_source() {
        use super::*;
        let source = "import kotlin.Metadata;\n@Metadata(d1 = {\"α\",\n \"β\"}, d2 = {\"secret\"})\nclass Example {}\n";
        let context = egui::Context::default();
        let mut doc = CodeDocument::new(source.into(), "java");
        let render = |doc: &mut CodeDocument, time, events| {
            context.run(
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(&mut doc, 0.0, vec![]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].collapsed());
        assert!(
            doc.cache
                .as_ref()
                .unwrap()
                .galley
                .job
                .text
                .contains(metadata_fold::SUMMARY)
        );
        assert_eq!(doc.text(), source);
        let fold = &doc.metadata_fold.as_ref().unwrap().folds[0];
        let glyph = doc
            .cache
            .as_ref()
            .unwrap()
            .galley
            .pos_from_ccursor(egui::text::CCursor::new(fold.summary_chars().start + 3));
        let point = doc.last_galley_pos.unwrap() + egui::vec2(glyph.center().x, glyph.center().y);
        render(
            &mut doc,
            0.1,
            vec![egui::Event::PointerMoved(point), button(point, true)],
        );
        render(&mut doc, 0.2, vec![button(point, false)]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].expanded);
        render(&mut doc, 0.3, vec![]);
        assert_eq!(doc.cache.as_ref().unwrap().galley.job.text, source);
        let fold = &doc.metadata_fold.as_ref().unwrap().folds[0];
        let glyph = doc
            .cache
            .as_ref()
            .unwrap()
            .galley
            .pos_from_ccursor(egui::text::CCursor::new(fold.chars.start + 3));
        let point = doc.last_galley_pos.unwrap() + egui::vec2(glyph.center().x, glyph.center().y);
        render(
            &mut doc,
            0.4,
            vec![egui::Event::PointerMoved(point), button(point, true)],
        );
        render(&mut doc, 0.5, vec![button(point, false)]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].collapsed());
        let start = source[..source.find("secret").unwrap()].chars().count();
        doc.jump_to_range(start, start + 6).unwrap();
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].expanded);
        assert_eq!(doc.highlight, Some(start..start + 6));
        assert_eq!(doc.text(), source);
    }

    #[test]
    fn imports_row_clicks_and_search_jump_preserve_full_source() {
        use super::*;
        let source = "import example.secret;\nimport example.Other;\nclass Example {}\n";
        let context = egui::Context::default();
        let mut doc = CodeDocument::new(source.into(), "java");
        let render = |doc: &mut CodeDocument, time, events| {
            context.run(
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(&mut doc, 0.0, vec![]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].collapsed());
        assert!(
            doc.cache
                .as_ref()
                .unwrap()
                .galley
                .job
                .text
                .contains("imports (2)")
        );
        assert_eq!(doc.text(), source);
        let fold = &doc.metadata_fold.as_ref().unwrap().folds[0];
        let glyph = doc
            .cache
            .as_ref()
            .unwrap()
            .galley
            .pos_from_ccursor(egui::text::CCursor::new(fold.summary_chars().start + 3));
        let point = doc.last_galley_pos.unwrap() + egui::vec2(glyph.center().x, glyph.center().y);
        render(
            &mut doc,
            0.1,
            vec![egui::Event::PointerMoved(point), button(point, true)],
        );
        render(&mut doc, 0.2, vec![button(point, false)]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].expanded);
        render(&mut doc, 0.3, vec![]);
        assert_eq!(doc.cache.as_ref().unwrap().galley.job.text, source);
        let fold = &doc.metadata_fold.as_ref().unwrap().folds[0];
        let glyph = doc
            .cache
            .as_ref()
            .unwrap()
            .galley
            .pos_from_ccursor(egui::text::CCursor::new(fold.chars.start + 3));
        let point = doc.last_galley_pos.unwrap() + egui::vec2(glyph.center().x, glyph.center().y);
        render(
            &mut doc,
            0.4,
            vec![egui::Event::PointerMoved(point), button(point, true)],
        );
        render(&mut doc, 0.5, vec![button(point, false)]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].collapsed());
        let start = source[..source.find("secret").unwrap()].chars().count();
        doc.jump_to_range(start, start + 6).unwrap();
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].expanded);
        assert_eq!(doc.highlight, Some(start..start + 6));
        assert_eq!(doc.text(), source);
    }

    #[test]
    fn nested_metadata_row_clicks_independently_of_outer_annotation() {
        use super::*;
        let source = "import kotlin.Metadata;\n@Metadata(d1={\"outer\"})\nclass Example {\n    @Metadata(d1={\"α\",\n \"secret\"})\n    class Inner {}\n}\n";
        let context = egui::Context::default();
        let mut doc = CodeDocument::new(source.into(), "java");
        let render = |doc: &mut CodeDocument, time, events| {
            context.run(
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(&mut doc, 0.0, vec![]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[1].collapsed());
        assert!(
            doc.cache
                .as_ref()
                .unwrap()
                .galley
                .job
                .text
                .contains(metadata_fold::SUMMARY)
        );
        assert_eq!(doc.text(), source);
        let fold = &doc.metadata_fold.as_ref().unwrap().folds[1];
        let glyph = doc
            .cache
            .as_ref()
            .unwrap()
            .galley
            .pos_from_ccursor(egui::text::CCursor::new(
                doc.source_to_display(fold.chars.start) + 3,
            ));
        let point = doc.last_galley_pos.unwrap() + egui::vec2(glyph.center().x, glyph.center().y);
        render(
            &mut doc,
            0.1,
            vec![egui::Event::PointerMoved(point), button(point, true)],
        );
        render(&mut doc, 0.2, vec![button(point, false)]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[1].expanded);
        render(&mut doc, 0.3, vec![]);
        assert!(
            doc.cache
                .as_ref()
                .unwrap()
                .galley
                .job
                .text
                .contains("secret")
        );
        assert!(doc.metadata_fold.as_ref().unwrap().folds[0].collapsed());
        let fold = &doc.metadata_fold.as_ref().unwrap().folds[1];
        let glyph = doc
            .cache
            .as_ref()
            .unwrap()
            .galley
            .pos_from_ccursor(egui::text::CCursor::new(
                doc.source_to_display(fold.chars.start) + 3,
            ));
        let point = doc.last_galley_pos.unwrap() + egui::vec2(glyph.center().x, glyph.center().y);
        render(
            &mut doc,
            0.4,
            vec![egui::Event::PointerMoved(point), button(point, true)],
        );
        render(&mut doc, 0.5, vec![button(point, false)]);
        assert!(doc.metadata_fold.as_ref().unwrap().folds[1].collapsed());
        let start = source[..source.find("secret").unwrap()].chars().count();
        doc.jump_to_range(start, start + 6).unwrap();
        assert!(doc.metadata_fold.as_ref().unwrap().folds[1].expanded);
        assert_eq!(doc.highlight, Some(start..start + 6));
        assert_eq!(doc.text(), source);
    }

    #[test]
    fn copying_collapsed_imports_and_metadata_uses_original_source() {
        use super::*;
        let source = "import kotlin.Metadata;\nimport java.util.List;\n@Metadata(d1={\"private payload\"})\nclass Test {\n @Metadata(d1={\"nested payload α😀\"})\n class Inner {}\n}\n";
        let context = egui::Context::default();
        let mut doc = CodeDocument::new(source.into(), "java");
        let render = |doc: &mut CodeDocument, time, events| {
            context.run(
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        render(&mut doc, 0.0, vec![]);
        let id = doc.last_editor_id.unwrap();
        context.memory_mut(|memory| memory.request_focus(id));
        let mut state = egui::text_edit::TextEditState::load(&context, id).unwrap();
        let display_len = doc.cache.as_ref().unwrap().galley.job.text.chars().count();
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::two(
                egui::text::CCursor::new(0),
                egui::text::CCursor::new(display_len),
            )));
        state.store(&context, id);
        let output = render(&mut doc, 0.1, vec![egui::Event::Copy]);
        let copied = output
            .platform_output
            .commands
            .iter()
            .filter_map(|command| {
                if let egui::OutputCommand::CopyText(text) = command {
                    Some(text.as_str())
                } else {
                    None
                }
            })
            .next_back();
        assert_eq!(copied, Some(source));
    }

    #[test]
    fn link_after_collapsed_metadata_uses_original_scalar_offset() {
        use super::*;
        let source = "import kotlin.Metadata;\n@Metadata(d1={\"é\",\n\"β\"})\nclass Target {}\n";
        let mut doc = CodeDocument::new(source.into(), "java");
        let start = source[..source.find("Target").unwrap()].chars().count();
        doc.set_links(vec![CodeLink {
            start,
            end: start + 6,
            label: "Target".into(),
        }]);
        let context = egui::Context::default();
        let _ = context.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                doc.show(ui, CodeTheme::Ocean, 14.0);
            });
        });
        let galley = &doc.cache.as_ref().unwrap().galley;
        let position = doc.source_to_display(start + 2);
        let a = galley.pos_from_ccursor(egui::text::CCursor::new(position));
        let b = galley.pos_from_ccursor(egui::text::CCursor::new(position + 1));
        let pointer = egui::vec2((a.left() + b.left()) / 2.0, a.center().y);
        assert_eq!(doc.link_at_pointer(galley, pointer).unwrap().start, start);
        let fold = &doc.metadata_fold.as_ref().unwrap().folds[0];
        let summary =
            galley.pos_from_ccursor(egui::text::CCursor::new(fold.summary_chars().start + 2));
        assert!(
            doc.link_at_pointer(galley, egui::vec2(summary.center().x, summary.center().y))
                .is_none()
        );
    }

    #[test]
    fn wrapped_metadata_summary_keeps_following_source_line_number() {
        use super::*;
        let source =
            "import kotlin.Metadata;\n@Metadata(d1={\n\"one\",\n\"two\"})\nclass Next {}\n";
        let mut doc = CodeDocument::new(source.into(), "java");
        doc.set_word_wrap(true);
        let context = egui::Context::default();
        let output = context.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(245.0, 500.0),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    doc.show(ui, CodeTheme::Ocean, 14.0);
                });
            },
        );
        let galley = &doc.cache.as_ref().unwrap().galley;
        assert!(
            galley
                .rows
                .iter()
                .any(|row| !row.ends_with_newline && !row.glyphs.is_empty()),
            "summary should wrap"
        );
        let shapes = painted_shapes(&output);
        let painted: Vec<_> = shapes
            .iter()
            .filter_map(|shape| {
                if let egui::Shape::Text(text) = &shape.shape {
                    Some(text.galley.job.text.as_str())
                } else {
                    None
                }
            })
            .collect();
        assert!(
            painted.contains(&"5"),
            "next source line number absent: {painted:?}"
        );
    }

    fn painted_shapes(output: &egui::FullOutput) -> Vec<egui::epaint::ClippedShape> {
        fn append(
            shape: &egui::Shape,
            clip: egui::Rect,
            out: &mut Vec<egui::epaint::ClippedShape>,
        ) {
            if let egui::Shape::Vec(shapes) = shape {
                for shape in shapes {
                    append(shape, clip, out);
                }
            } else {
                out.push(egui::epaint::ClippedShape {
                    clip_rect: clip,
                    shape: shape.clone(),
                });
            }
        }
        let mut shapes = vec![];
        for shape in &output.shapes {
            append(&shape.shape, shape.clip_rect, &mut shapes);
        }
        shapes
    }

    #[test]
    fn screenshot_hides_selection_paint_and_restores_it_without_changing_range() {
        for theme in CodeTheme::ALL {
            for range in [6..12, 6..24] {
                let context = egui::Context::default();
                let mut doc = CodeDocument::new("class Target {}\nTarget next;\n".into(), "java");
                let render = |doc: &mut CodeDocument, paint_selection| {
                    context.run(egui::RawInput::default(), |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            doc.show_with_selection(ui, theme, 14.0, paint_selection);
                        });
                    })
                };
                render(&mut doc, true);
                let id = doc.last_editor_id.unwrap();
                let selected = Some(egui::text::CCursorRange::two(
                    egui::text::CCursor::new(range.start),
                    egui::text::CCursor::new(range.end),
                ));
                let mut state = egui::text_edit::TextEditState::load(&context, id).unwrap();
                state.cursor.set_char_range(selected);
                state.store(&context, id);
                context.memory_mut(|memory| memory.request_focus(id));
                let color = if theme.is_light() {
                    Color32::from_rgb(180, 211, 221)
                } else {
                    Color32::from_rgb(62, 83, 112)
                };
                let selection_is_painted = |output: &egui::FullOutput| {
                    painted_shapes(output).iter().any(|shape| {
                        matches!(&shape.shape,
                        egui::Shape::Text(text) if text.galley.rows.iter().any(|row|
                            row.visuals.mesh.vertices.iter().any(|vertex| vertex.color == color)))
                    })
                };
                assert!(selection_is_painted(&render(&mut doc, true)));
                // Cover the release frame and delayed capture frames with the same galley cache.
                for _ in 0..3 {
                    assert!(!selection_is_painted(&render(&mut doc, false)), "{theme:?}");
                    assert_eq!(
                        egui::text_edit::TextEditState::load(&context, id)
                            .unwrap()
                            .cursor
                            .char_range(),
                        selected
                    );
                }
                assert!(selection_is_painted(&render(&mut doc, true)));
                assert_eq!(
                    egui::text_edit::TextEditState::load(&context, id)
                        .unwrap()
                        .cursor
                        .char_range(),
                    selected
                );
            }
        }
    }

    #[test]
    fn jump_markers_are_under_selection_and_clear_on_other_line_in_every_theme() {
        for theme in CodeTheme::ALL {
            let context = egui::Context::default();
            let mut doc =
                CodeDocument::new("// header\nclass Target {}\nnext line\n".into(), "java");
            doc.jump_to_range(16, 22).unwrap();
            let render = |doc: &mut CodeDocument, events| {
                context.run(
                    egui::RawInput {
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            doc.show(ui, theme, 14.0);
                        });
                    },
                )
            };
            render(&mut doc, vec![]);
            let id = doc.last_editor_id.unwrap();
            let mut state = egui::text_edit::TextEditState::load(&context, id).unwrap();
            state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::two(
                    egui::text::CCursor::new(16),
                    egui::text::CCursor::new(22),
                )));
            state.store(&context, id);
            context.memory_mut(|memory| memory.request_focus(id));
            let output = render(&mut doc, vec![]);
            let shapes = painted_shapes(&output);
            let jump = shapes
                .iter()
                .position(|shape| {
                    matches!(&shape.shape,
                egui::Shape::Rect(rect) if rect.fill == super::jump_tint(theme))
                })
                .unwrap();
            let selection_color = if theme.is_light() {
                Color32::from_rgb(180, 211, 221)
            } else {
                Color32::from_rgb(62, 83, 112)
            };
            let selection = shapes
                .iter()
                .position(|shape| {
                    matches!(&shape.shape,
                egui::Shape::Text(text) if text.galley.rows.iter().any(|row|
                            row.visuals.mesh.vertices.iter().any(|vertex| vertex.color == selection_color)))
                })
                .unwrap();
            assert!(
                jump < selection,
                "selection must paint over jump: {theme:?}"
            );
            assert!(shapes.iter().any(|shape| matches!(&shape.shape,
                egui::Shape::Rect(rect) if rect.fill == super::jump_gutter_tint(theme)
                    && rect.rect.width() > 14.0 && rect.rect.height() >= 14.0)));
            assert!(
                doc.highlight.is_some(),
                "same-line selection preserves destination"
            );
            let output = render(
                &mut doc,
                vec![egui::Event::Key {
                    key: egui::Key::ArrowDown,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
            assert!(
                doc.highlight.is_none(),
                "other line clears destination: {theme:?}"
            );
            assert!(
                !painted_shapes(&output)
                    .iter()
                    .any(|shape| matches!(&shape.shape,
                egui::Shape::Rect(rect) if rect.fill == super::jump_gutter_tint(theme)
                    || rect.fill == super::jump_tint(theme)))
            );
        }
    }

    #[test]
    fn search_jump_survives_pointer_held_outside_editor_until_local_navigation() {
        let context = egui::Context::default();
        let source = "first line\nsecond target\nthird line\n";
        let mut doc = CodeDocument::new(source.into(), "java");
        let target = source.find("target").unwrap();
        let render = |doc: &mut CodeDocument, events| {
            context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(800.0, 400.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        render(&mut doc, vec![]);
        let id = doc.last_editor_id.unwrap();
        let mut state = egui::text_edit::TextEditState::load(&context, id).unwrap();
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::one(
                egui::text::CCursor::new(0),
            )));
        state.store(&context, id);
        context.memory_mut(|memory| memory.request_focus(id));
        doc.jump_to_range(target, target + "target".len()).unwrap();

        let outside = egui::pos2(2.0, 2.0);
        let press = egui::Event::PointerButton {
            pos: outside,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        };
        render(&mut doc, vec![egui::Event::PointerMoved(outside), press]);
        context.memory_mut(|memory| memory.request_focus(id));
        let output = render(&mut doc, vec![]);
        assert_eq!(doc.highlight, Some(target..target + 6));
        assert!(
            painted_shapes(&output)
                .iter()
                .any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(rect) if rect.fill == super::jump_gutter_tint(CodeTheme::Ocean)))
        );

        render(
            &mut doc,
            vec![egui::Event::PointerButton {
                pos: outside,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        let third = source.find("third").unwrap();
        let glyph = doc
            .cache
            .as_ref()
            .unwrap()
            .galley
            .pos_from_ccursor(egui::text::CCursor::new(third));
        let point = doc.last_galley_pos.unwrap() + glyph.center().to_vec2();
        let button = |pressed| egui::Event::PointerButton {
            pos: point,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut doc,
            vec![egui::Event::PointerMoved(point), button(true)],
        );
        render(&mut doc, vec![button(false)]);
        assert!(
            doc.highlight.is_none(),
            "clicking another editor line clears the jump"
        );
    }

    #[test]
    fn fresh_search_result_keeps_jump_through_enter_and_copy_shortcuts() {
        let context = egui::Context::default();
        let render = |doc: &mut CodeDocument, events| {
            context.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::QuietLight, 14.0);
                    });
                },
            )
        };
        let mut previous = CodeDocument::new("old cursor\nother line\n".into(), "java");
        render(&mut previous, vec![]);
        let old_editor = previous.last_editor_id.unwrap();
        context.memory_mut(|memory| memory.request_focus(old_editor));

        let mut result = CodeDocument::new("first line\nsearch target\n".into(), "java");
        assert_eq!(result.last_navigation_cursor, None);
        result.jump_to_range(18, 24).unwrap();
        let key = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        render(
            &mut result,
            vec![key(egui::Key::Enter, egui::Modifiers::NONE)],
        );
        context.memory_mut(|memory| memory.request_focus(old_editor));
        let output = render(&mut result, vec![key(egui::Key::C, egui::Modifiers::CTRL)]);
        assert_eq!(result.highlight, Some(18..24));
        assert!(painted_shapes(&output).iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(rect) if rect.fill == super::jump_gutter_tint(CodeTheme::QuietLight))));
    }

    #[test]
    fn selected_word_highlights_other_occurrences_with_fonts_and_wrapping() {
        let context = egui::Context::default();
        crate::code_fonts::install(&context);
        let source = format!("café caféteria\n{}café\ncafé", "word ".repeat(30));
        let mut doc = super::CodeDocument::new(source, "java");
        doc.set_word_wrap(true);
        let render = |doc: &mut super::CodeDocument| {
            context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(420.0, 700.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, super::CodeTheme::QuietLight, 14.0);
                    });
                },
            )
        };
        for font in crate::code_fonts::CodeFont::ALL {
            doc.set_code_font(font);
            render(&mut doc);
            let id = doc.last_editor_id.unwrap();
            let mut state = egui::text_edit::TextEditState::load(&context, id).unwrap();
            state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::two(
                    egui::text::CCursor::new(0),
                    egui::text::CCursor::new(4),
                )));
            state.store(&context, id);
            let output = render(&mut doc);
            assert_eq!(doc.selection_occurrences.len(), 3);
            assert_eq!(
                doc.cache.as_ref().unwrap().galley.job.sections[0]
                    .format
                    .font_id,
                font.font_id(14.0)
            );
            let tint = egui::Color32::from_rgba_unmultiplied(40, 120, 180, 45);
            let marks = painted_shapes(&output)
                .into_iter()
                .filter(|s| matches!(&s.shape, egui::Shape::Rect(rect) if rect.fill == tint))
                .count();
            assert_eq!(marks, 2, "other whole words should be visibly marked");
            let mut state = egui::text_edit::TextEditState::load(&context, id).unwrap();
            state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::one(
                    egui::text::CCursor::new(1),
                )));
            state.store(&context, id);
            render(&mut doc);
            assert!(doc.selection_occurrences.is_empty());
        }
    }
    #[test]
    fn exported_component_highlight_tracks_unicode_wrapping_and_themes() {
        let name = "sample.AVeryLongExportedComponentName";
        let source =
            format!("<!-- 🦀 -->\n<activity android:name=\"{name}\" android:exported=\"true\"/>");
        let start = source[..source.find(name).unwrap()].chars().count();
        let range = start..start + name.chars().count();
        for theme in CodeTheme::ALL {
            for wrap in [false, true] {
                let mut doc = CodeDocument::new(source.clone(), "xml");
                doc.set_word_wrap(wrap);
                doc.set_links(vec![CodeLink {
                    start: range.start,
                    end: range.end,
                    label: name.into(),
                }]);
                doc.set_exported_components(vec![
                    range.clone(),
                    range.clone(),
                    0..0,
                    0..usize::MAX,
                ]);
                assert_eq!(doc.exported_components, vec![range.clone()]);
                let context = egui::Context::default();
                let output = context.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(260.0, 500.0),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            doc.show(ui, theme, 14.0);
                        });
                    },
                );
                let painted: Vec<_> = painted_shapes(&output)
                    .into_iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::epaint::Shape::Rect(rect)
                            if rect.fill == super::exported_component_tint(theme) =>
                        {
                            Some(rect.clone())
                        }
                        _ => None,
                    })
                    .collect();
                assert!(!painted.is_empty(), "{theme:?}, wrap={wrap}");
                assert!(painted.iter().all(|rect| rect.rect.width() > 0.0));
                if wrap {
                    assert!(painted.len() > 1, "long name should wrap");
                }
                assert_eq!(doc.link_at(start).unwrap().label, name);
                assert_eq!(doc.text(), source);
                doc.set_links(vec![]);
                assert_eq!(
                    doc.exported_components,
                    vec![range.clone()],
                    "highlight is independent of available classes"
                );
            }
        }
    }

    #[test]
    fn exported_highlights_remain_visible_after_full_document_jumps() {
        let prefix = "\n".repeat(6_000);
        let mut doc = CodeDocument::new(format!("{prefix}sample.Target"), "xml");
        doc.set_exported_components(std::iter::once(6_000..6_013).collect());
        let ctx = egui::Context::default();
        let draw = |doc: &mut CodeDocument| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    doc.show(ui, CodeTheme::Ocean, 14.0);
                });
            })
        };
        let count = |out: &egui::FullOutput| {
            painted_shapes(out).into_iter().filter(|shape| matches!(&shape.shape,
            egui::epaint::Shape::Rect(rect) if rect.fill == super::exported_component_tint(CodeTheme::Ocean))).count()
        };
        assert_eq!(count(&draw(&mut doc)), 0);
        doc.jump_to(6_000).unwrap();
        draw(&mut doc); // Apply the scroll request before checking the visible frame.
        let result = draw(&mut doc);

        assert_eq!(count(&result), 1);
    }

    #[test]
    fn file_find_is_literal_unicode_aware_and_cycles_both_directions() {
        let mut doc = super::CodeDocument::new("🦀 CAFÉ café a.b axb".into(), "txt");
        doc.find.query = "café".into();
        doc.update_find();
        assert_eq!(doc.find.total, 2);
        assert_eq!(doc.highlight, Some(2..6));
        doc.step_find(false);
        assert_eq!(doc.highlight, Some(7..11));
        doc.step_find(false);
        assert_eq!(doc.highlight, Some(2..6));
        doc.step_find(true);
        assert_eq!(doc.highlight, Some(7..11));
        doc.find.case_sensitive = true;
        doc.update_find();
        assert_eq!(doc.find.total, 1);
        doc.find.query = "a.b".into();
        doc.update_find();
        assert_eq!(doc.find.total, 1, "literal dots must not act as regex");
        doc.find.query = "missing".into();
        doc.update_find();
        assert_eq!(doc.find.total, 0);
        assert!(doc.highlight.is_none());
        doc.step_find(true);
    }

    #[test]
    fn file_find_numeric_resource_aliases_mix_with_literal_hashes() {
        let mut doc =
            super::CodeDocument::new("é 2130772070 R.anim.fade 2130772070".into(), "java");
        doc.set_links(vec![rdx::engine::CodeLink {
            start: 13,
            end: 24,
            label: "resource://7f010066/anim/fade".into(),
        }]);
        doc.find.query = "2130772070".into();
        doc.update_find();
        assert_eq!(doc.find.total, 3);
        assert_eq!(doc.highlight, Some(2..12));
        doc.step_find(false);
        assert_eq!(doc.highlight, Some(13..24));
        doc.step_find(false);
        assert_eq!(doc.highlight, Some(25..35));
        doc.step_find(false);
        assert_eq!(doc.highlight, Some(2..12));
        doc.step_find(true);
        assert_eq!(doc.highlight, Some(25..35));
        doc.find.query = "0X7F010066".into();
        doc.update_find();
        assert_eq!(doc.find.total, 1);
        assert_eq!(doc.highlight, Some(13..24));
    }

    #[test]
    fn file_find_reaches_the_full_document_and_refreshes_source() {
        let source = format!("{}needle", "λ\n".repeat(90_000));
        let mut doc = super::CodeDocument::new(source, "txt");
        doc.open_find();
        doc.find.query = "needle".into();
        doc.update_find();
        assert_eq!(doc.preview_start, 0);
        assert_eq!(doc.preview_end, doc.source.len());
        assert_eq!(doc.highlight, Some(180_000..180_006));
        doc.set_word_wrap(true);
        doc.refresh_search_source("🦀 needle".into(), vec![]);
        assert!(doc.word_wrap && doc.find.open);
        assert_eq!(doc.find.total, 1);
        assert_eq!(doc.highlight, Some(2..8));
    }

    #[test]
    fn wrapping_reflows_on_resize_without_changing_source_or_link_offsets() {
        let source = format!("{}sample.Target\nsecond line", "word ".repeat(35));
        let start = source.find("sample.Target").unwrap();
        let mut doc = super::CodeDocument::new(source.clone(), "java");
        doc.set_links(vec![super::CodeLink {
            start,
            end: start + 13,
            label: "sample.Target".into(),
        }]);
        doc.set_exported_components(std::iter::once(start..start + 13).collect());
        let context = egui::Context::default();
        let render = |doc: &mut super::CodeDocument, width| {
            let _ = context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 700.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, super::CodeTheme::Ocean, 14.0);
                    });
                },
            );
        };
        doc.set_word_wrap(true);
        render(&mut doc, 340.0);
        let cache = doc.cache.as_ref().unwrap();
        let narrow_rows = cache.galley.rows.len();
        assert!(narrow_rows > 2);
        assert!(cache.galley.size().x <= cache.wrap_width + 1.0);
        assert_eq!(
            cache
                .galley
                .rows
                .iter()
                .filter(|r| r.ends_with_newline)
                .count(),
            1
        );
        let galley = &cache.galley;
        let a = galley.pos_from_ccursor(egui::text::CCursor::new(start + 1));
        let b = galley.pos_from_ccursor(egui::text::CCursor::new(start + 2));
        assert_eq!(
            doc.link_at_pointer(
                galley,
                egui::vec2((a.left() + b.left()) / 2.0, a.center().y)
            )
            .unwrap()
            .start,
            start
        );
        render(&mut doc, 650.0);
        assert!(doc.cache.as_ref().unwrap().galley.rows.len() < narrow_rows);
        doc.set_word_wrap(false);
        render(&mut doc, 340.0);
        assert_eq!(doc.cache.as_ref().unwrap().galley.rows.len(), 2);
        assert_eq!(doc.text(), source);
    }

    #[test]
    fn find_bar_keyboard_enter_shift_enter_and_escape() {
        let context = egui::Context::default();
        let mut doc = super::CodeDocument::new("word word".into(), "txt");
        doc.open_find();
        let render = |doc: &mut super::CodeDocument, events| {
            let _ = context.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, super::CodeTheme::Ocean, 14.0);
                    });
                },
            );
        };
        render(&mut doc, vec![]);
        render(&mut doc, vec![egui::Event::Text("word".into())]);
        assert_eq!(doc.find.total, 2);
        let key = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        render(&mut doc, vec![key(egui::Key::Enter, egui::Modifiers::NONE)]);
        assert_eq!(doc.highlight, Some(5..9));
        render(
            &mut doc,
            vec![key(egui::Key::Enter, egui::Modifiers::SHIFT)],
        );
        assert_eq!(doc.highlight, Some(0..4));
        render(
            &mut doc,
            vec![key(egui::Key::Escape, egui::Modifiers::NONE)],
        );
        assert!(!doc.find.open);
        doc.open_find();
        assert_eq!(doc.highlight, Some(0..4));
    }
    use super::*;

    #[test]
    fn refreshed_search_source_relocates_unique_unicode_lines_without_guessing() {
        let old = "// old\nreturn café;\n";
        let start = old[..old.find("café").unwrap()].chars().count();
        let mut doc = CodeDocument::new(old.into(), "java");
        doc.jump_to_range(start, start + 4).unwrap();
        let fresh = "// new 🦀\n// inserted\nreturn café;\n";
        let current_start = fresh[..fresh.find("café").unwrap()].chars().count();
        assert!(doc.refresh_search_source(
            fresh.into(),
            vec![CodeLink {
                start: current_start,
                end: current_start + 4,
                label: "sample.café".into(),
            }]
        ));
        assert_eq!(doc.highlight, Some(current_start..current_start + 4));
        assert_eq!(
            doc.symbol_range(current_start),
            current_start..current_start + 4
        );
        assert!(!doc.refresh_search_source("return café;\nreturn café;\n".into(), vec![]));
        assert!(
            doc.highlight.is_none(),
            "ambiguous repeated lines must not inherit stale offsets"
        );
        doc.jump_to_range(7, 11).unwrap();
        assert!(!doc.refresh_search_source("return different;\n".into(), vec![]));
        assert!(doc.highlight.is_none());
    }
    #[test]
    fn modifier_right_click_is_reserved_for_region_screenshots() {
        let context = egui::Context::default();
        let mut doc = CodeDocument::new("🎯 café = 1; // café\n".into(), "java");
        let render = |doc: &mut CodeDocument, time: f64, events, modifiers| {
            context.run(
                egui::RawInput {
                    time: Some(time),
                    events,
                    modifiers,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        render(&mut doc, 0.0, vec![], egui::Modifiers::NONE);
        let point = doc.last_galley_pos.unwrap() + egui::vec2(10.0, 5.0);
        for (round, (modifiers, menu_expected)) in [
            (egui::Modifiers::COMMAND, false),
            (egui::Modifiers::NONE, true),
        ]
        .into_iter()
        .enumerate()
        {
            // Keep rounds far apart in time so clicks never pair into a double click.
            let base = 1.0 + round as f64 * 5.0;
            let button = |pressed| egui::Event::PointerButton {
                pos: point,
                button: egui::PointerButton::Secondary,
                pressed,
                modifiers,
            };
            doc.menu_items.clear();
            render(
                &mut doc,
                base,
                vec![egui::Event::PointerMoved(point), button(true)],
                modifiers,
            );
            render(&mut doc, base + 0.1, vec![button(false)], modifiers);
            render(&mut doc, base + 0.2, vec![], modifiers);
            assert_eq!(
                !doc.menu_items.is_empty(),
                menu_expected,
                "modifiers {modifiers:?}"
            );
            if menu_expected {
                render(
                    &mut doc,
                    base + 0.3,
                    vec![egui::Event::Key {
                        key: egui::Key::Escape,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: egui::Modifiers::NONE,
                    }],
                    egui::Modifiers::NONE,
                );
            }
        }
    }
    #[test]
    fn fallback_links_keep_context_actions_with_original_dex_collapsed_or_expanded() {
        use rdx::alternate_source::{ORIGINAL_DEX_BEGIN, ORIGINAL_DEX_END, RADGUARD_WARNING};
        let dex = ".method sample.C.run()V // access=0x1\n    invoke-static {}, sample.Target.go()V\n.end method\n";
        let source = format!(
            "// café 🦀\n// {RADGUARD_WARNING}\n{ORIGINAL_DEX_BEGIN}{}\n{dex}{ORIGINAL_DEX_END}\npublic void run() {{ sample.Target.go(); }}\n",
            dex.len()
        );
        let scalar = |byte| source[..byte].chars().count();
        let java_start = scalar(source.rfind("run()").unwrap());
        let dex_start = scalar(source.find("sample.Target.go()V").unwrap());
        for expanded in [false, true] {
            let context = egui::Context::default();
            let mut doc = CodeDocument::new(source.clone(), "java");
            doc.set_links(vec![
                CodeLink {
                    start: dex_start,
                    end: dex_start + "sample.Target.go()V".len(),
                    label: "sample.Target.go()V".into(),
                },
                CodeLink {
                    start: java_start,
                    end: java_start + 3,
                    label: "sample.C.run()V".into(),
                },
            ]);
            doc.set_usages_enabled(true);
            doc.metadata_fold.as_mut().unwrap().folds[0].expanded = expanded;
            let render = |doc: &mut CodeDocument, time, events| {
                context.run(
                    egui::RawInput {
                        time: Some(time),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            doc.show(ui, CodeTheme::Ocean, 14.0);
                        });
                    },
                )
            };
            render(&mut doc, 0.0, vec![]);
            let target = if expanded {
                dex_start + 1
            } else {
                java_start + 1
            };
            let display = doc.source_to_display(target);
            let galley = &doc.cache.as_ref().unwrap().galley;
            let left = galley.pos_from_ccursor(egui::text::CCursor::new(display));
            let right = galley.pos_from_ccursor(egui::text::CCursor::new(display + 1));
            let point = doc.last_galley_pos.unwrap()
                + egui::vec2((left.left() + right.left()) / 2.0, left.center().y);
            let button = |pressed| egui::Event::PointerButton {
                pos: point,
                button: egui::PointerButton::Secondary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            render(
                &mut doc,
                0.1,
                vec![egui::Event::PointerMoved(point), button(true)],
            );
            render(&mut doc, 0.2, vec![button(false)]);
            render(&mut doc, 0.3, vec![]);
            for name in [
                "Go to declaration",
                "Find usages",
                "Method references",
                "Copy symbol name",
                "Copy as Frida snippet",
            ] {
                assert!(
                    doc.menu_items.iter().find(|item| item.0 == name).unwrap().2,
                    "{name}, expanded={expanded}"
                );
            }
            assert_eq!(
                doc.menu_link.as_ref().unwrap().label,
                if expanded {
                    "sample.Target.go()V"
                } else {
                    "sample.C.run()V"
                }
            );
        }
    }

    #[test]
    fn context_menu_navigates_copies_and_preserves_selection() {
        for (action, blank, metadata, usages_enabled) in [
            ("Go to declaration", false, true, true),
            ("Find usages", false, true, true),
            ("Callers", false, true, true),
            ("Callees", false, true, true),
            ("Call graph…", false, true, true),
            ("Find direct subclasses", false, true, true),
            ("Find implementations", false, true, true),
            ("Copy symbol name", false, true, true),
            ("Copy as Frida snippet", false, true, true),
            ("Copy selection", false, true, true),
            ("Copy source", true, true, true),
            ("Copy source", false, false, true),
            ("Copy source", false, true, false),
            ("Export…", false, true, true),
        ] {
            let context = egui::Context::default();
            let mut doc = CodeDocument::new(
                "🎯 café = 1; // café\n".into(),
                if metadata { "java" } else { "txt" },
            );
            let label = match action {
                "Find usages" | "Callers" | "Callees" | "Call graph…" | "Copy as Frida snippet" => {
                    "pkg.Target.run()V"
                }
                "Copy symbol name" => "pkg.Target.café:I",
                _ => "pkg.Target",
            };
            if metadata {
                doc.set_links(vec![CodeLink {
                    start: 2,
                    end: 6,
                    label: label.into(),
                }]);
            }
            doc.set_usages_enabled(usages_enabled);
            let render = |doc: &mut CodeDocument, time: f64, events| {
                let mut result = None;
                let output = context.run(
                    egui::RawInput {
                        time: Some(time),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            result = doc.show(ui, CodeTheme::Ocean, 14.0);
                        });
                    },
                );
                (result, output)
            };
            render(&mut doc, 0.0, vec![]);
            let id = doc.last_editor_id.unwrap();
            let mut state = egui::text_edit::TextEditState::load(&context, id).unwrap();
            state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::two(
                    egui::text::CCursor::new(2),
                    egui::text::CCursor::new(6),
                )));
            state.store(&context, id);
            let galley = &doc.cache.as_ref().unwrap().galley;
            let a = galley.pos_from_ccursor(egui::text::CCursor::new(3));
            let b = galley.pos_from_ccursor(egui::text::CCursor::new(4));
            let point = if blank {
                egui::pos2(500.0, 300.0)
            } else {
                doc.last_galley_pos.unwrap() + egui::vec2((a.left() + b.left()) / 2.0, a.center().y)
            };
            let button = |pos, button, pressed| egui::Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            render(
                &mut doc,
                0.1,
                vec![
                    egui::Event::PointerMoved(point),
                    button(point, egui::PointerButton::Secondary, true),
                ],
            );
            render(
                &mut doc,
                0.2,
                vec![button(point, egui::PointerButton::Secondary, false)],
            );
            render(&mut doc, 0.3, vec![]);
            assert_eq!(doc.menu_items.len(), 10);
            assert_eq!(doc.menu_items[0].2, !blank && metadata);
            assert_eq!(doc.menu_items[1].2, !blank && metadata && usages_enabled);
            assert_eq!(
                doc.menu_items[2].2,
                !blank && metadata && usages_enabled && !label.contains(['(', ':'])
            );
            assert_eq!(
                doc.menu_items[3].2,
                !blank && metadata && usages_enabled && !label.contains(':')
            );
            let frida = doc
                .menu_items
                .iter()
                .find(|item| item.0 == "Copy as Frida snippet")
                .unwrap();
            assert_eq!(
                frida.2,
                !blank && metadata && rdx::frida_snippet::for_method(label).is_some()
            );
            assert_eq!(doc.menu_selection, Some(2..6));
            let submenu = doc
                .menu_items
                .iter()
                .find(|item| item.0 == "Method references")
                .unwrap();
            assert_eq!(
                submenu.2,
                !blank && metadata && usages_enabled && label.contains('(')
            );
            if matches!(action, "Callers" | "Callees" | "Call graph…") {
                let pos = submenu.1.center();
                render(&mut doc, 0.31, vec![egui::Event::PointerMoved(pos)]);
                render(&mut doc, 0.39, vec![]);
            }
            let item = doc
                .menu_items
                .iter()
                .find(|item| item.0 == action)
                .unwrap()
                .1
                .center();
            render(
                &mut doc,
                0.4,
                vec![
                    egui::Event::PointerMoved(item),
                    button(item, egui::PointerButton::Primary, true),
                ],
            );
            let (result, output) = render(
                &mut doc,
                0.5,
                vec![button(item, egui::PointerButton::Primary, false)],
            );
            if action == "Go to declaration" {
                assert_eq!(result, Some(2));
            } else if matches!(action, "Callers" | "Callees") {
                assert_eq!(
                    doc.take_method_xrefs_request(),
                    Some((2, action == "Callers"))
                );
                assert_eq!(doc.take_method_xrefs_request(), None);
            } else if action == "Call graph…" {
                assert_eq!(doc.take_call_graph_request(), Some(2));
                assert_eq!(doc.take_call_graph_request(), None);
            } else if action == "Find usages" {
                assert_eq!(result, None);
                assert_eq!(doc.take_usages_request(), Some(2));
                assert_eq!(doc.take_usages_request(), None);
            } else if action == "Find direct subclasses" {
                assert_eq!(result, None);
                assert_eq!(doc.take_subclasses_request(), Some(2));
                assert_eq!(doc.take_subclasses_request(), None);
                assert_eq!(doc.take_usages_request(), None);
            } else if action == "Find implementations" {
                assert_eq!(doc.take_implementations_request(), Some(2));
                assert_eq!(doc.take_implementations_request(), None);
            } else if action == "Copy as Frida snippet" {
                let expected = rdx::frida_snippet::for_method(label).unwrap();
                assert!(output.platform_output.commands.iter().any(|command| matches!(command, egui::OutputCommand::CopyText(text) if text == &expected)));
            } else if action == "Export…" {
                assert!(doc.take_export_request());
                assert!(!doc.take_export_request());
            } else {
                let expected = match action {
                    "Copy symbol name" => label,
                    "Copy selection" => "café",
                    _ => doc.text(),
                };
                assert!(output.platform_output.commands.iter().any(|command| matches!(command, egui::OutputCommand::CopyText(text) if text == expected)), "{action}");
            }
        }
    }
    #[test]
    fn search_ranges_highlight_exact_unicode_and_multiple_lines() {
        let context = egui::Context::default();
        let mut doc = CodeDocument::new("α first\nsecond tail".into(), "text");
        doc.jump_to_range(2, 14).unwrap();
        assert_eq!(doc.highlight, Some(2..14));
        let output = context.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                doc.show(ui, CodeTheme::Ocean, 14.0);
            });
        });
        let highlights = painted_shapes(&output).into_iter().filter(|shape| matches!(&shape.shape, egui::epaint::Shape::Rect(rect) if rect.fill == super::jump_tint(CodeTheme::Ocean))).count();
        assert_eq!(highlights, 2);
        assert!(doc.jump_to_range(4, 4).is_err());
        assert!(doc.jump_to_range(0, 100).is_err());
    }
    #[test]
    fn jumps_highlight_complete_metadata_symbol_at_glyph_width() {
        let context = egui::Context::default();
        let mut doc = CodeDocument::new("🎯 class LongComponentName {}".into(), "java");
        doc.set_links(vec![CodeLink {
            start: 8,
            end: 25,
            label: "LongComponentName".into(),
        }]);
        doc.jump_to(10).unwrap();
        assert_eq!(doc.highlight, Some(8..25));
        let output = context.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                doc.show(ui, CodeTheme::Ocean, 14.0);
            });
        });
        let galley = &doc.cache.as_ref().unwrap().galley;
        let expected_width = galley.pos_from_ccursor(egui::text::CCursor::new(25)).left()
            - galley.pos_from_ccursor(egui::text::CCursor::new(8)).left();
        let painted = painted_shapes(&output)
            .into_iter()
            .find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Rect(rect)
                    if rect.fill == super::jump_tint(CodeTheme::Ocean) =>
                {
                    Some(rect.clone())
                }
                _ => None,
            })
            .expect("destination highlight must be painted");
        assert!((painted.rect.width() - expected_width).abs() < 0.01);
        assert!(painted.rect.width() > 100.0);
    }
    #[test]
    fn declaration_fallback_expands_unicode_identifier_without_punctuation() {
        let mut doc = CodeDocument::new("🎯 void $Cafe\u{0301}_方法42() {}".into(), "java");
        doc.jump_to(9).unwrap();
        assert_eq!(doc.highlight, Some(7..18));
        doc.jump_to(18).unwrap();
        assert_eq!(doc.highlight, Some(18..19));
    }
    #[test]
    fn single_click_highlights_whole_words_without_selecting_or_navigating() {
        for wrap in [false, true] {
            let context = egui::Context::default();
            let source = format!("🎯 café caféteria; {}café", "word ".repeat(20));
            let mut doc = CodeDocument::new(source, "java");
            doc.set_word_wrap(wrap);
            doc.set_links(vec![CodeLink {
                start: 2,
                end: 6,
                label: "café".into(),
            }]);
            let render = |doc: &mut CodeDocument, time: f64, events| {
                let mut navigation = None;
                let output = context.run(
                    egui::RawInput {
                        time: Some(time),
                        events,
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(320.0, 600.0),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            navigation = doc.show(ui, CodeTheme::QuietLight, 14.0);
                        });
                    },
                );
                assert_eq!(navigation, None, "single click must not navigate");
                output
            };
            render(&mut doc, 0.0, vec![]);
            let point_at = |doc: &CodeDocument, index| {
                let galley = &doc.cache.as_ref().unwrap().galley;
                let a = galley.pos_from_ccursor(egui::text::CCursor::new(index));
                let b = galley.pos_from_ccursor(egui::text::CCursor::new(index + 1));
                doc.last_galley_pos.unwrap() + egui::vec2((a.left() + b.left()) / 2.0, a.center().y)
            };
            let event = |pos, pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            let point = point_at(&doc, 4);
            render(
                &mut doc,
                0.1,
                vec![egui::Event::PointerMoved(point), event(point, true)],
            );
            let output = render(&mut doc, 0.15, vec![event(point, false)]);
            assert_eq!(doc.selection_occurrences.len(), 2);
            let state = egui::text_edit::TextEditState::load(&context, doc.last_editor_id.unwrap())
                .unwrap();
            assert!(
                state.cursor.char_range().unwrap().primary
                    == state.cursor.char_range().unwrap().secondary,
                "highlight must not alter selection"
            );
            let tint = Color32::from_rgba_unmultiplied(40, 120, 180, 45);
            assert_eq!(
                painted_shapes(&output)
                    .into_iter()
                    .filter(|s| matches!(&s.shape, egui::Shape::Rect(rect) if rect.fill == tint))
                    .count(),
                2
            );
            render(&mut doc, 0.3, vec![]);
            assert_eq!(
                doc.selection_occurrences.len(),
                2,
                "persist across idle frames"
            );
            let punctuation = point_at(&doc, 16);
            render(
                &mut doc,
                1.0,
                vec![
                    egui::Event::PointerMoved(punctuation),
                    event(punctuation, true),
                ],
            );
            render(&mut doc, 1.1, vec![event(punctuation, false)]);
            assert!(
                doc.selection_occurrences.is_empty(),
                "punctuation must clear occurrences"
            );
        }
    }

    #[test]
    fn real_double_click_navigates_only_metadata_links() {
        for (syntax, source, linked) in [
            ("java", "🎯 café(); // café\n", "café"),
            ("java", "if (this.a.e()) {\n}\n", "e"),
            (
                "xml",
                "<!-- 🦀 --><a x=\"sample.Target\"/>",
                "sample.Target",
            ),
        ] {
            let byte = source.find(linked).unwrap();
            let start = source[..byte].chars().count();
            let end = start + linked.chars().count();
            for (index, expected) in [
                (start + usize::from(end - start > 1), Some(start)),
                (start - 1, None),
                (end + 1, None),
            ] {
                let context = egui::Context::default();
                let mut doc = CodeDocument::new(source.into(), syntax);
                doc.set_usages_enabled(syntax != "xml");
                doc.set_links(vec![CodeLink {
                    start,
                    end,
                    label: linked.into(),
                }]);
                let render = |doc: &mut CodeDocument, time: f64, events| {
                    let mut result = None;
                    let _ = context.run(
                        egui::RawInput {
                            time: Some(time),
                            events,
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                result = doc.show(ui, CodeTheme::Ocean, 14.0);
                            });
                        },
                    );
                    result
                };
                render(&mut doc, 0.0, vec![]);
                let galley = &doc.cache.as_ref().unwrap().galley;
                let a = galley.pos_from_ccursor(egui::text::CCursor::new(index));
                let b = galley.pos_from_ccursor(egui::text::CCursor::new(index + 1));
                let point = doc.last_galley_pos.unwrap()
                    + egui::vec2((a.left() + b.left()) / 2.0, a.center().y);
                let event = |pressed| egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                assert_eq!(
                    render(
                        &mut doc,
                        0.1,
                        vec![egui::Event::PointerMoved(point), event(true)]
                    ),
                    None
                );
                assert_eq!(render(&mut doc, 0.15, vec![event(false)]), None);
                render(&mut doc, 0.2, vec![event(true)]);
                assert_eq!(render(&mut doc, 0.25, vec![event(false)]), expected);
            }
        }
    }
    #[test]
    fn jumps_preserve_full_unicode_source_and_reject_invalid_positions() {
        let source = format!("{}class 🎯Café {{}}", "λ\n".repeat(90_000));
        let target = source.chars().count() - "Café {}".chars().count();
        let mut doc = CodeDocument::new(source, "java");
        doc.jump_to(target).unwrap();
        assert_eq!(doc.preview_start, 0);
        assert_eq!(doc.preview_end, doc.source.len());
        assert_eq!(doc.highlight, Some(target..target + 4));
        assert_eq!(doc.source[..doc.preview_start].chars().count(), 0);
        assert_eq!(doc.source.chars().nth(target), Some('C'));
        assert_eq!(
            doc.source[doc.preview_start..doc.preview_end]
                .chars()
                .nth(target),
            Some('C')
        );
        assert!(doc.jump_to(usize::MAX).is_err());
        doc.jump_to(0).unwrap();
        assert_eq!(doc.preview_start, 0);
        assert_eq!(doc.line_start, 1);
    }
    #[test]
    fn metadata_hit_testing_observes_scalar_offsets_and_exact_glyph_bounds() {
        let context = egui::Context::default();
        let mut doc = CodeDocument::new("🎯 café(); // café\n".into(), "java");
        doc.set_links(vec![CodeLink {
            start: 2,
            end: 6,
            label: "café".into(),
        }]);
        let _ = context.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                doc.show(ui, CodeTheme::Ocean, 14.0);
                let galley = &doc.cache.as_ref().unwrap().galley;
                for index in 0..doc.source.chars().count() - 1 {
                    let a = galley.pos_from_ccursor(egui::text::CCursor::new(index));
                    let b = galley.pos_from_ccursor(egui::text::CCursor::new(index + 1));
                    let point = egui::vec2((a.left() + b.left()) / 2.0, a.center().y);
                    assert_eq!(
                        doc.link_at_pointer(galley, point).is_some(),
                        (2..6).contains(&index),
                        "index {index}"
                    );
                }
                assert!(
                    doc.link_at_pointer(galley, egui::vec2(galley.size().x + 50.0, 4.0))
                        .is_none()
                );
            });
        });
    }
    #[test]
    fn androguard_warning_is_red_in_every_theme() {
        let warning = format!("// {}\n", rdx::alternate_source::UNVERIFIED_WARNING);
        let source = format!("{warning}public int value() {{ return 1; }}\n");
        let doc = CodeDocument::new(source.clone(), "java");
        for theme in CodeTheme::ALL {
            let job = doc.job(theme, 14.0);
            assert_eq!(job.text, source);
            let section = &job.sections[0];
            assert_eq!(section.byte_range, 0..warning.len());
            let color = section.format.color;
            assert!(color.r() > color.g() * 2 && color.r() > color.b() * 2);
        }
    }

    #[test]
    fn androguard_original_dex_folds_between_warning_and_method() {
        use rdx::alternate_source::{ORIGINAL_DEX_BEGIN, ORIGINAL_DEX_END, UNVERIFIED_WARNING};
        let dex = ".method sample.C.run()V\n    0000: return-void\n.end method\n";
        let source = format!(
            "// {UNVERIFIED_WARNING}\n{ORIGINAL_DEX_BEGIN}{}\n{dex}{ORIGINAL_DEX_END}\npublic void run() {{}}\n",
            dex.len()
        );
        let mut doc = CodeDocument::new(source.clone(), "java");
        let collapsed = doc.job(CodeTheme::Ocean, 14.0);
        assert!(
            collapsed
                .text
                .starts_with(&format!("// {UNVERIFIED_WARNING}\nOriginal DEX"))
        );
        assert!(!collapsed.text.contains("return-void"));
        assert!(
            collapsed.text.find("Original DEX").unwrap()
                < collapsed.text.find("public void run").unwrap()
        );
        doc.metadata_fold.as_mut().unwrap().folds[0].expanded = true;
        let expanded = doc.job(CodeTheme::Ocean, 14.0).text;
        assert!(expanded.contains(&format!("Original DEX\n{dex}")));
        assert!(!expanded.contains("RDX_ORIGINAL_DEX_"));
        assert!(!doc.clipboard_source().contains("RDX_ORIGINAL_DEX_"));
    }

    #[test]
    fn revealed_original_dex_search_jump_allows_manual_scrolling() {
        use rdx::alternate_source::{ORIGINAL_DEX_BEGIN, ORIGINAL_DEX_END, UNVERIFIED_WARNING};
        let dex =
            ".method sample.C.run()V // access=0x1\n    const-string \"needle\"\n.end method\n";
        let source = format!(
            "{}// {UNVERIFIED_WARNING}\n{ORIGINAL_DEX_BEGIN}{}\n{dex}{ORIGINAL_DEX_END}\n{}",
            "// before α\n".repeat(60),
            dex.len(),
            "void after() {{}}\n".repeat(180),
        );
        let hit = source[..source.find("needle").unwrap()].chars().count();
        let mut doc = CodeDocument::new(source, "java");
        assert!(doc.jump_to_search_range(hit, hit + 6).unwrap());
        assert_eq!(doc.highlight, Some(hit..hit + 6));
        assert_eq!(doc.navigation_position(), hit);
        assert!(doc.display_text().contains("needle"));
        let context = egui::Context::default();
        let render = |doc: &mut CodeDocument, time, events| {
            context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(800.0, 400.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        render(&mut doc, 0.0, vec![]);
        render(&mut doc, 0.1, vec![]);
        assert!(doc.jump.is_none(), "a folded search jump is consumed once");
        let before = doc.last_galley_pos.unwrap().y;
        render(
            &mut doc,
            0.2,
            vec![
                egui::Event::PointerMoved(egui::pos2(400.0, 200.0)),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, -200.0),
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        render(&mut doc, 0.3, vec![]);
        let after = doc.last_galley_pos.unwrap().y;
        assert!(
            after < before - 50.0,
            "manual scrolling moves the code: {before} -> {after}"
        );
        render(&mut doc, 0.4, vec![]);
        assert!(
            doc.last_galley_pos.unwrap().y <= after + 1.0,
            "later frames must not snap back"
        );
        assert!(!doc.original_search_is_collapsed());
        assert_eq!(doc.original_search_match(), Some(hit..hit + 6));
    }
    #[test]
    fn radguard_revealed_original_dex_search_jump_allows_manual_scrolling() {
        use rdx::alternate_source::{ORIGINAL_DEX_BEGIN, ORIGINAL_DEX_END, RADGUARD_WARNING};
        let dex =
            ".method sample.C.run()V // access=0x1\n    const-string \"needle\"\n.end method\n";
        let source = format!(
            "{}// {RADGUARD_WARNING}\n{ORIGINAL_DEX_BEGIN}{}\n{dex}{ORIGINAL_DEX_END}\n{}",
            "// before α\n".repeat(60),
            dex.len(),
            "void after() {{}}\n".repeat(180),
        );
        let hit = source[..source.find("needle").unwrap()].chars().count();
        let mut doc = CodeDocument::new(source, "java");
        assert!(doc.jump_to_search_range(hit, hit + 6).unwrap());
        assert_eq!(doc.highlight, Some(hit..hit + 6));
        assert_eq!(doc.navigation_position(), hit);
        assert!(doc.display_text().contains("needle"));
        let context = egui::Context::default();
        let render = |doc: &mut CodeDocument, time, events| {
            context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(800.0, 400.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        render(&mut doc, 0.0, vec![]);
        render(&mut doc, 0.1, vec![]);
        assert!(doc.jump.is_none(), "a folded search jump is consumed once");
        let before = doc.last_galley_pos.unwrap().y;
        render(
            &mut doc,
            0.2,
            vec![
                egui::Event::PointerMoved(egui::pos2(400.0, 200.0)),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, -200.0),
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        render(&mut doc, 0.3, vec![]);
        let after = doc.last_galley_pos.unwrap().y;
        assert!(
            after < before - 50.0,
            "manual scrolling moves the code: {before} -> {after}"
        );
        render(&mut doc, 0.4, vec![]);
        assert!(
            doc.last_galley_pos.unwrap().y <= after + 1.0,
            "later frames must not snap back"
        );
        assert!(!doc.original_search_is_collapsed());
        assert_eq!(doc.original_search_match(), Some(hit..hit + 6));
    }

    #[test]
    fn original_dex_projection_maps_unicode_and_copies_clean_text_in_both_states() {
        use rdx::alternate_source::{ORIGINAL_DEX_BEGIN, ORIGINAL_DEX_END, UNVERIFIED_WARNING};
        let dex = ".method sample.C.λ()V\n    const-string \"α😀\"\n.end method\n";
        let details = "// method_id=sample.C.λ()V; native_failure=native α; original DEX: dex://sample.C\n// Androguard diagnostic: incomplete output\n";
        let payload = format!("{details}{dex}");
        let source = format!(
            "import java.util.List;\nimport java.util.Map;\n// {UNVERIFIED_WARNING}\n{ORIGINAL_DEX_BEGIN}{}\n{payload}{ORIGINAL_DEX_END}\nvoid after() {{}}\n",
            payload.len()
        );
        let context = egui::Context::default();
        let mut doc = CodeDocument::new(source.clone(), "java");
        let hit = source[..source.find("α😀").unwrap()].chars().count();
        assert!(doc.jump_to_search_range(hit, hit + 2).unwrap());
        assert!(!doc.original_search_is_collapsed());
        assert_eq!(doc.original_search_match(), Some(hit..hit + 2));
        assert_eq!(doc.highlight, Some(hit..hit + 2));
        assert_eq!(doc.navigation_position(), hit);
        let render = |doc: &mut CodeDocument, time, events| {
            context.run(
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        doc.show(ui, CodeTheme::Ocean, 14.0);
                    });
                },
            )
        };
        for expanded in [false, true] {
            let fold = doc
                .metadata_fold
                .as_mut()
                .unwrap()
                .folds
                .iter_mut()
                .find(|fold| matches!(fold.kind, metadata_fold::FoldKind::OriginalDex))
                .unwrap();
            fold.expanded = expanded;
            doc.cache = None;
            render(&mut doc, 0.0, vec![]);
            let displayed = doc.cache.as_ref().unwrap().galley.job.text.clone();
            assert!(!displayed.contains("RDX_ORIGINAL_DEX_"));
            assert_eq!(displayed.contains("const-string"), expanded);
            assert_eq!(displayed.contains("native_failure="), expanded);
            assert_eq!(displayed.contains("Androguard diagnostic:"), expanded);
            if expanded {
                assert!(
                    displayed.find("native_failure=").unwrap()
                        < displayed.find(".method sample.C").unwrap()
                );
            }
            assert!(displayed.contains(&format!("// {UNVERIFIED_WARNING}\nOriginal DEX")));
            let after = source[..source.find("void after").unwrap()].chars().count();
            let mapped = doc.source_to_display(after);
            assert_eq!(doc.display_to_source(mapped), Some(after));
            if expanded {
                let mapped = doc.source_to_display(hit);
                assert_eq!(doc.display_to_source(mapped), Some(hit));
                assert_eq!(doc.copy_display_range(mapped..mapped + 2), "α😀");
                assert_eq!(
                    doc.copy_display_range(
                        doc.source_to_display(
                            source[..source.find(ORIGINAL_DEX_BEGIN).unwrap()]
                                .chars()
                                .count()
                        )
                            ..doc.source_to_display(
                                source[..source.find(ORIGINAL_DEX_BEGIN).unwrap()]
                                    .chars()
                                    .count()
                            ) + 8
                    ),
                    "Original"
                );
            }
            let id = doc.last_editor_id.unwrap();
            context.memory_mut(|memory| memory.request_focus(id));
            let mut state = egui::text_edit::TextEditState::load(&context, id).unwrap();
            state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::two(
                    egui::text::CCursor::new(0),
                    egui::text::CCursor::new(displayed.chars().count()),
                )));
            state.store(&context, id);
            let copied = render(&mut doc, 0.1, vec![egui::Event::Copy]);
            let text = copied
                .platform_output
                .commands
                .iter()
                .filter_map(|command| {
                    if let egui::OutputCommand::CopyText(text) = command {
                        Some(text)
                    } else {
                        None
                    }
                })
                .next_back()
                .unwrap();
            assert!(!text.contains("RDX_ORIGINAL_DEX_"));
            assert!(text.contains(&payload));
            assert!(text.contains("import java.util.List;\nimport java.util.Map;"));
            assert!(text.contains("void after()"));
            assert!(!doc.clipboard_source().contains("RDX_ORIGINAL_DEX_"));
        }
    }

    #[test]
    fn embedded_palettes_are_complete_readable_and_highlight_sources() {
        use syntect::highlighting::Color;
        fn luminance(c: Color) -> f64 {
            let linear = |v: u8| {
                let v = f64::from(v) / 255.0;
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * linear(c.r) + 0.7152 * linear(c.g) + 0.0722 * linear(c.b)
        }
        let mut seen_prefs = std::collections::HashSet::new();
        let mut seen_labels = std::collections::HashSet::new();
        let mut seen_keys = std::collections::HashSet::new();
        for theme in CodeTheme::ALL {
            assert!(
                seen_prefs.insert(theme.preference_key()),
                "duplicate preference key: {}",
                theme.preference_key()
            );
            assert!(
                seen_labels.insert(theme.label()),
                "duplicate theme label: {}",
                theme.label()
            );
            assert!(
                seen_keys.insert(theme.key()),
                "duplicate theme key: {}",
                theme.key()
            );
            assert_eq!(
                CodeTheme::from_preference(theme.preference_key()),
                Some(theme)
            );
            assert!(super::themes().themes.contains_key(theme.key()));
        }
        assert_eq!(
            CodeTheme::ALL.into_iter().filter(|t| t.is_light()).count(),
            8
        );
        assert_eq!(
            CodeTheme::ALL.into_iter().filter(|t| !t.is_light()).count(),
            10
        );
        assert_eq!(CodeTheme::from_preference("missing"), None);
        for theme in [
            CodeTheme::AtomOneLight,
            CodeTheme::QuietLight,
            CodeTheme::PaperLight,
            CodeTheme::Parchment,
            CodeTheme::FrostLight,
            CodeTheme::RoseDawn,
            CodeTheme::MeadowLight,
            CodeTheme::OneDark,
            CodeTheme::Dracula,
            CodeTheme::Midnight,
            CodeTheme::Obsidian,
            CodeTheme::NordicNight,
            CodeTheme::EspressoDark,
            CodeTheme::ForestNight,
        ] {
            let palette = &super::themes().themes[theme.key()];
            let bg = luminance(palette.settings.background.unwrap());
            assert_eq!(theme.is_light(), bg > 0.5);
            for foreground in std::iter::once(palette.settings.foreground.unwrap()).chain(
                palette
                    .scopes
                    .iter()
                    .filter_map(|scope| scope.style.foreground),
            ) {
                let fg = luminance(foreground);
                let contrast = (fg.max(bg) + 0.05) / (fg.min(bg) + 0.05);
                assert!(contrast >= 4.5, "{} contrast: {contrast}", theme.label());
            }
            for (syntax, text) in [
                (
                    "java",
                    "public class Demo { String s = \"hello\"; int n = 42; } // note",
                ),
                ("xml", "<item enabled=\"true\">hello</item>"),
                ("json", "{\"hello\": 42, \"ok\": true}"),
            ] {
                let doc = CodeDocument::new(text.into(), syntax);
                let job = doc.job(theme, 14.0);
                assert_eq!(job.text, text);
                assert!(
                    job.sections
                        .iter()
                        .any(|section| section.format.color != job.sections[0].format.color)
                );
            }
        }
    }
    #[test]
    fn preserves_unicode_crlf_and_multiline_literals() {
        let source = "class Café {\r\n String s = \"\"\"\r\nλ你好\r\n\"\"\";\r\n}\r\n";
        let doc = CodeDocument::new(source.to_owned(), "java");
        for theme in CodeTheme::ALL {
            assert_eq!(doc.text(), source);
            assert_eq!(doc.job(theme, 14.0).text, source);
        }
    }
    #[test]
    fn java_and_json_have_distinct_token_colors_and_themes() {
        for (syntax, source) in [
            (
                "java",
                "public class Demo { String s = \"hello\"; int n = 42; }",
            ),
            ("json", "{\"hello\": 42, \"ok\": true}"),
        ] {
            let doc = CodeDocument::new(source.into(), syntax);
            let job = doc.job(CodeTheme::Ocean, 14.0);
            let first = job.sections[0].format.color;
            assert!(job.sections.iter().any(|s| s.format.color != first));
            assert_ne!(
                job.sections[0].format.color,
                doc.job(CodeTheme::SolarizedLight, 14.0).sections[0]
                    .format
                    .color
            );
        }
    }
    #[test]
    fn reuses_layout_and_invalidates_on_theme_or_font_change() {
        let context = egui::Context::default();
        let mut doc = CodeDocument::new("class Demo {}".into(), "java");
        let render = |doc: &mut CodeDocument, theme, size| {
            let _ = context.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| doc.show(ui, theme, size));
            });
        };
        render(&mut doc, CodeTheme::Ocean, 14.0);
        let first = Arc::clone(&doc.cache.as_ref().unwrap().galley);
        render(&mut doc, CodeTheme::Ocean, 14.0);
        assert!(Arc::ptr_eq(&first, &doc.cache.as_ref().unwrap().galley));
        render(&mut doc, CodeTheme::SolarizedLight, 14.0);
        assert!(!Arc::ptr_eq(&first, &doc.cache.as_ref().unwrap().galley));
        assert_eq!(doc.cache.as_ref().unwrap().theme, CodeTheme::SolarizedLight);
        render(&mut doc, CodeTheme::SolarizedLight, 20.0);
        assert_eq!(doc.cache.as_ref().unwrap().size, 20.0);
        assert!(doc.retained_bytes() > doc.text().len());
    }
    #[test]
    fn full_document_exceeds_old_byte_and_line_limits() {
        let source = format!("{}\n", "a".repeat(100)).repeat(3_014);
        assert!(source.len() > 128 * 1024);
        let doc = CodeDocument::new(source.clone(), "txt");
        assert_eq!(doc.job(CodeTheme::Ocean, 14.0).text, source);
        assert_eq!(doc.job(CodeTheme::Ocean, 14.0).text.lines().count(), 3_014);
        let source = "λ".repeat(128 * 1024);
        let doc = CodeDocument::new(source.clone(), "java");
        assert_eq!(doc.text(), source);
        assert_eq!(doc.preview_end, source.len());
        assert_eq!(doc.job(CodeTheme::Ocean, 14.0).text, source);
        let doc = CodeDocument::new("x\n".repeat(10_000), "txt");
        assert_eq!(doc.job(CodeTheme::Ocean, 14.0).text.lines().count(), 10_000);
    }

    #[test]
    fn long_lines_keep_syntax_colors_through_end_and_following_lines() {
        let source = format!(
            "public class Demo {{ String value = \"{}\"; int after = 42; }}\npublic class Tail {{}}\n",
            "λ".repeat(8_192)
        );
        let doc = CodeDocument::new(source.clone(), "java");
        for theme in [CodeTheme::Ocean, CodeTheme::SolarizedLight] {
            let job = doc.job(theme, 14.0);
            assert_eq!(job.text, source);
            let color_at = |offset| {
                job.sections
                    .iter()
                    .find(|section| section.byte_range.contains(&offset))
                    .unwrap()
                    .format
                    .color
            };
            let keyword = color_at(0);
            let string = color_at(source.find('λ').unwrap());
            assert_ne!(keyword, string);
            assert_eq!(string, color_at(source.rfind('λ').unwrap()));
            assert_ne!(string, color_at(source.find("int after").unwrap()));
            assert_eq!(keyword, color_at(source.rfind("public").unwrap()));
        }
    }
}
