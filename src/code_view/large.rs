//! Virtual source view for large classes. Positions in this view are Unicode
//! scalars in the folded display. Convert only at the engine / folding boundary.
use super::*;
use std::collections::BTreeMap;

pub(super) const THRESHOLD: usize = 512 * 1024;
// A single generated literal must not force a multi-megabyte glyph mesh.
const MAX_COLUMNS: usize = 4096;

// Keep syntax work bounded even when jumping into a multi-megabyte literal.
fn rows_per_block(columns: usize) -> usize {
    2 * MAX_COLUMNS / columns
}

// For exceptionally long lines, save just the opening delimiter at each
// syntax block boundary inside a string or comment. Never replay the entire
// line when scrolling near the end. Prefixes are removed before layout.
fn index_prefixes(
    text: &str,
    rows: &[Row],
    first: usize,
    stride: usize,
    prefixes: &mut Vec<(usize, &'static str)>,
) {
    let bytes = text.as_bytes();
    let mut at = 0;
    let mut token = 0;
    let mut escaped = false;
    let mut previous = 0;
    for row in (first + stride..rows.len()).step_by(stride) {
        let boundary = (rows[row].byte - rows[first].byte) as usize;
        while at < boundary {
            token = at;
            at = rdx::search::protected_end(bytes, at).map_or(at + 1, |(end, _)| end);
        }
        if at > boundary {
            let chunk = &bytes[previous..boundary];
            let slashes = chunk.iter().rev().take_while(|&&b| b == b'\\').count();
            escaped = (slashes == chunk.len() && escaped) ^ (slashes % 2 == 1);
            let prefix = match bytes[token] {
                b'/' if bytes[token + 1] == b'/' => "//",
                b'/' => "/*",
                b'\'' if escaped => "'\\",
                b'\'' => "'",
                _ if escaped => "\"\\",
                _ => "\"",
            };
            prefixes.push((row, prefix));
        } else {
            escaped = false;
        }
        previous = boundary;
    }
}

// Split only the styled byte ranges. Glyph positions, selection and links
// continue to use the exact same row text and Unicode offsets as before.
fn row_job(block: &LayoutJob, bytes: Range<usize>) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_width = f32::INFINITY;
    let start = block
        .sections
        .partition_point(|s| s.byte_range.end <= bytes.start);
    for section in &block.sections[start..] {
        let range = &section.byte_range;
        if range.start >= bytes.end {
            break;
        }
        let part = range.start.max(bytes.start)..range.end.min(bytes.end);
        job.append(&block.text[part], 0., section.format.clone());
    }
    job
}

#[derive(Clone, Copy)]
struct Row {
    byte: u32,
    start: u32,
    line: u32,
}

pub(super) struct View {
    folded: Option<String>,
    rows: Vec<Row>,
    prefixes: Vec<(usize, &'static str)>,
    fold_rows: Vec<usize>,
    columns: usize,
    longest: usize,
    length: usize,
    anchor: usize,
    caret: usize,
    selected_word: Option<String>,
    visible: BTreeMap<usize, Arc<egui::Galley>>,
    style: (CodeTheme, f32, f32),
    atlas: std::sync::Weak<egui::epaint::mutex::Mutex<egui::epaint::TextureAtlas>>,
}

impl View {
    fn new(doc: &CodeDocument, columns: usize) -> Self {
        let display = doc.display_text();
        let mut rows = Vec::new();
        let mut prefixes = Vec::new();
        let stride = rows_per_block(columns);
        let mut collapsed = Vec::new();
        if let Some(group) = &doc.metadata_fold {
            for fold in group.folds.iter().filter(|fold| fold.collapsed()) {
                collapsed.push((
                    group.display_range(fold).end,
                    doc.source[fold.bytes.clone()]
                        .bytes()
                        .filter(|&b| b == b'\n')
                        .count(),
                ));
            }
        }
        let mut hidden = collapsed.into_iter().peekable();
        let (mut line, mut byte, mut scalar, mut longest) = (1usize, 0usize, 0usize, 0usize);
        // RDX's source budget is 64 MiB. Keep the line table compact even
        // for DEX fallbacks with hundreds of thousands of instructions.
        for text in display.split('\n') {
            let first = rows.len();
            rows.push(Row {
                byte: byte as u32,
                start: scalar as u32,
                line: line as u32,
            });
            let count = text.chars().count();
            longest = longest.max(count.min(columns));
            if count > columns {
                for (offset, (at, _)) in text.char_indices().enumerate().step_by(columns).skip(1) {
                    rows.push(Row {
                        byte: (byte + at) as u32,
                        start: (scalar + offset) as u32,
                        line: line as u32,
                    });
                }
                if rows.len() - first > stride {
                    index_prefixes(text, &rows, first, stride, &mut prefixes);
                }
            }
            byte += text.len() + 1;
            scalar += count + 1;
            line += 1;
            while hidden.peek().is_some_and(|(end, _)| *end < scalar) {
                line += hidden.next().unwrap().1;
            }
        }
        let fold_rows = doc.metadata_fold.as_ref().map_or_else(Vec::new, |group| {
            group
                .folds
                .iter()
                .map(|fold| {
                    let start = group.source_to_display(fold.chars.start);
                    rows.partition_point(|row| row.start as usize <= start)
                        .saturating_sub(1)
                })
                .collect()
        });
        Self {
            fold_rows,
            folded: match display {
                std::borrow::Cow::Owned(text) => Some(text),
                _ => None,
            },
            rows,
            prefixes,
            columns,
            longest,
            length: scalar - 1,
            anchor: 0,
            caret: 0,
            selected_word: None,
            visible: BTreeMap::new(),
            style: (CodeTheme::Ocean, 0., 0.),
            atlas: Default::default(),
        }
    }

    fn row_at(&self, position: usize) -> usize {
        self.rows
            .partition_point(|row| row.start as usize <= position)
            .saturating_sub(1)
    }
    fn text<'a>(&'a self, doc: &'a CodeDocument) -> &'a str {
        self.folded.as_deref().unwrap_or(&doc.source)
    }
    fn row_text<'a>(&'a self, doc: &'a CodeDocument, index: usize) -> &'a str {
        let text = self.text(doc);
        let end = self
            .rows
            .get(index + 1)
            .map_or(text.len(), |r| r.byte as usize);
        text[self.rows[index].byte as usize..end].trim_end_matches(['\n', '\r'])
    }
    fn selection(&self) -> Range<usize> {
        self.anchor.min(self.caret)..self.anchor.max(self.caret)
    }
    pub(super) fn retained_bytes(&self) -> usize {
        self.rows.capacity() * std::mem::size_of::<Row>()
            + self.prefixes.capacity() * std::mem::size_of::<(usize, &'static str)>()
            + self.fold_rows.capacity() * std::mem::size_of::<usize>()
            + self.folded.as_ref().map_or(0, String::capacity)
            + self
                .visible
                .values()
                .map(|g| galley_bytes(g))
                .sum::<usize>()
    }

    fn prepare(
        &mut self,
        doc: &CodeDocument,
        ui: &egui::Ui,
        theme: CodeTheme,
        size: f32,
        range: Range<usize>,
    ) {
        let style = (theme, size, ui.ctx().pixels_per_point());
        let atlas = ui.fonts(|f| Arc::downgrade(&f.texture_atlas()));
        if self.style != style || !self.atlas.ptr_eq(&atlas) {
            self.visible.clear();
            self.style = style;
            self.atlas = atlas;
        }
        self.visible.retain(|i, _| range.contains(i));
        let mut index = range.start;
        while index < range.end {
            if self.visible.contains_key(&index) {
                index += 1;
                continue;
            }
            let line = self.rows[index].line;
            if (index == 0 || self.rows[index - 1].line != line)
                && self
                    .rows
                    .get(index + 1)
                    .is_none_or(|next| next.line != line)
            {
                let job = doc.job_for_text(theme, size, self.row_text(doc, index));
                self.visible.insert(index, ui.fonts(|f| f.layout_job(job)));
                index += 1;
                continue;
            }
            // Highlight from the logical line's start, even if its first
            // screen row is offscreen. Only visible rows get a glyph mesh.
            let stride = rows_per_block(self.columns);
            let first = self.rows.partition_point(|r| r.line < line);
            let start = index - (index - first) % stride;
            let end = (start + stride).min(self.rows.partition_point(|r| r.line <= line));
            let base = self.rows[start].byte as usize;
            let last = self.rows[end - 1].byte as usize + self.row_text(doc, end - 1).len();
            let text = &self.text(doc)[base..last];
            let prefix = self
                .prefixes
                .binary_search_by_key(&start, |p| p.0)
                .map_or("", |i| self.prefixes[i].1);
            let block = if prefix.is_empty() {
                doc.job_for_text(theme, size, text)
            } else {
                doc.job_for_text(theme, size, &format!("{prefix}{text}"))
            };
            for row in index..end.min(range.end) {
                if self.visible.contains_key(&row) {
                    continue;
                }
                let offset = self.rows[row].byte as usize - base + prefix.len();
                let job = row_job(&block, offset..offset + self.row_text(doc, row).len());
                self.visible.insert(row, ui.fonts(|f| f.layout_job(job)));
            }
            index = end;
        }
    }

    fn keyboard(&mut self, doc: &CodeDocument, ui: &mut egui::Ui, height: f32, origin: egui::Pos2) {
        let row = self.row_at(self.caret);
        let column = self.caret - self.rows[row].start as usize;
        let page = (ui.clip_rect().height() / height).floor().max(1.) as usize;
        let mut reveal = false;
        let mut copy = false;
        ui.input(|input| {
            for event in &input.events {
                match event {
                    egui::Event::Copy if !self.selection().is_empty() => {
                        copy = true;
                    }
                    egui::Event::Key {
                        key,
                        modifiers,
                        pressed: true,
                        ..
                    } => {
                        use egui::Key;
                        let at = |line: usize, col: usize| {
                            let line = line.min(self.rows.len() - 1);
                            self.rows[line].start as usize
                                + col.min(self.row_text(doc, line).chars().count())
                        };
                        self.caret = match key {
                            Key::A if modifiers.command => {
                                self.anchor = 0;
                                self.caret = self.length;
                                continue;
                            }
                            Key::ArrowUp => at(row.saturating_sub(1), column),
                            Key::ArrowDown => at(row + 1, column),
                            Key::PageUp => at(row.saturating_sub(page), column),
                            Key::PageDown => at(row + page, column),
                            Key::ArrowLeft => self.caret.saturating_sub(1),
                            Key::ArrowRight => (self.caret + 1).min(self.length),
                            Key::Home if modifiers.command => 0,
                            Key::End if modifiers.command => self.length,
                            Key::Home => at(row, 0),
                            Key::End => at(row, usize::MAX),
                            _ => continue,
                        };
                        if !modifiers.shift {
                            self.anchor = self.caret;
                        }
                        reveal = true;
                    }
                    _ => {}
                }
            }
        });
        if copy {
            ui.ctx().copy_text(doc.copy_display_range(self.selection()));
        }
        if reveal {
            let at = origin + egui::vec2(0., self.row_at(self.caret) as f32 * height);
            ui.scroll_to_rect_animation(
                egui::Rect::from_min_size(at, egui::vec2(1., height)),
                None,
                egui::style::ScrollAnimation::none(),
            );
        }
    }
}

fn span_rect(
    row: &egui::Galley,
    start: usize,
    range: Range<usize>,
    origin: egui::Pos2,
    height: f32,
) -> Option<egui::Rect> {
    let line = row.rows.first()?;
    let end = start + line.glyphs.len();
    if range.start >= end || range.end <= start {
        return None;
    }
    Some(egui::Rect::from_min_max(
        origin + egui::vec2(line.x_offset(range.start.saturating_sub(start)), 0.),
        origin + egui::vec2(line.x_offset(range.end.min(end) - start), height),
    ))
}

impl CodeDocument {
    pub(super) fn show_large(
        &mut self,
        ui: &mut egui::Ui,
        theme: CodeTheme,
        size: f32,
        paint_selection: bool,
    ) -> Option<usize> {
        let palette = &themes().themes[theme.key()];
        let bg = palette
            .settings
            .background
            .map(color)
            .unwrap_or(Color32::BLACK);
        let fg = palette
            .settings
            .foreground
            .map(color)
            .unwrap_or(Color32::LIGHT_GRAY);
        let font = self.code_font.font_id(size);
        let advance = ui.fonts(|f| f.glyph_width(&font, 'M')).max(1.);
        let height = ui.fonts(|f| f.row_height(&font)).max(size * 1.45);
        let gutter = 9. * advance + size + 8.;
        let columns = if self.word_wrap {
            ((ui.available_width() - gutter - 40.) / advance).clamp(12., MAX_COLUMNS as f32)
                as usize
        } else {
            MAX_COLUMNS
        };
        let mut view = self
            .large
            .take()
            .unwrap_or_else(|| Box::new(View::new(self, columns)));
        if view.columns != columns {
            let (anchor, caret) = (view.anchor, view.caret);
            *view = View::new(self, columns);
            view.anchor = anchor;
            view.caret = caret;
        }
        let mut clicked = None;
        let mut toggle = None;
        let jump = self.jump.take().map(|p| self.source_to_display(p));
        if let Some(p) = jump {
            view.anchor = p;
            view.caret = p;
            view.selected_word = None;
        }
        let frame = egui::Frame::NONE.fill(bg).inner_margin(8).show(ui, |ui| {
            let mut scroll =
                egui::ScrollArea::new([!self.word_wrap, true]).auto_shrink([false, false]);
            if let Some(p) = jump {
                scroll = scroll.vertical_scroll_offset(
                    ((view.row_at(p) as f32 + 0.5) * height - ui.available_height() / 2.).max(0.),
                );
            }
            scroll.show_viewport(ui, |ui, viewport| {
                let first = ((viewport.min.y / height).floor() as usize).min(view.rows.len() - 1);
                let last = ((viewport.max.y / height).ceil() as usize + 1)
                    .clamp(first + 1, view.rows.len());
                view.prepare(self, ui, theme, size, first..last);
                let width = if self.word_wrap {
                    viewport.width()
                } else {
                    viewport
                        .width()
                        .max(gutter + view.longest as f32 * advance + 12.)
                };
                let (rect, response) = ui.allocate_exact_size(
                    egui::vec2(width, height * view.rows.len() as f32),
                    egui::Sense::click_and_drag(),
                );
                let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
                let origin = |i: usize| rect.min + egui::vec2(gutter, i as f32 * height);
                let dragging = response.dragged_by(egui::PointerButton::Primary);
                let point = ui.ctx().pointer_interact_pos().filter(|p| {
                    dragging || (response.hovered() && painter.clip_rect().contains(*p))
                });
                let mut hover = None;
                if let Some(point) = point {
                    let i =
                        (((point.y - rect.top()) / height).floor() as usize).clamp(first, last - 1);
                    let pos = origin(i);
                    let galley = &view.visible[&i];
                    let local = point - pos;
                    let begin = view.rows[i].start as usize;
                    let at = begin + galley.cursor_from_pos(local).ccursor.index;
                    let glyph = Self::glyph_at_pointer(galley, local).map(|p| begin + p);
                    if let Some(cursor) = glyph.and_then(|g| self.display_to_source(g)) {
                        let raw = self.names.original(cursor);
                        let next = self.links.partition_point(|l| l.start <= raw);
                        hover = next
                            .checked_sub(1)
                            .and_then(|j| self.links.get(j))
                            .filter(|link| raw < link.end)
                            .cloned();
                    }
                    if hover.is_some() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    } else if local.x >= 0. {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
                    }
                    if response.double_clicked_by(egui::PointerButton::Primary) {
                        clicked = hover.as_ref().map(|l| l.start);
                    }
                    if response.clicked_by(egui::PointerButton::Primary)
                        || dragging
                        || response.is_pointer_button_down_on()
                            && ui.input(|inp| inp.pointer.primary_pressed())
                    {
                        response.request_focus();
                        if !dragging && !ui.input(|inp| inp.modifiers.shift) {
                            view.anchor = at;
                        }
                        view.caret = at;
                        self.highlight = None;
                        self.navigation_position = self
                            .display_to_source(at)
                            .unwrap_or(self.navigation_position);
                        if !dragging {
                            let word = glyph.and_then(|n| {
                                crate::word_occurrences::word_at(&galley.job.text, n - begin)
                            });
                            if response.double_clicked()
                                && let Some(range) = &word
                            {
                                view.anchor = begin + range.start;
                                view.caret = begin + range.end;
                            }
                            view.selected_word = word.and_then(|r| {
                                crate::word_occurrences::selected_word(&galley.job.text, r)
                            });
                        } else {
                            view.selected_word = None;
                            let clip = ui.clip_rect();
                            if point.y < clip.top() || point.y > clip.bottom() {
                                ui.scroll_with_delta_animation(
                                    egui::vec2(
                                        0.,
                                        (point.y.clamp(clip.top(), clip.bottom()) - point.y)
                                            .clamp(-height * 3., height * 3.),
                                    ),
                                    egui::style::ScrollAnimation::none(),
                                );
                            }
                        }
                        if response.clicked()
                            && let Some(group) = &self.metadata_fold
                        {
                            toggle = group.folds.iter().position(|fold| {
                                let range = group.display_range(fold);
                                view.row_at(range.start) == i
                                    && (local.x < 0.
                                        || range.contains(&at)
                                            && (fold.collapsed()
                                                || at
                                                    < range.start
                                                        + fold.expanded_header_len(&self.source)))
                            });
                        }
                    }
                }
                if response.has_focus() {
                    let previous = view.caret;
                    view.keyboard(self, ui, height, rect.min);
                    if previous != view.caret {
                        self.navigation_position = self
                            .display_to_source(view.caret)
                            .unwrap_or(self.navigation_position);
                        view.selected_word = None;
                        self.highlight = None;
                    }
                }
                let selection = view.selection();
                let target = self
                    .highlight
                    .as_ref()
                    .map(|r| self.source_to_display(r.start)..self.source_to_display(r.end));
                let mut tooltip = None;
                for i in first..last {
                    let row = view.rows[i];
                    let pos = origin(i);
                    let start = row.start as usize;
                    let galley = &view.visible[&i];
                    let line_number = pos - egui::vec2(6., 0.);
                    if i == 0 || row.line != view.rows[i - 1].line {
                        if target.as_ref().is_some_and(|t| view.row_at(t.start) == i) {
                            painter.rect_filled(
                                egui::Rect::from_min_size(
                                    egui::pos2(rect.left(), pos.y),
                                    egui::vec2(gutter - 2., height),
                                ),
                                2.,
                                jump_gutter_tint(theme),
                            );
                        }
                        painter.text(
                            line_number,
                            egui::Align2::RIGHT_TOP,
                            row.line.to_string(),
                            font.clone(),
                            fg.gamma_multiply(0.65),
                        );
                    }
                    let highlight = |range, fill| {
                        if let Some(bounds) = span_rect(galley, start, range, pos, height) {
                            painter.rect_filled(bounds, 1., fill);
                        }
                    };
                    if let Some(t) = &target {
                        highlight(t.clone(), jump_tint(theme));
                    }
                    if paint_selection {
                        if let Some(word) = &view.selected_word {
                            for found in
                                crate::word_occurrences::occurrences(&galley.job.text, word)
                            {
                                highlight(
                                    start + found.start..start + found.end,
                                    Color32::from_rgba_unmultiplied(100, 190, 230, 55),
                                );
                            }
                        }
                        if !selection.is_empty() {
                            highlight(selection.clone(), ui.visuals().selection.bg_fill);
                        }
                    }
                    painter.galley(pos, galley.clone(), fg);
                    if let Some(link) = &hover
                        && let Some(r) = span_rect(
                            galley,
                            start,
                            self.source_to_display(self.names.display(link.start))
                                ..self.source_to_display(self.names.display(link.end)),
                            pos,
                            height,
                        )
                    {
                        painter.line_segment(
                            [r.left_bottom(), r.right_bottom()],
                            egui::Stroke::new(1.0_f32, fg),
                        );
                        if link.label.starts_with(rdx::resource_table::PREFIX) {
                            let text = link
                                .label
                                .split_once(" | ")
                                .map_or(link.label.as_str(), |(_, s)| s);
                            tooltip = Some((link.start, r, text.to_owned()));
                        }
                    }
                    if let Some(at) = jump
                        && view.row_at(at) == i
                        && !self.word_wrap
                    {
                        let caret = galley
                            .pos_from_ccursor(egui::text::CCursor::new(at.saturating_sub(start)))
                            .translate(pos.to_vec2());
                        ui.scroll_to_rect_animation(
                            caret,
                            Some(egui::Align::Center),
                            egui::style::ScrollAnimation::none(),
                        );
                    }
                }
                if let Some(group) = &self.metadata_fold {
                    let start = view.fold_rows.partition_point(|&row| row < first);
                    for (&i, fold) in view.fold_rows[start..].iter().zip(&group.folds[start..]) {
                        if i >= last {
                            break;
                        }
                        painter.text(
                            egui::pos2(rect.left(), origin(i).y),
                            egui::Align2::LEFT_TOP,
                            if fold.expanded { "▼" } else { "▶" },
                            font.clone(),
                            fg,
                        );
                    }
                }
                self.link_tooltip.show(ui, response.id, rect.min, tooltip);
                if !ui.input(|inp| crate::screenshot::modifier_held(&inp.modifiers)) {
                    if response.secondary_clicked() {
                        self.menu_link = hover;
                        self.menu_selection = (!selection.is_empty()).then_some(selection);
                    }
                    response.context_menu(|ui| self.source_menu(ui, &mut clicked));
                }
            });
        });
        self.document_body_rect = Some(frame.response.rect.intersect(ui.clip_rect()));
        if let Some(index) = toggle
            && let Some(group) = &mut self.metadata_fold
        {
            let fold = &mut group.folds[index];
            fold.expanded = !fold.expanded;
            let position = self
                .original_search_match
                .clone()
                .filter(|range| fold.expanded && fold.overlaps(range));
            self.jump = Some(position.as_ref().map_or(fold.chars.start, |r| r.start));
            self.highlight = position;
            ui.ctx().request_repaint();
        } else {
            self.large = Some(view);
        }
        clicked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(
        ctx: &egui::Context,
        doc: &mut CodeDocument,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1024., 680.),
                )),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    doc.show(ui, CodeTheme::Ocean, 14.);
                });
            },
        )
    }

    fn assert_visible(ctx: &egui::Context, doc: &mut CodeDocument) {
        frame(ctx, doc, vec![]);
        frame(ctx, doc, vec![]);
        let view = doc.large.as_ref().unwrap();
        let position = doc.source_to_display(doc.navigation_position);
        let row = view.row_at(position);
        assert!(
            view.visible.contains_key(&row),
            "missing destination {row} in {:?}..{:?}",
            view.visible.keys().next(),
            view.visible.keys().last()
        );
        assert!(view.visible.len() < 60);
        assert!(doc.cache.is_none());
    }

    #[test]
    fn large_jump_find_wrap_and_copy_reach_the_entire_source() {
        let src = format!(
            "import sample.A;\nimport sample.B;\n{}void anchor() {{}}\n{}final int last = 1;",
            "String s = \"λ\";\n".repeat(28000),
            "// line\n".repeat(40000)
        );
        let at = src[..src.find("anchor").unwrap()].chars().count();
        let mut doc = CodeDocument::new(src.clone(), "java");
        doc.set_links(vec![CodeLink {
            start: at,
            end: at + 6,
            label: "X.anchor()V".into(),
        }]);
        let ctx = egui::Context::default();
        for wrap in [false, true] {
            doc.set_word_wrap(wrap);
            doc.jump_to_range(at, at + 6).unwrap();
            assert_visible(&ctx, &mut doc);
            assert_eq!(
                doc.link_at(doc.navigation_position()).unwrap().label,
                "X.anchor()V"
            );
            let display = doc.source_to_display(at);
            assert_eq!(doc.copy_display_range(display..display + 6), "anchor");
            doc.find.query = "last".into();
            doc.update_find();
            assert_visible(&ctx, &mut doc);
            doc.jump_to(0).unwrap();
            assert_visible(&ctx, &mut doc);
        }
        assert_eq!(doc.clipboard_source(), src);
        doc.discard_layout_cache();
        assert!(doc.large.is_none());
    }

    #[test]
    fn large_pointer_navigation_and_keyboard_copy_use_document_offsets() {
        let prefix = "int value = 42;\n".repeat(38_000);
        let source = format!(
            "{prefix}X._rdx_30315447.A00();\n{}",
            "// tail\n".repeat(200)
        );
        let at = source.find("A00").unwrap();
        let mut doc = CodeDocument::new(source, "java");
        doc.set_links(vec![CodeLink {
            start: at,
            end: at + 3,
            label: "X.01TG.A00()V".into(),
        }]);
        doc.jump_to(at).unwrap();
        let ctx = egui::Context::default();
        assert_visible(&ctx, &mut doc);
        let output = frame(&ctx, &mut doc, vec![]);
        let point = output
            .shapes
            .iter()
            .find_map(|s| {
                if let egui::Shape::Text(t) = &s.shape
                    && t.galley.text() == "X.01TG.A00();"
                {
                    let left = t.galley.pos_from_ccursor(egui::text::CCursor::new(7));
                    let right = t.galley.pos_from_ccursor(egui::text::CCursor::new(8));
                    Some(t.pos + egui::vec2((left.left() + right.left()) * 0.5, left.center().y))
                } else {
                    None
                }
            })
            .expect("visible destination row");
        let mut clicked = None;
        for pressed in [true, false, true, false] {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1024., 680.),
                    )),
                    events: vec![
                        egui::Event::PointerMoved(point),
                        egui::Event::PointerButton {
                            pos: point,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        clicked = doc.show(ui, CodeTheme::Ocean, 14.);
                    });
                },
            );
        }
        assert_eq!(clicked, Some(at));
        let copied = frame(&ctx, &mut doc, vec![egui::Event::Copy]);
        assert!(
            copied
                .platform_output
                .commands
                .iter()
                .any(|c| matches!(c,egui::OutputCommand::CopyText(text) if text=="A00"))
        );
        let copied = frame(
            &ctx,
            &mut doc,
            vec![
                egui::Event::Key {
                    key: egui::Key::A,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::COMMAND,
                },
                egui::Event::Copy,
            ],
        );
        let expected = doc.clipboard_source();
        assert!(
            copied
                .platform_output
                .commands
                .iter()
                .any(|c| matches!(c,egui::OutputCommand::CopyText(text) if text==&expected))
        );
    }

    fn color_at(job: &LayoutJob, byte: usize) -> Color32 {
        job.sections
            .iter()
            .find(|section| section.byte_range.contains(&byte))
            .unwrap()
            .format
            .color
    }

    fn assert_row_colors(
        view: &View,
        doc: &CodeDocument,
        row: usize,
        reference: &LayoutJob,
        start: usize,
    ) {
        let galley = &view.visible[&row];
        assert_eq!(galley.text(), view.row_text(doc, row));
        for (byte, _) in galley.text().char_indices() {
            assert_eq!(
                color_at(&galley.job, byte),
                color_at(reference, start + byte),
                "row {row}, byte {byte}, {:?}",
                view.style.0
            );
        }
    }

    #[test]
    fn wrapped_strings_keep_logical_line_colors_after_direct_jump() {
        let line = r#"    v0_218 = "instagram://extbrowser/?url={url}&ad_id={?ad_id}&sot_exp_id={?sot_exp_id}&sot_ver_id={?sot_ver_id}&tracking_token={?tracking_token}&force_custom_tab={?force_custom_tab} λ\"more"; int after = 1; // end"#;
        let doc = CodeDocument::new(line.to_owned(), "java");
        let ctx = egui::Context::default();
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                for columns in [23, line.find("{?tracking_token}").unwrap()] {
                    let mut view = View::new(&doc, columns);
                    for theme in [CodeTheme::QuietLight, CodeTheme::Ocean] {
                        let reference = doc.job_for_text(theme, 14., line);
                        assert_ne!(
                            color_at(&reference, line.find("instagram").unwrap()),
                            color_at(&reference, line.find("int after").unwrap())
                        );
                        // The opening quote may be above the viewport on first paint.
                        view.prepare(&doc, ui, theme, 14., 1..view.rows.len());
                        assert!(!view.visible.contains_key(&0));
                        for &row in view.visible.keys() {
                            assert_row_colors(
                                &view,
                                &doc,
                                row,
                                &reference,
                                view.rows[row].byte as usize,
                            );
                        }
                    }
                }
            });
        });
    }

    #[test]
    fn huge_literal_resumes_after_split_escape_with_no_extra_display_bytes() {
        let columns = 64;
        let stride = rows_per_block(columns);
        let head = "String s = \"";
        let line = format!(
            "{head}{}\\\"{{?token}}\"; int after = 1;",
            "λ".repeat(3 * columns * stride - head.len() - 1)
        );
        let doc = CodeDocument::new(line.clone(), "java");
        let mut view = View::new(&doc, columns);
        let reference = doc.job_for_text(CodeTheme::Ocean, 14., &line);
        let ctx = egui::Context::default();
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                for row in [3 * stride, stride + 1, 2 * stride] {
                    view.prepare(&doc, ui, CodeTheme::Ocean, 14., row..row + 1);
                    assert_eq!(view.visible.len(), 1);
                    assert_row_colors(&view, &doc, row, &reference, view.rows[row].byte as usize);
                }
            });
        });
    }

    #[test]
    fn large_wraps_single_long_lines_without_losing_unicode_offsets() {
        let source = "λ".repeat(THRESHOLD);
        let mut doc = CodeDocument::new(source, "java");
        doc.jump_to(THRESHOLD - 2).unwrap();
        let ctx = egui::Context::default();
        assert_visible(&ctx, &mut doc);
        let view = doc.large.as_ref().unwrap();
        assert!(
            view.visible
                .values()
                .all(|g| g.job.text.chars().count() <= MAX_COLUMNS)
        );
        assert_eq!(view.rows.last().unwrap().line, 1);
    }

    #[test]
    #[ignore = "Set RDX_TEST_APK to the Instagram APK to exercise the 10 MB class"]
    fn real_large_navigation_and_frame_budget() {
        let path = std::env::var_os("RDX_TEST_APK").unwrap();
        let mut engine = rdx::engine::NativeEngine::start().unwrap();
        engine
            .open_with_limits(
                std::path::Path::new(&path),
                rdx::load_limits::LoadLimits::Large,
            )
            .unwrap();
        let name = "X.02Mq";
        let ctx = egui::Context::default();
        crate::code_fonts::install(&ctx);
        for mode in [
            rdx::alternate_source::FallbackEngine::None,
            rdx::alternate_source::FallbackEngine::RadGuard,
        ] {
            engine.set_alternate_source_engine(mode);
            let start = std::time::Instant::now();
            let code = engine.decompile_shared(name).unwrap();
            let link = code
                .links
                .iter()
                .find(|l| l.label.starts_with("X.02Mq.A02("))
                .unwrap();
            let dest = engine.navigate_graph_method_shared(&link.label).unwrap();
            let loaded = start.elapsed();
            let mut doc = CodeDocument::from_shared(
                dest.code.source.clone(),
                dest.code.links.clone(),
                "java",
            );
            doc.set_word_wrap(true);
            doc.jump_to(dest.position).unwrap();
            let init = start.elapsed() - loaded;
            let tick = std::time::Instant::now();
            assert_visible(&ctx, &mut doc);
            let render = tick.elapsed();
            let view = doc.large.as_ref().unwrap();
            let galley_bytes = view
                .visible
                .values()
                .map(|g| super::galley_bytes(g))
                .sum::<usize>();
            let row = view.row_at(doc.source_to_display(doc.navigation_position));
            assert!(view.row_text(&doc, row).contains("A02"));
            eprintln!(
                "{mode:?} source={} rows={} visible={} meshes={} prepare={loaded:?} init={init:?} two_frames={render:?}",
                doc.text().len(),
                view.rows.len(),
                view.visible.len(),
                galley_bytes
            );
            assert!(galley_bytes < 8 * 1024 * 1024);
            if mode == rdx::alternate_source::FallbackEngine::RadGuard {
                let route = doc
                    .text()
                    .find("= \"instagram://extbrowser/?url={url}&ad_id=")
                    .unwrap();
                doc.jump_to(doc.text()[..route].chars().count()).unwrap();
                assert_visible(&ctx, &mut doc);
                let view = doc.large.as_ref().unwrap();
                let row = view.row_at(doc.source_to_display(doc.navigation_position));
                let line = view.rows[row].line;
                let first = view.rows.partition_point(|r| r.line < line);
                let end = view.rows.partition_point(|r| r.line <= line);
                let start = view.rows[first].byte as usize;
                let text = view.text(&doc)[start..].lines().next().unwrap();
                assert!(text.contains("{?tracking_token}"));
                assert!(end > first + 1);
                let reference = doc.job_for_text(CodeTheme::Ocean, 14., text);
                for i in first..end {
                    assert_row_colors(
                        view,
                        &doc,
                        i,
                        &reference,
                        view.rows[i].byte as usize - start,
                    );
                }
                eprintln!(
                    "Verified colors on line {line} over {} screen rows",
                    end - first
                );
                let native = engine.decompile_for_search(name).unwrap();
                let begin = native.source.find(".method X.02Mq.A02(").unwrap();
                let end = begin + native.source[begin..].find("\n.end method").unwrap();
                let mut destinations = Vec::new();
                for (relative, _) in native.source[begin..end].match_indices("url=") {
                    let byte = begin + relative;
                    let hit = native.source[..byte].chars().count();
                    let (_, mapped) = engine
                        .browse_search_range(
                            name,
                            &native.source,
                            &native.source_hash,
                            hit..hit + 4,
                        )
                        .unwrap();
                    let range = mapped.unwrap();
                    assert!(!doc.jump_to_search_range(range.start, range.end).unwrap());
                    assert_visible(&ctx, &mut doc);
                    let shown = doc.highlight.clone().unwrap();
                    assert_eq!(doc.copy_source_range(shown.clone()), "url=");
                    assert_eq!(doc.navigation_position(), range.start);
                    assert_eq!(
                        doc.text()
                            .chars()
                            .skip(range.start)
                            .take(10)
                            .collect::<String>(),
                        native.source[byte..].chars().take(10).collect::<String>()
                    );
                    let view = doc.large.as_ref().unwrap();
                    let row = view.row_at(doc.source_to_display(shown.start));
                    eprintln!(
                        "url= hit {} -> Java line {} display offset {}",
                        destinations.len() + 1,
                        view.rows[row].line,
                        shown.start
                    );
                    destinations.push(range.start);
                }
                assert_eq!(destinations.len(), 3);
                assert!(destinations[2] < destinations[0] && destinations[0] < destinations[1]);
                let op = begin + native.source[begin..end].find("const-string").unwrap();
                let hit = native.source[..op].chars().count();
                let (_, mapped) = engine
                    .browse_search_range(name, &native.source, &native.source_hash, hit..hit + 12)
                    .unwrap();
                let range = mapped.unwrap();
                assert!(doc.jump_to_search_range(range.start, range.end).unwrap());
                assert_visible(&ctx, &mut doc);
                assert_eq!(
                    doc.copy_source_range(doc.highlight.clone().unwrap()),
                    "const-string"
                );
            }
            if let Some(group) = &doc.metadata_fold
                && let Some(fold) = group
                    .folds
                    .iter()
                    .rev()
                    .find(|f| matches!(f.kind, metadata_fold::FoldKind::OriginalDex))
            {
                let inside = fold.chars.start + 5;
                doc.jump_to(inside).unwrap();
                assert_visible(&ctx, &mut doc);
            }
            doc.jump_to(doc.text().chars().count() - 1).unwrap();
            assert_visible(&ctx, &mut doc);
        }
    }
}
