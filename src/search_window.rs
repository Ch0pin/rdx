//! Dedicated project-wide text-search window. Searching runs outside the UI thread.
use crate::search::{SearchHit, SearchQuery, SearchSummary, SearchUpdate};
use crate::settings::{DEFAULT_MAX_RESULTS, MAX_RESULTS_RANGE, SearchPreferences};
use eframe::egui;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchMode {
    Class,
    Code,
    Methods,
    Fields,
}
impl SearchMode {
    pub const ALL: [Self; 4] = [Self::Class, Self::Code, Self::Methods, Self::Fields];
    pub fn label(self) -> &'static str {
        match self {
            Self::Class => "Class",
            Self::Code => "Code",
            Self::Methods => "Methods",
            Self::Fields => "Fields",
        }
    }
    fn apply(self, query: &mut SearchQuery) {
        query.classes = self == Self::Class;
        query.code = self == Self::Code;
        query.methods = self == Self::Methods;
        query.fields = self == Self::Fields;
    }
}

#[derive(Default)]
pub struct SearchActions {
    pub start: Option<SearchQuery>,
    pub cancel: bool,
    /// Continue the scan that stopped at the limit, now that it has room.
    pub resume: bool,
    pub open: Option<SearchHit>,
}

/// Status shown before a search runs.
const IDLE_STATUS: &str = "Choose a scope and enter text to search.";

pub struct SearchWindow {
    pub visible: bool,
    pub keep_open: bool,
    selected_result: Option<usize>,
    pub running: bool,
    pub results: Vec<SearchHit>,
    pub query: SearchQuery,
    pub status: String,
    scanned: usize,
    total: usize,
    hits: usize,
    skipped: usize,
    auto_search: bool,
    changed_at: Option<Instant>,
    cancel_requested: bool,
    errors: Vec<String>,
    was_visible: bool,
    /// Raise the native window once for an explicit open, never for worker updates.
    focus_requested: bool,
    started_at: Option<Instant>,
    node_fraction: f32,
    preview_cache: VecDeque<((usize, bool), egui::text::LayoutJob)>,
    result_preview_width: Option<(usize, f32, f32)>,
    exclusion_input: String,
    mode_changed: bool,
    stale_scope: bool,
    /// Matches a scan reports before it stops; shown in the options row.
    pub max_results: usize,
    /// The limit the control showed last, to notice edits.
    shown_limit: usize,
    /// The limit changed; a stopped scan continues once the edit settles.
    limit_edited: bool,
    /// The last scan stopped at the limit with work remaining.
    limited: bool,
    /// Counters of the stopped scan that a continuation builds on.
    base_scanned: usize,
    base_hits: usize,
    base_skipped: usize,
    /// Time spent by the stopped scans a continuation builds on.
    elapsed: Duration,
}

impl Default for SearchWindow {
    fn default() -> Self {
        Self {
            visible: false,
            keep_open: false,
            selected_result: None,
            running: false,
            results: Vec::new(),
            query: SearchQuery {
                exclude_compiler_metadata: true,
                ..SearchQuery::default()
            },
            status: IDLE_STATUS.into(),
            scanned: 0,
            total: 0,
            hits: 0,
            skipped: 0,
            auto_search: false,
            changed_at: None,
            cancel_requested: false,
            errors: Vec::new(),
            was_visible: false,
            focus_requested: false,
            started_at: None,
            node_fraction: 0.5,
            preview_cache: VecDeque::new(),
            result_preview_width: None,
            exclusion_input: String::new(),
            mode_changed: false,
            stale_scope: false,
            max_results: DEFAULT_MAX_RESULTS,
            shown_limit: DEFAULT_MAX_RESULTS,
            limit_edited: false,
            limited: false,
            base_scanned: 0,
            base_hits: 0,
            base_skipped: 0,
            elapsed: Duration::ZERO,
        }
    }
}

impl SearchWindow {
    fn measured_preview_width(&mut self, ui: &egui::Ui) -> f32 {
        let scale = ui.ctx().pixels_per_point();
        let (mut count, _, mut width) = self
            .result_preview_width
            .filter(|(count, old_scale, _)| *count <= self.results.len() && *old_scale == scale)
            .unwrap_or((0, scale, 0.0));
        ui.fonts(|fonts| {
            for hit in &self.results[count..] {
                let font = egui::FontId::monospace(13.0);
                width = width.max(
                    fonts
                        .layout_no_wrap(hit.preview.clone(), font, egui::Color32::WHITE)
                        .size()
                        .x
                        + 16.0,
                );
                count += 1;
            }
        });
        self.result_preview_width = Some((count, scale, width));
        width
    }

    pub fn viewport_id() -> egui::ViewportId {
        egui::ViewportId::from_hash_of("rdx_text_search")
    }

    pub fn wake(ctx: &egui::Context) {
        // Only the root App::update drains worker events. The active viewport
        // can be Search when a background worker asks for a repaint.
        ctx.request_repaint_of(egui::ViewportId::ROOT);
        ctx.request_repaint_of(Self::viewport_id());
    }

    pub fn mode(&self) -> SearchMode {
        if self.query.classes {
            SearchMode::Class
        } else if self.query.methods {
            SearchMode::Methods
        } else if self.query.fields {
            SearchMode::Fields
        } else {
            SearchMode::Code
        }
    }

    pub fn open_mode(&mut self, mode: SearchMode) {
        let before = self.query.clone();
        mode.apply(&mut self.query);
        self.visible = true;
        self.focus_requested = true;
        if before != self.query {
            self.mode_changed = true;
            self.stale_scope = self.running;
            self.results.clear();
            self.preview_cache.clear();
            self.result_preview_width = None;
            self.selected_result = None;
            self.errors.clear();
            self.scanned = 0;
            self.total = 0;
            self.hits = 0;
            self.limited = false;
            self.status = format!("{} search — enter text to search.", mode.label());
        }
    }

    pub fn preferences(&self) -> SearchPreferences {
        SearchPreferences {
            classes: self.query.classes,
            methods: self.query.methods,
            fields: self.query.fields,
            code: self.query.code,
            resources: self.query.resources,
            comments: self.query.comments,
            exclude_compiler_metadata: self.query.exclude_compiler_metadata,
            excluded_packages: self.query.excluded_packages.clone(),
            case_sensitive: self.query.case_sensitive,
            regex: self.query.regex,
            auto_search: self.auto_search,
            keep_open: self.keep_open,
            max_results: self.max_results,
        }
    }

    pub fn restore_preferences(&mut self, preferences: &SearchPreferences) {
        self.query.classes = preferences.classes;
        self.query.methods = preferences.methods;
        self.query.fields = preferences.fields;
        self.query.code = preferences.code;
        self.query.resources = preferences.resources;
        self.query.comments = preferences.comments;
        self.query.exclude_compiler_metadata = preferences.exclude_compiler_metadata;
        self.query.excluded_packages = preferences.excluded_packages.clone();
        self.query.case_sensitive = preferences.case_sensitive;
        self.query.regex = preferences.regex;
        self.auto_search = preferences.auto_search;
        self.keep_open = preferences.keep_open;
        self.max_results = preferences
            .max_results
            .clamp(*MAX_RESULTS_RANGE.start(), *MAX_RESULTS_RANGE.end());
        self.shown_limit = self.max_results;
        self.mode().apply(&mut self.query);
    }

    pub fn begin(&mut self) {
        self.stale_scope = false;
        self.mode_changed = false;
        self.running = true;
        self.results.clear();
        self.preview_cache.clear();
        self.result_preview_width = None;
        self.selected_result = None;
        self.errors.clear();
        self.cancel_requested = false;
        self.changed_at = None;
        self.started_at = Some(Instant::now());
        self.scanned = 0;
        self.total = 0;
        self.hits = 0;
        self.skipped = 0;
        self.limited = false;
        self.base_scanned = 0;
        self.base_hits = 0;
        self.base_skipped = 0;
        self.elapsed = Duration::ZERO;
        self.status = "Starting search…".into();
    }

    /// Continue a scan that stopped at the limit, keeping what it found.
    pub fn resume(&mut self) {
        self.stale_scope = false;
        self.mode_changed = false;
        self.running = true;
        self.cancel_requested = false;
        self.changed_at = None;
        self.started_at = Some(Instant::now());
        self.base_scanned = self.scanned;
        self.base_hits = self.hits;
        self.base_skipped = self.skipped;
        self.limited = false;
        self.status = "Continuing search…".into();
    }

    /// The last scan stopped at the limit with work remaining.
    pub fn limited(&self) -> bool {
        self.limited
    }

    /// Closing the window ends the search session: the next open starts with
    /// an empty query and no results, while the scope options stay as set.
    /// Hiding the window to show a selected result keeps the session.
    fn end_session(&mut self) {
        // The worker still owns the cancelled query until its cancellation
        // completes. Do not list its late batches in the fresh window.
        self.stale_scope = self.running;
        self.query.text.clear();
        self.results.clear();
        self.preview_cache.clear();
        self.result_preview_width = None;
        self.selected_result = None;
        self.errors.clear();
        self.scanned = 0;
        self.total = 0;
        self.hits = 0;
        self.skipped = 0;
        self.limited = false;
        self.base_scanned = 0;
        self.base_hits = 0;
        self.base_skipped = 0;
        self.elapsed = Duration::ZERO;
        self.status = IDLE_STATUS.into();
    }

    /// Matches the limit still allows beyond those listed.
    pub fn room(&self) -> usize {
        self.max_results.saturating_sub(self.hits)
    }

    pub fn update(&mut self, update: SearchUpdate) {
        if self.stale_scope {
            return;
        }
        match update {
            SearchUpdate::Batch(hits) => self.results.extend(hits),
            SearchUpdate::Progress {
                scanned,
                total,
                hits,
                skipped,
            } => {
                // A continuation reports its own progress on top of the stopped scan.
                self.scanned = self.base_scanned + scanned;
                self.total = self.base_scanned + total;
                self.hits = self.base_hits + hits;
                self.skipped = self.base_skipped + skipped;
            }
        }
    }

    pub fn finish(&mut self, summary: SearchSummary) {
        self.running = false;
        self.cancel_requested = false;
        if self.stale_scope {
            self.stale_scope = false;
            self.started_at = None;
            return;
        }
        self.scanned = self.base_scanned + summary.scanned;
        self.total = self.base_scanned + summary.total;
        self.hits = self.base_hits + summary.hits;
        self.skipped = self.base_skipped + summary.skipped;
        self.limited = summary.limited;
        if let Some(started) = self.started_at.take() {
            self.elapsed += started.elapsed();
        }
        self.status = if self.limited {
            format!(
                "Stopped at {} matches (limit) · {} skipped",
                thousands(self.hits as f64),
                self.skipped
            )
        } else {
            let state = if summary.cancelled {
                "Cancelled — partial results"
            } else if self.skipped > 0 {
                "Search complete — partial coverage"
            } else {
                "Search complete"
            };
            format!("{state}: {} matches · {} skipped", self.hits, self.skipped)
        };
        self.status
            .push_str(&format!(" · {:.2} s", self.elapsed.as_secs_f64()));
        // A continuation keeps the errors of the scan it continues.
        self.errors.extend(summary.errors);
        if !self.errors.is_empty() {
            self.status
                .push_str(&format!(" · {} errors", self.errors.len()));
        }
    }

    pub fn error(&mut self, error: String) {
        self.results.clear();
        self.preview_cache.clear();
        self.result_preview_width = None;
        self.selected_result = None;
        self.running = false;
        self.cancel_requested = false;
        self.changed_at = None;
        self.started_at = None;
        self.limited = false;
        self.status = format!("Search failed: {error}");
        self.errors = vec![error];
    }

    pub fn show(&mut self, ctx: &egui::Context, can_start: bool) -> SearchActions {
        if !self.visible {
            self.was_visible = false;
            self.focus_requested = false;
            return SearchActions::default();
        }
        if std::mem::take(&mut self.focus_requested) {
            ctx.send_viewport_cmd_to(Self::viewport_id(), egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd_to(Self::viewport_id(), egui::ViewportCommand::Focus);
        }
        ctx.show_viewport_immediate(
            Self::viewport_id(),
            egui::ViewportBuilder::default()
                .with_title(format!("RDX — {} search", self.mode().label()))
                .with_inner_size([1000.0, 600.0])
                .with_min_inner_size([640.0, 300.0]),
            |ctx, _class| self.show_contents(ctx, can_start),
        )
    }

    fn show_contents(&mut self, ctx: &egui::Context, can_start: bool) -> SearchActions {
        if self.running {
            ctx.request_repaint_after_for(Duration::from_millis(100), egui::ViewportId::ROOT);
        }
        let mut actions = SearchActions::default();
        if !self.visible {
            self.was_visible = false;
            return actions;
        }
        let before = self.query.clone();
        let auto_before = self.auto_search;
        let mut visible = self.visible;
        let closed = ctx.input(|input| input.viewport().close_requested());
        if closed {
            visible = false;
        }
        egui::TopBottomPanel::bottom("rdx_search_options").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.auto_search, "Auto search")
                    .on_hover_text("Search 600 ms after typing stops. Changes cancel the current search first.");
                ui.checkbox(&mut self.keep_open, "Keep open")
                    .on_hover_text("Keep the search window available behind the code window when selecting a result.");
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            let scope_selected = self.query.classes
                || self.query.methods
                || self.query.fields
                || self.query.code
                || self.query.resources
                || self.query.comments;
            let ready = can_start && !self.query.text.is_empty() && scope_selected;
            ui.horizontal(|ui| {
                ui.label("Search:");
                let input = ui.add_sized(
                    [ui.available_width() - 170.0, 24.0],
                    egui::TextEdit::singleline(&mut self.query.text)
                        .hint_text("Text or regular expression")
                        .id(egui::Id::new("rdx_search_query")),
                );
                let enter =
                    input.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
                if !self.was_visible {
                    input.request_focus();
                }
                if (ui
                    .add_enabled(ready && !self.running, egui::Button::new("Search"))
                    .clicked()
                    || (enter && ready && !self.running))
                    && !self.query.text.is_empty()
                {
                    actions.start = Some(self.query.clone());
                }
                if ui
                    .add_enabled(
                        self.running && !self.cancel_requested,
                        egui::Button::new("Cancel"),
                    )
                    .clicked()
                {
                    self.changed_at = None;
                    self.cancel_requested = true;
                    actions.cancel = true;
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Scope:");
                let mut selected = true;
                ui.add_enabled(
                    false,
                    egui::Checkbox::new(&mut selected, self.mode().label()),
                );
                ui.checkbox(&mut self.query.resources, "Resources");
                ui.checkbox(&mut self.query.comments, "Comments");
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.query.case_sensitive, "Case sensitive");
                ui.checkbox(&mut self.query.regex, "Regex");
                ui.checkbox(
                    &mut self.query.exclude_compiler_metadata,
                    "Exclude compiler metadata",
                )
                .on_hover_text(
                    "Skip Kotlin Metadata and SourceDebugExtension annotations in source matches.",
                );
                ui.menu_button(
                    format!(
                        "Excluded packages ({}) ▾",
                        self.query.excluded_packages.len()
                    ),
                    |ui| {
                        ui.label("Remove a package to include it in searches.");
                        let mut remove = None;
                        egui::ScrollArea::vertical()
                            .max_height(220.0)
                            .show(ui, |ui| {
                                for (index, package) in
                                    self.query.excluded_packages.iter().enumerate()
                                {
                                    ui.push_id(index, |ui| {
                                        ui.horizontal(|ui| {
                                            if ui.small_button("Remove").clicked() {
                                                remove = Some(index);
                                            }
                                            ui.monospace(package);
                                        });
                                    });
                                }
                            });
                        if let Some(index) = remove {
                            self.query.excluded_packages.remove(index);
                        }
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.exclusion_input)
                                    .desired_width(170.0)
                                    .hint_text("com.example.*"),
                            );
                            let candidate =
                                crate::search::normalize_exclusion(&self.exclusion_input);
                            let valid = candidate
                                .as_ref()
                                .is_some_and(|s| !self.query.excluded_packages.contains(s))
                                && self.query.excluded_packages.len() < 128;
                            if ui.add_enabled(valid, egui::Button::new("Add")).clicked() {
                                self.query.excluded_packages.push(candidate.unwrap());
                                self.exclusion_input.clear();
                            }
                        });
                        ui.horizontal(|ui| {
                            if ui.button("Restore defaults").clicked() {
                                self.query.excluded_packages =
                                    crate::settings::default_excluded_packages();
                            }
                            if ui
                                .add_enabled(
                                    !self.query.excluded_packages.is_empty(),
                                    egui::Button::new("Remove All"),
                                )
                                .clicked()
                            {
                                self.query.excluded_packages.clear();
                            }
                        });
                        ui.weak("Package and subpackages; resources are unaffected.");
                    },
                );

                ui.label("Package:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.query.package)
                        .desired_width(220.0)
                        .hint_text("e.g. com.example"),
                )
                .on_hover_text("Limits class-based scopes; resources are unaffected.");

                ui.label("Max results:");
                let limit = ui
                    .add(
                        egui::DragValue::new(&mut self.max_results)
                            .range(MAX_RESULTS_RANGE)
                            .speed(10.0)
                            .custom_formatter(|value, _| thousands(value))
                            .custom_parser(parse_limit),
                    )
                    .on_hover_text(
                        "Stops the scan at this many matches. Raising it after a stop continues from where the scan stopped.",
                    );
                if self.max_results != self.shown_limit {
                    self.shown_limit = self.max_results;
                    self.limit_edited = true;
                }
                // Continue once the edit settles: the drag ends or the field loses focus.
                if self.limit_edited && !limit.dragged() && !limit.has_focus() {
                    if !self.limited || self.max_results <= self.hits {
                        self.limit_edited = false;
                    } else if !self.running && can_start {
                        self.limit_edited = false;
                        actions.resume = true;
                    }
                }
            });
            if !can_start && !self.running {
                ui.label("Open a project, or wait for the current engine operation to finish.");
            } else if !scope_selected {
                ui.label("Select at least one search scope.");
            }
            ui.separator();
            if self.running {
                let fraction = if self.total == 0 {
                    0.0
                } else {
                    (self.scanned as f32 / self.total as f32).clamp(0.0, 1.0)
                };
                ui.add(
                    egui::ProgressBar::new(fraction)
                        .desired_width(ui.available_width())
                        .animate(self.total == 0)
                        .text(format!(
                            "{} {:.0}%",
                            if self.cancel_requested {
                                "Cancelling…"
                            } else {
                                "Searching…"
                            },
                            (fraction * 100.0).floor().min(99.0)
                        )),
                );
            } else {
                ui.label(&self.status);
            }
            if !self.errors.is_empty() {
                egui::CollapsingHeader::new("Search errors").show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(90.0)
                        .show(ui, |ui| {
                            for error in &self.errors {
                                ui.label(error);
                            }
                        });
                });
            }
            ui.separator();
            let preview_width = self.measured_preview_width(ui);
            let fraction = self.node_fraction.clamp(0.1, 0.9);
            let viewport_width = ui.available_width();
            let minimum = 140.0_f32.min(viewport_width / 2.0);
            // Column geometry follows the viewport and the user's divider,
            // never the length of a result's declaration.
            let node_width = (viewport_width * fraction)
                .clamp(minimum, viewport_width - minimum);
            // A long code preview expands its own column, keeping short node
            // names and the beginning of the code visible before scrolling.
            let table_width = node_width + (viewport_width - node_width).max(preview_width);
            let header_height = 24.0;
            let (header, _) = ui.allocate_exact_size(
                egui::vec2(ui.available_width(), header_height),
                egui::Sense::hover(),
            );
            crate::ui_style::result_header(ui, header);
            ui.separator();
            let row_height = 28.0;
            let mut content_left = header.left();
            egui::ScrollArea::both()
                .id_salt("rdx_search_results")
                .auto_shrink([false, false])
                .show_rows(ui, row_height, self.results.len(), |ui, rows| {
                    ui.set_min_width(table_width);
                    content_left = ui.min_rect().left();
                    for index in rows {
                        let hit = &self.results[index];
                        ui.push_id(index, |ui| {
                            let title = hit.title();
                            let (rect, response) = ui.allocate_exact_size(
                                egui::vec2(table_width, row_height - ui.spacing().item_spacing.y),
                                egui::Sense::click(),
                            );
                            crate::ui_style::result_row(
                                ui, rect, index, self.selected_result == Some(index),
                                response.hovered() || response.has_focus(),
                            );
                            let icon = match hit.origin.target {
                                crate::search::SearchTarget::Class(_) => {
                                    crate::icons::Icon::Classes
                                }
                                crate::search::SearchTarget::Resource(_) => {
                                    crate::icons::Icon::Resources
                                }
                            };
                            crate::icons::paint(
                                ui,
                                egui::Rect::from_min_size(rect.min, egui::vec2(18.0, 18.0)),
                                icon,
                            );
                            let divider = rect.left() + node_width;
                            ui.painter().line_segment(
                                [
                                    egui::pos2(divider, rect.top()),
                                    egui::pos2(
                                        divider,
                                        rect.bottom() + ui.spacing().item_spacing.y,
                                    ),
                                ],
                                ui.visuals().widgets.noninteractive.bg_stroke,
                            );
                            let node_rect = egui::Rect::from_min_max(
                                rect.min + egui::vec2(24.0, 0.0),
                                egui::pos2(divider - 6.0, rect.bottom()),
                            );
                            ui.painter().with_clip_rect(node_rect).text(
                                node_rect.left_center(),
                                egui::Align2::LEFT_CENTER,
                                &title,
                                egui::FontId::monospace(13.0),
                                ui.visuals().text_color(),
                            );
                            let key = (index, ui.visuals().dark_mode);
                            let preview = if let Some((_, preview)) =
                                self.preview_cache.iter().find(|(cached, _)| *cached == key)
                            {
                                preview.clone()
                            } else {
                                let preview = crate::code_view::search_preview(
                                    &hit.preview,
                                    &hit.origin.syntax,
                                    hit.preview_match.clone(),
                                    key.1,
                                );
                                if self.preview_cache.len() >= 128 {
                                    self.preview_cache.pop_front();
                                }
                                self.preview_cache.push_back((key, preview.clone()));
                                preview
                            };
                            let code_rect = egui::Rect::from_min_max(
                                egui::pos2(divider + 8.0, rect.top()),
                                rect.max,
                            );
                            let galley = ui.fonts(|fonts| fonts.layout_job(preview));
                            let position = egui::pos2(
                                code_rect.left(),
                                code_rect.center().y - galley.size().y / 2.0,
                            );
                            ui.painter().with_clip_rect(code_rect).galley(
                                position,
                                galley,
                                ui.visuals().text_color(),
                            );
                            let response = response.on_hover_text(format!(
                                "{title}\n{} · {}:{}\n{}",
                                hit.kind, hit.origin.name, hit.line, hit.preview
                            ));
                            // A single click selects; only a double click opens the code.
                            if response.clicked() {
                                self.selected_result = Some(index);
                            }
                            if response.double_clicked() {
                                self.selected_result = Some(index);
                                actions.open = Some(hit.clone());
                            }
                        });
                    }
                });
            ui.painter().with_clip_rect(header).text(
                egui::pos2(content_left + 26.0, header.top() + 4.0),
                egui::Align2::LEFT_TOP,
                "Node",
                egui::FontId::proportional(14.0),
                ui.visuals().text_color(),
            );
            ui.painter().with_clip_rect(header).text(
                egui::pos2(content_left + node_width + 8.0, header.top() + 4.0),
                egui::Align2::LEFT_TOP,
                "Code",
                egui::FontId::proportional(14.0),
                ui.visuals().text_color(),
            );
            let divider_x = content_left + node_width;
            let divider_rect = egui::Rect::from_min_max(
                egui::pos2(divider_x - 4.0, header.top()),
                egui::pos2(divider_x + 4.0, ui.max_rect().bottom()),
            );
            let resize = ui
                .interact(
                    divider_rect,
                    ui.id().with("column_divider"),
                    egui::Sense::drag(),
                )
                .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
                .on_hover_text("Drag to resize Node and Code columns");
            if resize.dragged()
                && let Some(pointer) = resize.interact_pointer_pos()
            {
                self.node_fraction = ((pointer.x - content_left)
                    .clamp(minimum, viewport_width - minimum)
                    / viewport_width)
                    .clamp(0.1, 0.9);
                ui.ctx().request_repaint();
            }
            ui.painter().line_segment(
                [
                    egui::pos2(divider_x, header.top()),
                    egui::pos2(divider_x, ui.max_rect().bottom()),
                ],
                if resize.hovered() || resize.dragged() {
                    ui.visuals().widgets.hovered.fg_stroke
                } else {
                    ui.visuals().widgets.noninteractive.bg_stroke
                },
            );
        });
        if actions.open.is_some() {
            ctx.request_repaint_of(egui::ViewportId::ROOT);
            ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Focus);
        }
        if actions.open.is_some() && !self.keep_open {
            visible = false;
        }
        self.visible = visible;
        self.was_visible = visible;
        if !visible {
            ctx.request_repaint_of(egui::ViewportId::ROOT);
            self.changed_at = None;
            if self.running && !self.cancel_requested {
                self.cancel_requested = true;
                actions.cancel = true;
            }
            if closed {
                self.end_session();
            }
            return actions;
        }
        let mode_changed = std::mem::take(&mut self.mode_changed);
        if before != self.query || mode_changed || (self.auto_search && !auto_before) {
            if before != self.query {
                // The worker still owns the previous query until its cancellation
                // completes. Do not present its queued batches as new-query hits.
                self.stale_scope = self.running;
                self.results.clear();
                self.preview_cache.clear();
                self.result_preview_width = None;
                self.selected_result = None;
                self.errors.clear();
                self.scanned = 0;
                self.total = 0;
                self.hits = 0;
                self.skipped = 0;
                self.limited = false;
                self.status = if self.auto_search {
                    "Waiting to search updated query…".into()
                } else {
                    "Query changed — select Search to run it.".into()
                };
            }
            self.changed_at = self.auto_search.then(Instant::now);
            if self.running && !self.cancel_requested {
                self.cancel_requested = true;
                actions.cancel = true;
            }
        }
        if !self.auto_search {
            self.changed_at = None;
        }
        if let Some(changed) = self.changed_at {
            let elapsed = changed.elapsed();
            if elapsed < Duration::from_millis(600) {
                ctx.request_repaint_after(Duration::from_millis(600) - elapsed);
            } else if !self.running
                && can_start
                && !self.query.text.is_empty()
                && (self.query.classes
                    || self.query.methods
                    || self.query.fields
                    || self.query.code
                    || self.query.resources
                    || self.query.comments)
            {
                actions.start = Some(self.query.clone());
                self.changed_at = None;
            }
        }
        if actions.start.is_some() {
            self.changed_at = None;
        }
        actions
    }
}

/// Digits grouped in thousands, as the limit control and the status show them.
fn thousands(value: f64) -> String {
    let digits = format!("{value:.0}");
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

/// Text typed into the limit control; separators are ignored.
fn parse_limit(text: &str) -> Option<f64> {
    text.chars()
        .filter(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::{HitOrigin, SearchResume, SearchTarget};
    use std::sync::Arc;

    #[test]
    fn modes_are_exclusive_preserve_options_and_cancel_old_scope() {
        let ctx = egui::Context::default();
        let mut window = SearchWindow::default();
        window.query.resources = true;
        window.query.comments = true;
        window.query.excluded_packages = vec!["custom.*".into()];
        for mode in SearchMode::ALL {
            window.open_mode(mode);
            assert_eq!(window.mode(), mode);
            assert_eq!(
                [
                    window.query.classes,
                    window.query.code,
                    window.query.methods,
                    window.query.fields
                ]
                .iter()
                .filter(|&&v| v)
                .count(),
                1
            );
            assert!(window.query.resources && window.query.comments);
            assert_eq!(window.query.excluded_packages, vec!["custom.*"]);
        }
        window.begin();
        window.open_mode(SearchMode::Class);
        let mut cancel = false;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            cancel = window.show_contents(ctx, false).cancel;
        });
        assert!(cancel);
        window.update(SearchUpdate::Progress {
            scanned: 99,
            total: 100,
            hits: 10,
            skipped: 0,
        });
        assert_eq!(
            window.scanned, 0,
            "old scope updates must not leak into the new mode"
        );
        window.finish(SearchSummary::default());
        assert!(!window.running);
        assert!(window.status.starts_with("Class search"));
    }

    #[test]
    fn reopening_search_raises_once_without_restarting_or_clearing_session() {
        // The immediate renderer is thread-local. Exercise a separate native
        // viewport without changing other tests' embedded rendering behavior.
        std::thread::spawn(check_search_reopening).join().unwrap();
    }

    fn check_search_reopening() {
        let ctx = egui::Context::default();
        ctx.set_embed_viewports(false);
        egui::Context::set_immediate_viewport_renderer(|ctx, mut viewport| {
            let mut input = egui::RawInput {
                viewport_id: viewport.ids.this,
                ..Default::default()
            };
            input.viewports.insert(
                viewport.ids.this,
                egui::ViewportInfo {
                    parent: Some(viewport.ids.parent),
                    ..Default::default()
                },
            );
            let _ = ctx.run(input, |ctx| (viewport.viewport_ui_cb)(ctx));
        });
        let mut window = SearchWindow {
            visible: true,
            was_visible: true,
            keep_open: true,
            running: true,
            results: vec![session_hit(7), session_hit(20)],
            selected_result: Some(1),
            node_fraction: 0.35,
            status: "Searching…".into(),
            ..Default::default()
        };
        window.query.text = "target".into();
        let query = window.query.clone();
        let render = |window: &mut SearchWindow| {
            ctx.run(egui::RawInput::default(), |ctx| {
                let actions = window.show(ctx, false);
                assert!(actions.start.is_none());
                assert!(!actions.cancel && !actions.resume);
                assert!(actions.open.is_none());
            })
        };
        for _ in 0..2 {
            window.open_mode(SearchMode::Code);
            let output = render(&mut window);
            let commands = &output.viewport_output[&SearchWindow::viewport_id()].commands;
            assert!(
                commands
                    .iter()
                    .any(|c| matches!(c, egui::ViewportCommand::Minimized(false)))
            );
            assert_eq!(
                commands
                    .iter()
                    .filter(|c| matches!(c, egui::ViewportCommand::Focus))
                    .count(),
                1
            );
            assert_eq!(window.query, query);
            assert_eq!(window.results.len(), 2);
            assert_eq!(window.results[1].start, 20);
            assert_eq!(window.selected_result, Some(1));
            assert_eq!(window.node_fraction, 0.35);
            assert!(window.running && window.keep_open);
            assert!(!window.stale_scope);

            // Repaints and background search progress must not take focus back
            // after a result has brought the main code window forward.
            window.update(SearchUpdate::Progress {
                scanned: 3,
                total: 10,
                hits: 2,
                skipped: 0,
            });
            SearchWindow::wake(&ctx);
            let output = render(&mut window);
            assert!(
                output
                    .viewport_output
                    .get(&SearchWindow::viewport_id())
                    .is_none_or(|v| {
                        !v.commands.iter().any(|c| {
                            matches!(
                                c,
                                egui::ViewportCommand::Focus | egui::ViewportCommand::Minimized(_)
                            )
                        })
                    })
            );
        }
        window.visible = false;
        render(&mut window);
        window.open_mode(SearchMode::Code);
        let output = render(&mut window);
        assert!(
            output.viewport_output[&SearchWindow::viewport_id()]
                .commands
                .iter()
                .any(|c| matches!(c, egui::ViewportCommand::Focus))
        );
        assert_eq!(window.query, query);
        assert_eq!(window.results.len(), 2);
    }

    #[test]
    fn typing_cancels_old_query_ignores_updates_and_debounces_latest_text() {
        let ctx = egui::Context::default();
        let mut window = SearchWindow {
            visible: true,
            auto_search: true,
            ..Default::default()
        };
        window.query.text = "ScreenshotsActivityV2".into();
        window.begin();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            window.show_contents(ctx, false);
            ctx.memory_mut(|memory| memory.request_focus(egui::Id::new("rdx_search_query")));
        });
        for (index, suffix) in [" extends onj", " implements onm"].into_iter().enumerate() {
            let input = egui::RawInput {
                events: vec![egui::Event::Text(suffix.into())],
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                let actions = window.show_contents(ctx, false);
                assert_eq!(actions.cancel, index == 0);
                assert!(actions.start.is_none());
            });
            assert!(window.stale_scope);
            window.update(SearchUpdate::Progress {
                scanned: 14,
                total: 100,
                hits: 9,
                skipped: 2,
            });
            assert_eq!(window.scanned, 0);
            assert_eq!(window.hits, 0);
        }
        assert_eq!(
            window.query.text,
            "ScreenshotsActivityV2 extends onj implements onm"
        );
        // Even an elapsed debounce must not launch another engine-owning worker.
        window.changed_at = Some(Instant::now() - Duration::from_secs(1));
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            assert!(window.show_contents(ctx, false).start.is_none());
        });
        window.finish(SearchSummary {
            cancelled: true,
            hits: 9,
            ..Default::default()
        });
        assert!(window.status.contains("updated query"));
        let mut started = None;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            started = window.show_contents(ctx, true).start;
        });
        assert_eq!(started.unwrap().text, window.query.text);
        assert!(window.changed_at.is_none());
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            assert!(window.show_contents(ctx, true).start.is_none());
        });
    }

    #[test]
    fn worker_completion_wakes_root_and_search_and_clears_running() {
        let ctx = egui::Context::default();
        let requested = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = requested.clone();
        ctx.set_request_repaint_callback(move |request| {
            captured.lock().unwrap().push(request.viewport_id);
        });
        SearchWindow::wake(&ctx);
        let requested = requested.lock().unwrap();
        assert!(requested.contains(&egui::ViewportId::ROOT));
        assert!(requested.contains(&SearchWindow::viewport_id()));
        let mut window = SearchWindow::default();
        window.begin();
        window.update(SearchUpdate::Progress {
            scanned: 100,
            total: 100,
            hits: 0,
            skipped: 0,
        });
        assert!(window.running);
        window.finish(SearchSummary {
            scanned: 100,
            total: 100,
            ..Default::default()
        });
        assert!(!window.running);
        assert!(window.status.starts_with("Search complete"));
    }

    #[test]
    fn running_search_draws_progress_without_counts_or_index_hint() {
        let ctx = egui::Context::default();
        let mut window = SearchWindow {
            visible: true,
            ..Default::default()
        };
        window.begin();
        window.update(SearchUpdate::Progress {
            scanned: 25,
            total: 100,
            hits: 3,
            skipped: 2,
        });
        let render = |window: &mut SearchWindow| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 600.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    window.show_contents(ctx, true);
                },
            )
        };
        render(&mut window);
        let output = render(&mut window);
        let labels: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) => Some(text.galley.job.text.as_str()),
                _ => None,
            })
            .collect();
        assert!(labels.contains(&"Searching… 25%"));
        assert!(
            !labels
                .iter()
                .any(|label| label.contains("25/100") || label.contains("First Code/Comments"))
        );
        let progress_center = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) if text.galley.job.text == "Searching… 25%" => {
                    Some(text.pos + text.galley.rect.center().to_vec2())
                }
                _ => None,
            })
            .unwrap();
        let bar = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Rect(rect)
                    if rect.rect.width() > 900.0
                        && rect.rect.height() < 30.0
                        && rect.rect.contains(progress_center) =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .expect("a full-width progress bar is rendered");
        assert!(
            output.shapes.iter().any(|shape| match &shape.shape {
                egui::epaint::Shape::Rect(rect) =>
                    (rect.rect.left() - bar.left()).abs() < 1.0
                        && (rect.rect.top() - bar.top()).abs() < 1.0
                        && (rect.rect.width() - bar.width() * 0.25).abs() < 1.0,
                _ => false,
            }),
            "progress fill reflects the fraction scanned"
        );
        window.cancel_requested = true;
        let output = render(&mut window);
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::epaint::Shape::Text(text) if text.galley.job.text == "Cancelling… 25%")));
        window.begin();
        assert_eq!(
            (window.scanned, window.total, window.hits, window.skipped),
            (0, 0, 0, 0)
        );
        assert!(!window.cancel_requested);
        let output = render(&mut window);
        assert_eq!(
            output.viewport_output[&egui::ViewportId::ROOT].repaint_delay,
            Duration::ZERO,
            "unknown totals animate and request another frame"
        );
    }

    #[test]
    fn limited_search_reports_the_stop_and_resumes_when_the_limit_is_raised() {
        let ctx = egui::Context::default();
        let hit = |start: usize| SearchHit {
            origin: Arc::new(HitOrigin {
                target: SearchTarget::Class("sample.Example".into()),
                name: "sample.Example".into(),
                syntax: "java".into(),
                source_hash: None,
                retained: None,
            }),
            start,
            end: start + 6,
            line: 1,
            kind: "code".into(),
            node: "sample.Example.run() void".into(),
            preview: "return target;".into(),
            preview_match: 7..13,
        };
        let frame = |window: &mut SearchWindow| {
            let mut actions = SearchActions::default();
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                actions = window.show_contents(ctx, true);
            });
            actions
        };
        let mut window = SearchWindow {
            visible: true,
            ..Default::default()
        };
        assert_eq!(window.max_results, DEFAULT_MAX_RESULTS);
        window.query.text = "target".into();
        window.max_results = 100;
        window.begin();
        window.update(SearchUpdate::Batch((0..100).map(hit).collect()));
        window.finish(SearchSummary {
            scanned: 10,
            total: 40,
            hits: 100,
            skipped: 1,
            limited: true,
            resume: Some(SearchResume::default()),
            ..Default::default()
        });
        assert!(window.limited());
        assert_eq!(window.room(), 0);
        assert!(
            window
                .status
                .starts_with("Stopped at 100 matches (limit) · 1 skipped"),
            "{}",
            window.status
        );
        // Lowering the limit changes nothing.
        window.max_results = 50;
        let actions = frame(&mut window);
        assert!(!actions.resume && actions.start.is_none());
        assert_eq!(window.results.len(), 100);
        // Raising it continues the stopped scan with the results kept.
        window.max_results = 300;
        let actions = frame(&mut window);
        assert!(actions.resume && actions.start.is_none());
        assert!(!frame(&mut window).resume, "one continuation per edit");
        assert_eq!(window.room(), 200);
        window.resume();
        assert!(window.running && !window.limited());
        assert_eq!(window.results.len(), 100);
        assert_eq!(window.status, "Continuing search…");
        window.update(SearchUpdate::Progress {
            scanned: 5,
            total: 30,
            hits: 20,
            skipped: 0,
        });
        assert_eq!(
            (window.scanned, window.total, window.hits, window.skipped),
            (15, 40, 120, 1)
        );
        window.update(SearchUpdate::Batch((100..150).map(hit).collect()));
        window.finish(SearchSummary {
            scanned: 30,
            total: 30,
            hits: 50,
            skipped: 2,
            ..Default::default()
        });
        assert_eq!(window.results.len(), 150);
        assert!(!window.limited());
        assert!(
            window
                .status
                .starts_with("Search complete — partial coverage: 150 matches · 3 skipped"),
            "{}",
            window.status
        );
        // Without a stop, raising the limit starts nothing.
        window.max_results = 400;
        assert!(!frame(&mut window).resume);
        // A changed query drops the stop: the next run is a fresh search.
        window.max_results = 100;
        window.begin();
        window.update(SearchUpdate::Batch((0..100).map(hit).collect()));
        window.finish(SearchSummary {
            hits: 100,
            limited: true,
            ..Default::default()
        });
        assert!(window.limited());
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            window.show_contents(ctx, true);
            ctx.memory_mut(|memory| memory.request_focus(egui::Id::new("rdx_search_query")));
        });
        let typed = egui::RawInput {
            events: vec![egui::Event::Text(" more".into())],
            ..Default::default()
        };
        let _ = ctx.run(typed, |ctx| {
            window.show_contents(ctx, true);
        });
        assert_eq!(window.query.text, "target more");
        assert!(!window.limited() && window.results.is_empty());
        window.max_results = 500;
        assert!(!frame(&mut window).resume);
        assert_eq!(thousands(2000.0), "2,000");
        assert_eq!(thousands(999.0), "999");
        assert_eq!(thousands(1_000_000.0), "1,000,000");
        assert_eq!(parse_limit(" 2,500 "), Some(2500.0));
        assert_eq!(parse_limit("many"), None);
    }

    #[test]
    fn preferences_restore_all_flags_without_persisting_query() {
        let preferences = SearchPreferences {
            classes: true,
            methods: false,
            fields: false,
            code: false,
            resources: true,
            comments: true,
            exclude_compiler_metadata: false,
            excluded_packages: vec!["custom.lib.*".into()],
            case_sensitive: true,
            regex: true,
            auto_search: true,
            keep_open: true,
            max_results: 7500,
        };
        let mut window = SearchWindow::default();
        window.query.text = "transient".into();
        window.query.package = "sample".into();
        window.restore_preferences(&preferences);
        assert_eq!(window.preferences(), preferences);
        window.restore_preferences(&SearchPreferences::default());
        assert_eq!(window.preferences(), SearchPreferences::default());
        assert_eq!(window.query.text, "transient");
        assert_eq!(window.query.package, "sample");
    }

    #[test]
    fn compiler_metadata_checkbox_invalidates_the_current_query() {
        let ctx = egui::Context::default();
        let mut window = SearchWindow {
            visible: true,
            ..Default::default()
        };
        assert!(window.preferences().exclude_compiler_metadata);
        window.query.text = "needle".into();
        window.begin();
        window.results.push(session_hit(0));
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            window.show_contents(ctx, false);
        });
        let pos = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text)
                    if text.galley.job.text == "Exclude compiler metadata" =>
                {
                    Some(text.pos + egui::vec2(4.0, text.galley.size().y / 2.0))
                }
                _ => None,
            })
            .unwrap();
        let event = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        for (events, should_cancel) in [
            (vec![egui::Event::PointerMoved(pos), event(true)], false),
            (vec![event(false)], true),
        ] {
            let _ = ctx.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| assert_eq!(window.show_contents(ctx, false).cancel, should_cancel),
            );
        }
        assert!(!window.preferences().exclude_compiler_metadata);
        assert!(window.results.is_empty());
        assert!(window.stale_scope);
    }

    #[test]
    fn divider_drag_resizes_columns_and_options_stay_at_bottom() {
        let ctx = egui::Context::default();
        let mut long_hit = session_hit(7);
        long_hit.node = format!("{}.run(String) void", "LongObfuscatedName".repeat(40));
        long_hit.preview = format!("{} target", "long_preview_".repeat(30));
        let mut window = SearchWindow {
            visible: true,
            results: vec![long_hit],
            ..Default::default()
        };
        let render = |window: &mut SearchWindow, width, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 600.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    window.show_contents(ctx, true);
                },
            )
        };
        render(&mut window, 1000.0, vec![]);
        let output = render(&mut window, 1000.0, vec![]);
        let text_position = |output: &egui::FullOutput, label| {
            output
                .shapes
                .iter()
                .rev()
                .find_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Text(text) if text.galley.job.text == label => {
                        Some(text.pos)
                    }
                    _ => None,
                })
                .unwrap()
        };
        let code = text_position(&output, "Code");
        assert!(
            (code.x - 8.0 - 500.0).abs() < 1.0,
            "divider starts exactly in the middle despite a long node: {code:?}"
        );
        assert!(text_position(&output, "Auto search").y > 550.0);
        assert!(text_position(&output, "Keep open").y > 550.0);
        let divider = egui::pos2(code.x - 8.0, code.y + 5.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut window,
            1000.0,
            vec![egui::Event::PointerMoved(divider), button(divider, true)],
        );
        let destination = divider + egui::vec2(120.0, 0.0);
        render(
            &mut window,
            1000.0,
            vec![egui::Event::PointerMoved(destination)],
        );
        let output = render(&mut window, 1000.0, vec![button(destination, false)]);
        assert!(text_position(&output, "Code").x > code.x + 100.0);
        assert!(window.node_fraction > 0.5);

        // Drag left through the result body, where long row text must not win
        // the drag interaction or impose a content-sized minimum.
        let code = text_position(&output, "Code");
        let divider = egui::pos2(code.x - 8.0, code.y + 45.0);
        render(
            &mut window,
            1000.0,
            vec![egui::Event::PointerMoved(divider), button(divider, true)],
        );
        let destination = divider - egui::vec2(300.0, 0.0);
        render(
            &mut window,
            1000.0,
            vec![egui::Event::PointerMoved(destination)],
        );
        let output = render(&mut window, 1000.0, vec![button(destination, false)]);
        let moved = text_position(&output, "Code");
        assert!(moved.x < code.x - 250.0);
        assert!(window.node_fraction < 0.5);

        let fraction = window.node_fraction;
        let mut later = session_hit(9);
        later.node = "LongerName".repeat(300);
        window.results.push(later);
        let output = render(&mut window, 1000.0, vec![]);
        assert!((text_position(&output, "Code").x - moved.x).abs() < 1.0);
        render(&mut window, 1200.0, vec![]);
        let output = render(&mut window, 1200.0, vec![]);
        let left = text_position(&output, "Node").x - 26.0;
        let expected = left + (1200.0 - 2.0 * left) * fraction + 8.0;
        assert!((text_position(&output, "Code").x - expected).abs() < 1.0);
    }

    #[test]
    fn closing_window_cancels_search_and_clears_pending_auto_search() {
        let ctx = egui::Context::default();
        let mut window = SearchWindow {
            visible: true,
            running: true,
            changed_at: Some(Instant::now()),
            ..Default::default()
        };
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .events
            .push(egui::ViewportEvent::Close);
        let _ = ctx.run(input, |ctx| {
            let actions = window.show_contents(ctx, false);
            assert!(actions.cancel);
            assert!(actions.start.is_none());
        });
        assert!(!window.visible);
        assert!(window.changed_at.is_none());
    }

    fn session_hit(start: usize) -> SearchHit {
        SearchHit {
            origin: Arc::new(HitOrigin {
                target: SearchTarget::Class("sample.Example".into()),
                name: "sample.Example".into(),
                syntax: "java".into(),
                source_hash: None,
                retained: None,
            }),
            start,
            end: start + 6,
            line: 1,
            kind: "code".into(),
            node: "sample.Example.run() void".into(),
            preview: "return target;".into(),
            preview_match: 7..13,
        }
    }

    fn close_viewport(ctx: &egui::Context, window: &mut SearchWindow) -> SearchActions {
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .events
            .push(egui::ViewportEvent::Close);
        let mut actions = SearchActions::default();
        let _ = ctx.run(input, |ctx| actions = window.show_contents(ctx, false));
        actions
    }

    #[test]
    fn closing_window_clears_query_and_results_and_keeps_scope_options() {
        let ctx = egui::Context::default();
        let mut window = SearchWindow {
            visible: true,
            ..Default::default()
        };
        window.query.text = "target".into();
        window.query.regex = true;
        window.query.excluded_packages = vec!["a.b".into()];
        window.update(SearchUpdate::Batch(vec![session_hit(7), session_hit(20)]));
        window.finish(SearchSummary {
            scanned: 3,
            total: 3,
            hits: 2,
            ..Default::default()
        });
        assert_eq!(window.results.len(), 2);
        assert_ne!(window.status, IDLE_STATUS);

        let actions = close_viewport(&ctx, &mut window);
        assert!(!actions.cancel);
        assert!(!window.visible);
        assert!(window.query.text.is_empty(), "query text is cleared");
        assert!(window.results.is_empty(), "results are cleared");
        assert_eq!((window.scanned, window.total, window.hits), (0, 0, 0));
        assert_eq!(window.status, IDLE_STATUS);
        assert!(!window.stale_scope);
        assert!(window.query.regex, "scope options are kept");
        assert_eq!(window.query.excluded_packages, vec!["a.b".to_string()]);
    }

    #[test]
    fn closing_window_mid_search_cancels_and_ignores_late_batches() {
        let ctx = egui::Context::default();
        let mut window = SearchWindow {
            visible: true,
            running: true,
            ..Default::default()
        };
        window.query.text = "target".into();
        window.update(SearchUpdate::Batch(vec![session_hit(7)]));

        let actions = close_viewport(&ctx, &mut window);
        assert!(actions.cancel);
        assert!(window.query.text.is_empty());
        assert!(window.results.is_empty());
        assert!(
            window.stale_scope,
            "the cancelled worker's batches are stale"
        );

        window.update(SearchUpdate::Batch(vec![session_hit(20)]));
        assert!(window.results.is_empty(), "late batch is ignored");
        window.finish(SearchSummary {
            cancelled: true,
            ..Default::default()
        });
        assert!(!window.running);
        assert!(!window.stale_scope);
        assert!(window.results.is_empty());
        assert!(window.query.text.is_empty());
    }

    #[test]
    fn result_shows_preview_and_opens_on_click() {
        check_result_click(false);
    }

    #[test]
    fn long_results_scroll_horizontally_with_headers_and_remain_clickable() {
        let ctx = egui::Context::default();
        let preview = format!("{} target", "long_result_".repeat(12));
        let mut window = SearchWindow {
            visible: true,
            keep_open: true,
            results: vec![SearchHit {
                origin: Arc::new(HitOrigin {
                    target: SearchTarget::Class("sample.Example".into()),
                    name: "sample.Example".into(),
                    syntax: "java".into(),
                    source_hash: None,
                    retained: None,
                }),
                start: 7,
                end: 13,
                line: 1,
                kind: "code".into(),
                node: "sample.Example.run() void".into(),
                preview: preview.clone(),
                preview_match: 7..13,
            }],
            ..Default::default()
        };
        let render = |window: &mut SearchWindow, time, events| {
            let mut actions = SearchActions::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 600.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| actions = window.show_contents(ctx, true),
            );
            (actions, output)
        };
        let position = |output: &egui::FullOutput, needle: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Text(text) if text.galley.job.text == needle => {
                        Some(text.pos)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{needle} is painted"))
        };
        render(&mut window, 0.0, vec![]);
        let (_, before) = render(&mut window, 0.1, vec![]);
        let row = position(&before, &preview);
        assert!(
            row.x < 900.0,
            "long previews keep the start of the code visible"
        );
        let point = egui::pos2(450.0, row.y + 6.0);
        render(
            &mut window,
            0.2,
            vec![
                egui::Event::PointerMoved(point),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(-300.0, 0.0),
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        let (_, after) = render(&mut window, 0.3, vec![]);
        let shifted = position(&after, &preview);
        assert!(
            shifted.x < row.x - 20.0,
            "horizontal wheel moves the result text"
        );
        let header_delta = position(&after, "Node").x - position(&before, "Node").x;
        assert!(
            (header_delta - (shifted.x - row.x)).abs() < 1.0,
            "headers scroll with rows"
        );
        assert_eq!(
            position(&after, "Search:"),
            position(&before, "Search:"),
            "search controls stay fixed"
        );
        assert_eq!(window.result_preview_width.unwrap().0, 1);
        window.open_mode(SearchMode::Code);
        let (_, reopened) = render(&mut window, 0.35, vec![]);
        assert!(
            position(&reopened, &preview).x <= shifted.x + 1.0,
            "reopening the same search preserves its horizontal scroll position"
        );
        let button = |pressed| egui::Event::PointerButton {
            pos: point,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(&mut window, 0.4, vec![button(true)]);
        let (actions, _) = render(&mut window, 0.5, vec![button(false)]);
        assert!(actions.open.is_none(), "a single click only selects");
        render(&mut window, 0.6, vec![button(true)]);
        let (actions, _) = render(&mut window, 0.7, vec![button(false)]);
        assert_eq!(actions.open.unwrap().start, 7);
        window.begin();
        assert!(window.result_preview_width.is_none());
    }

    #[test]
    fn keep_open_preserves_window_after_result_click() {
        check_result_click(true);
    }

    fn check_result_click(keep_open: bool) {
        let ctx = egui::Context::default();
        let mut window = SearchWindow {
            visible: true,
            keep_open,
            results: vec![SearchHit {
                origin: Arc::new(HitOrigin {
                    target: SearchTarget::Class("sample.Example".into()),
                    name: "sample.Example".into(),
                    syntax: "java".into(),
                    source_hash: None,
                    retained: None,
                }),
                start: 7,
                end: 13,
                line: 1,
                kind: "code".into(),
                node: "sample.Example.run() void".into(),
                preview: "return target;".into(),
                preview_match: 7..13,
            }],
            ..Default::default()
        };
        window.query.text = "target".into();
        let render = |window: &mut SearchWindow, time, events| {
            let mut actions = SearchActions::default();
            let output = ctx.run(
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    actions = window.show(ctx, true);
                },
            );
            (actions, output)
        };
        render(&mut window, 0.0, vec![]);
        let (_, output) = render(&mut window, 0.1, vec![]);
        assert_eq!(
            window.preview_cache.len(),
            1,
            "repaints reuse highlighted rows"
        );
        let text_x = |needle: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Text(text) if text.galley.job.text == needle => {
                        Some(text.pos.x)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{needle} is painted"))
        };
        let node_x = text_x("sample.Example.run() void");
        let code_x = text_x("return target;");
        assert!(
            (node_x - text_x("Node")).abs() < 10.0,
            "node text aligns with its header: node={node_x}, header={}",
            text_x("Node")
        );
        let code_header_x = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) if text.galley.job.text == "Code" => {
                    Some(text.pos.x)
                }
                _ => None,
            })
            .min_by(|left, right| (left - code_x).abs().total_cmp(&(right - code_x).abs()))
            .expect("Code header is painted");
        assert!(
            (code_x - code_header_x).abs() < 10.0,
            "code text aligns with its header: code={code_x}, header={code_header_x}",
        );
        let point = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::epaint::Shape::Text(text) if text.galley.job.text == "return target;" => {
                    let highlighted: String = text
                        .galley
                        .job
                        .sections
                        .iter()
                        .filter(|section| section.format.background != egui::Color32::TRANSPARENT)
                        .map(|section| &text.galley.job.text[section.byte_range.clone()])
                        .collect();
                    assert_eq!(highlighted, "target");
                    Some(text.pos + text.galley.rect.center().to_vec2())
                }
                _ => None,
            })
            .expect("preview must be visible separately from title");
        let button = |pressed| egui::Event::PointerButton {
            pos: point,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut window,
            0.2,
            vec![egui::Event::PointerMoved(point), button(true)],
        );
        let (actions, _) = render(&mut window, 0.3, vec![button(false)]);
        assert!(actions.open.is_none(), "a single click only selects");
        assert_eq!(window.selected_result, Some(0));
        assert!(window.visible);
        render(&mut window, 0.4, vec![button(true)]);
        let (actions, output) = render(&mut window, 0.5, vec![button(false)]);
        assert!(
            output.viewport_output[&egui::ViewportId::ROOT]
                .commands
                .iter()
                .any(|command| matches!(command, egui::ViewportCommand::Focus))
        );
        assert_eq!(actions.open.unwrap().start, 7, "a double click opens");
        assert_eq!(window.visible, keep_open);
        assert_eq!(
            window.query.text, "target",
            "opening a result keeps the search session"
        );
        assert_eq!(window.selected_result, Some(0));
        assert!(!actions.cancel);
        window.begin();
        assert!(window.preview_cache.is_empty());
    }
}
