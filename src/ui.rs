use crate::code_fonts::CodeFont;
use crate::{
    code_view::{CodeDocument, CodeTheme},
    icons::{self, Icon},
    navigation::{self, AssetGrouping, Node, Target},
    search::{
        self, CompiledQuery, SearchDocument, SearchHit, SearchQuery, SearchSummary, SearchTarget,
        SearchUpdate,
    },
    search_window::{SearchMode, SearchWindow},
    settings::{SearchPreferences, Settings, SettingsStore},
    usages::{self, UsageMode, UsageSummary, UsageUpdate},
    usages_window::UsagesWindow,
};
use eframe::egui;
use rdx::{
    apk::{Archive, Preview},
    engine::{
        DecompiledCode, DecompilerEngine, NativeEngine, Project, SharedCode,
        SharedNavigationResult as NavigationResult,
    },
    plugin::Plugin,
    project_file::{
        LoadedProject, ProjectManifest, SaveProjectOptions, SaveProjectSummary, SavedTab,
    },
    project_snapshot::ProjectSnapshot,
};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

pub(crate) const WINDOW_TITLE: &str = "RDX - Java & Android decompiler";

#[derive(Default)]
struct BundledPlugins {
    directory: Option<PathBuf>,
    messages: Vec<String>,
    refresh_requested: bool,
}

// Always return engine ownership and a terminal event after a worker panic.
fn search_worker_result(run: impl FnOnce() -> SearchSummary) -> Result<SearchSummary, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).map_err(|payload| {
        let detail = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("unknown worker panic");
        format!("Search worker failed: {detail}")
    })
}

enum Event {
    Dialog(u64, u64, DialogResult),
    CallGraph(
        u64,
        u64,
        Option<NativeEngine>,
        Result<
            (
                rdx::call_graph::CallGraph,
                Option<crate::call_graph_window::ExposureMap>,
            ),
            String,
        >,
    ),
    Archive(u64, Arc<Archive>),
    IndexingStage(u64, &'static str),
    LoadLimit(u64, rdx::load_limits::LoadLimitExceeded),
    AppIcon(u64, image::RgbaImage),
    PackageName(u64, String),
    Opened(u64, Result<ProjectSnapshot, String>),
    Source(
        u64,
        String,
        Option<usize>,
        NativeEngine,
        Result<Arc<SharedCode>, String>,
    ),
    Navigated(
        u64,
        JumpLocation,
        Option<NativeEngine>,
        Result<NavigationResult, String>,
    ),
    Asset(u64, usize, Result<Preview, String>),
    Resource(u64, usize, NativeEngine, Result<DecompiledCode, String>),
    ResourceRefresh(u64, usize, NativeEngine, Result<DecompiledCode, String>),
    ManifestSummary(u64, usize, NativeEngine, Result<String, String>),
    Plugin(u64, Result<(serde_json::Value, String), String>),
    Exported(u64, Option<NativeEngine>, Result<PathBuf, String>),
    SearchUpdate(u64, u64, SearchUpdate),
    SearchDone(u64, u64, NativeEngine, Result<SearchSummary, String>),
    SearchMetadata(
        u64,
        String,
        String,
        Option<NativeEngine>,
        Result<Arc<SharedCode>, String>,
    ),
    InteractiveReady(u64, NativeEngine),
    /// Source reloaded for a search hit the user opened. The second number is
    /// the navigation serial the open was issued under: a later navigation
    /// makes the result stale, and the UI drops it instead of stealing focus.
    HitSource(u64, u64, SearchHit, Result<Arc<SearchDocument>, String>),
    BrowseHitSource(
        u64,
        u64,
        SearchHit,
        Result<(Arc<SharedCode>, Option<std::ops::Range<usize>>), String>,
    ),
    UsagesUpdate(u64, u64, UsageUpdate),
    UsagesDone(u64, u64, NativeEngine, UsageSummary),
    ProjectSaved(u64, Result<SaveProjectSummary, String>),
}

struct SaveProjectModal {
    copy_apk: bool,
    pre_decompile_all: bool,
    save_as: bool,
}

struct ProjectSaveTask {
    cancel: Arc<AtomicBool>,
    progress: Arc<(AtomicUsize, AtomicUsize)>,
    pre_decompile_all: bool,
}

struct PluginExportRequest {
    plan: rdx::plugin_analysis::ExportPlan,
    snapshot: Option<ProjectSnapshot>,
}
struct PluginExportTask {
    cancel: Arc<AtomicBool>,
    status: Arc<Mutex<serde_json::Value>>,
    reported: bool,
}

enum DialogResult {
    Open(Option<PathBuf>),
    OpenProject(Option<PathBuf>),
    SaveProjectDir(SaveProjectOptions, Option<PathBuf>),
    LocateProjectApk(PathBuf, Option<PathBuf>),
    Export(Target, Option<PathBuf>),
    Plugin(Option<PathBuf>),
    PluginExport(Box<PluginExportRequest>, Option<PathBuf>),
    /// `None`: the save dialog was cancelled.
    Screenshot(Option<Result<PathBuf, String>>),
    /// Reopen the native save dialog for the corrected path before writing.
    ScreenshotRetry(egui::ColorImage, PathBuf),
}

enum InteractiveRequest {
    Metadata(String, String),
    Navigate(String, usize, String),
    NavigateClass(String, JumpLocation),
    /// Reload the source behind a search hit from the session index, tagged
    /// with the navigation serial it was issued under.
    OpenHit(SearchHit, u64),
}

/// Only the latest jump matters: a newer navigation or hit open replaces any
/// pending one, while metadata requests stay queued.
fn replace_pending_navigation(requests: &mut Vec<InteractiveRequest>, request: InteractiveRequest) {
    requests.retain(|pending| {
        !matches!(
            pending,
            InteractiveRequest::Navigate(..)
                | InteractiveRequest::NavigateClass(..)
                | InteractiveRequest::OpenHit(..)
        )
    });
    requests.push(request);
}

impl InteractiveRequest {
    fn execute(
        self,
        engine: &mut NativeEngine,
        cache: &mut search::SearchCache,
        archive: Option<&Archive>,
        tx: &mpsc::Sender<Event>,
        generation: u64,
        ctx: &egui::Context,
    ) {
        let event = match self {
            Self::OpenHit(hit, serial) => {
                let native = search::hit_source(engine, cache, archive, &hit.origin);
                if engine.alternate_source_enabled()
                    && matches!(hit.origin.target, SearchTarget::Class(_))
                {
                    let result = native.and_then(|native| {
                        let SearchTarget::Class(class) = &native.target else {
                            unreachable!()
                        };
                        engine
                            .browse_search_range(
                                class,
                                &native.source,
                                hit.origin.source_hash.as_deref().unwrap_or(""),
                                hit.start..hit.end,
                            )
                            .map_err(|error| format!("{error:#}"))
                    });
                    Event::BrowseHitSource(generation, serial, hit, result)
                } else {
                    Event::HitSource(generation, serial, hit, native)
                }
            }
            Self::Metadata(name, hash) => {
                // A metadata-only response attaches to the native search hash;
                // actual class/hit opens above always use the browsing policy.
                let result = if engine.alternate_source_enabled() {
                    engine.native_source_view().decompile_shared(&name)
                } else {
                    engine.decompile_shared(&name)
                }
                .map_err(|e| format!("{e:#}"));
                Event::SearchMetadata(generation, name, hash, None, result)
            }
            Self::Navigate(class, position, hash) => {
                let result = engine
                    .navigate_shared(&class, position, &hash)
                    .map_err(|e| format!("{e:#}"));
                Event::Navigated(
                    generation,
                    JumpLocation {
                        target: Target::Class(class),
                        position,
                        source_hash: Some(hash),
                    },
                    None,
                    result,
                )
            }
            Self::NavigateClass(class, origin) => {
                let result = engine
                    .navigate_class_shared(&class)
                    .map_err(|e| format!("{e:#}"));
                Event::Navigated(generation, origin, None, result)
            }
        };
        let _ = tx.send(event);
        ctx.request_repaint();
    }
}
fn hit_target(target: &SearchTarget) -> Target {
    match target {
        SearchTarget::Class(name) => Target::Class(name.clone()),
        SearchTarget::Resource(index) => Target::File(*index),
    }
}

/// Unicode scalar offset where 1-based `line` starts, clamped to the source.
fn line_start(source: &str, line: usize) -> usize {
    let mut offset = 0;
    for (index, text) in source.split('\n').enumerate() {
        if index + 1 >= line {
            break;
        }
        offset += text.chars().count() + 1;
    }
    offset.min(source.chars().count().saturating_sub(1))
}

enum Content {
    Text(Box<CodeDocument>),
    Summary(Box<SummaryDocument>),
    Image {
        texture: egui::TextureHandle,
        width: u32,
        height: u32,
    },
}

enum SummaryBlock {
    Title(String),
    Heading(String),
    Row(String, String),
    Code(String),
    ExportedComponent(String),
    Bullet(String),
    Paragraph(String),
}
struct SummaryDocument {
    markdown: String,
    blocks: Vec<SummaryBlock>,
}
impl SummaryDocument {
    fn new(markdown: String) -> Self {
        let mut blocks = Vec::new();
        let mut exported_section = false;
        for line in markdown.lines() {
            if let Some(title) = line.strip_prefix("# ") {
                blocks.push(SummaryBlock::Title(title.into()));
            } else if let Some(heading) = line.strip_prefix("## ") {
                exported_section = matches!(
                    heading,
                    "Exported activities and aliases"
                        | "Exported services"
                        | "Exported receivers"
                        | "Exported providers"
                );
                blocks.push(SummaryBlock::Heading(heading.into()));
            } else if line.starts_with("| ---") || line.starts_with("| Field |") || line.is_empty()
            {
                continue;
            } else if let Some(row) = line.strip_prefix("| ") {
                if let Some((key, val)) = row.split_once(" | ") {
                    blocks.push(SummaryBlock::Row(
                        key.into(),
                        unescape_summary_value(val.strip_suffix(" |").unwrap_or(val)),
                    ));
                }
            } else if let Some(code) = line.strip_prefix("    ") {
                if exported_section
                    && [
                        "activity ",
                        "activity-alias ",
                        "service ",
                        "receiver ",
                        "provider ",
                    ]
                    .iter()
                    .any(|prefix| code.starts_with(prefix))
                {
                    blocks.push(SummaryBlock::ExportedComponent(code.into()));
                } else {
                    blocks.push(SummaryBlock::Code(code.into()));
                }
            } else if let Some(bullet) = line.strip_prefix("- ") {
                blocks.push(SummaryBlock::Bullet(unescape_summary_value(bullet)));
            } else {
                blocks.push(SummaryBlock::Paragraph(line.into()));
            }
        }
        Self { markdown, blocks }
    }
    fn show(&self, ui: &mut egui::Ui, font_size: f32) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(ui.available_width());
                for block in &self.blocks {
                    match block {
                        SummaryBlock::Title(s) => {
                            ui.add_space(10.0);
                            ui.heading(s);
                            ui.add_space(10.0);
                        }
                        SummaryBlock::Heading(s) => {
                            ui.add_space(16.0);
                            ui.label(egui::RichText::new(s).heading());
                            ui.separator();
                        }
                        SummaryBlock::Row(key, val) => {
                            ui.scope(|ui| {
                                ui.spacing_mut().interact_size.y = font_size + 4.0;
                                ui.horizontal_top(|ui| {
                                    let label = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(key).strong().size(font_size),
                                        )
                                        .selectable(true),
                                    );
                                    ui.add_space((170.0 - label.rect.width()).max(0.0));
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(val).size(font_size))
                                            .wrap()
                                            .selectable(true),
                                    );
                                });
                            });
                        }
                        SummaryBlock::Code(s) | SummaryBlock::ExportedComponent(s) => {
                            let background = matches!(block, SummaryBlock::ExportedComponent(_))
                                .then(|| ui.painter().add(egui::Shape::Noop));
                            let response = ui.add(
                                egui::Label::new(
                                    egui::RichText::new(s).monospace().size(font_size),
                                )
                                .wrap()
                                .selectable(true),
                            );
                            if let Some(background) = background {
                                let mut rect = response.rect;
                                rect.min.x = ui.max_rect().left();
                                rect.max.x = ui.max_rect().right();
                                let color = if ui.visuals().dark_mode {
                                    egui::Color32::from_rgba_unmultiplied(70, 190, 110, 48)
                                } else {
                                    egui::Color32::from_rgba_unmultiplied(30, 160, 70, 30)
                                };
                                ui.painter()
                                    .set(background, egui::Shape::rect_filled(rect, 2.0, color));
                            }
                        }
                        SummaryBlock::Bullet(s) => {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!("• {s}")).size(font_size),
                                )
                                .wrap()
                                .selectable(true),
                            );
                        }
                        SummaryBlock::Paragraph(s) => {
                            ui.add(
                                egui::Label::new(egui::RichText::new(s).size(font_size))
                                    .wrap()
                                    .selectable(true),
                            );
                        }
                    }
                }
            });
    }
}
fn unescape_summary_value(value: &str) -> String {
    value
        .split("<br>")
        .map(unescape_summary_fragment)
        .collect::<Vec<_>>()
        .join("\n")
}
fn unescape_summary_fragment(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(next) = chars.peek().copied()
            && "\\|*_[]`<>".contains(next)
        {
            out.push(next);
            chars.next();
            continue;
        }
        out.push(c);
    }
    out
}
#[derive(Clone)]
struct JumpLocation {
    source_hash: Option<String>,
    target: Target,
    position: usize,
}
struct HistoryJump {
    forward: bool,
    destination: JumpLocation,
    origin: Option<JumpLocation>,
}
#[derive(Clone, Copy)]
enum TabAction {
    TogglePin,
    UnpinAll,
    ToggleBookmark,
    UnbookmarkAll,
    Close,
    CloseOthers,
    CloseAll,
}
fn tab_icon(tab: &Tab) -> Icon {
    if matches!(tab.content, Content::Image { .. }) {
        return Icon::Image;
    }
    if matches!(tab.content, Content::Summary(_))
        || matches!(tab.target, Target::ManifestSummary(_))
    {
        return Icon::Manifest;
    }
    if tab.name.starts_with("dex://") {
        return Icon::Dex;
    }
    match tab.target {
        Target::Class(_) if tab.name.starts_with(rdx::resource_table::PREFIX) => Icon::Resources,
        Target::Class(_) => Icon::Classes,
        Target::ManifestSummary(_) => Icon::Manifest,
        Target::File(_) => {
            let file = tab.name.rsplit('/').next().unwrap_or(&tab.name);
            let lower = file.to_ascii_lowercase();
            if lower == "androidmanifest.xml" {
                Icon::Manifest
            } else if lower.ends_with(".dex") {
                Icon::Dex
            } else if matches!(
                lower.rsplit_once('.').map(|(_, ext)| ext),
                Some("png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "svg")
            ) {
                Icon::Image
            } else if matches!(
                lower.rsplit_once('.').map(|(_, ext)| ext),
                Some("so" | "jar" | "aar")
            ) {
                Icon::Libraries
            } else if matches!(
                lower.rsplit_once('.').map(|(_, ext)| ext),
                Some("rsa" | "dsa" | "ec" | "sf" | "mf")
            ) {
                Icon::Signature
            } else if matches!(
                lower.rsplit_once('.').map(|(_, ext)| ext),
                Some(
                    "xml"
                        | "json"
                        | "js"
                        | "ts"
                        | "html"
                        | "htm"
                        | "css"
                        | "kt"
                        | "java"
                        | "smali"
                        | "properties"
                        | "gradle"
                        | "yml"
                        | "yaml"
                )
            ) {
                Icon::Code
            } else {
                Icon::File
            }
        }
    }
}

struct Tab {
    manifest_view: Option<crate::manifest_view::ManifestView>,
    pinned: bool,
    bookmarked: bool,
    loading_navigation: bool,
    source_hash: Option<String>,
    target: Target,
    name: String,
    content: Content,
    note: Option<String>,
}
impl Tab {
    /// Jump within an open view when it shows the exact source the hit was
    /// found in: same target and the same source hash, which identifies the text.
    fn reuse_search_hit(&mut self, hit: &SearchHit) -> Result<bool, String> {
        let origin = &hit.origin;
        if self.target != hit_target(&origin.target)
            || origin.source_hash.is_none()
            || self.source_hash != origin.source_hash
        {
            return Ok(false);
        }
        let Content::Text(document) = &mut self.content else {
            return Ok(false);
        };
        document.jump_to_range(hit.start, hit.end)?;
        if let Some(view) = &mut self.manifest_view {
            view.select_xml();
        }
        Ok(true)
    }
    fn attach_search_metadata(
        &mut self,
        expected_hash: &str,
        code: impl Into<SharedCode>,
    ) -> Result<(), String> {
        let code = code.into();
        let Content::Text(document) = &mut self.content else {
            return Err("Navigation metadata requires a source tab".into());
        };
        if self.source_hash.as_deref() != Some(expected_hash) {
            return Err("Navigation response belongs to an older tab.".into());
        }
        if code.source_hash != expected_hash {
            let relocated = document.refresh_search_source(
                Arc::unwrap_or_clone(code.source),
                Arc::unwrap_or_clone(code.links),
            );
            document.bytecode.declarations(&code.definitions);
            self.source_hash = Some(code.source_hash);
            self.loading_navigation = false;
            self.note = (!relocated).then(|| "Source updated. Navigation is ready; the previous search match could not be uniquely relocated.".into());
            return Ok(());
        }
        if document.text() != code.source.as_str() {
            return Err("Navigation response has inconsistent source identity.".into());
        }
        // Attach links in place: never replace the matched text, selection or scroll position.
        document.bytecode.declarations(&code.definitions);
        document.set_shared_links(code.links);
        self.note = None;
        self.loading_navigation = false;
        Ok(())
    }
    fn source_bytes(&self) -> usize {
        match &self.content {
            Content::Text(document) => {
                self.retained_bytes() - document.retained_bytes() + document.source_bytes()
            }
            _ => self.retained_bytes(),
        }
    }
    fn retained_bytes(&self) -> usize {
        self.manifest_view
            .as_ref()
            .map_or(0, |view| view.retained_bytes())
            + match &self.content {
                Content::Text(document) => document.retained_bytes(),
                Content::Summary(document) => {
                    document.markdown.len()
                        + document
                            .blocks
                            .iter()
                            .map(|block| match block {
                                SummaryBlock::Row(a, b) => a.len() + b.len(),
                                SummaryBlock::Title(s)
                                | SummaryBlock::Heading(s)
                                | SummaryBlock::Code(s)
                                | SummaryBlock::ExportedComponent(s)
                                | SummaryBlock::Bullet(s)
                                | SummaryBlock::Paragraph(s) => s.len(),
                            })
                            .sum::<usize>()
                }
                Content::Image { width, height, .. } => *width as usize * *height as usize * 4,
            }
    }
    fn text(&self) -> Option<&str> {
        match &self.content {
            Content::Text(document) => Some(document.text()),
            Content::Summary(document) => Some(&document.markdown),
            _ => None,
        }
    }
}

pub struct App {
    source_policies: std::collections::BTreeMap<String, rdx::alternate_source::FallbackEngine>,
    alternate_fallback: rdx::alternate_source::FallbackEngine,
    render_recovery: crate::render_recovery::RenderRecovery,
    toolbar_icon: Option<egui::TextureHandle>,
    application_icon: Option<egui::TextureHandle>,
    package_name: Option<String>,
    mcp_server: Option<rdx::mcp::Server>,
    show_mcp: bool,
    mcp_error: String,
    mcp_auto_start: bool,
    search: SearchWindow,
    source_cancel: Option<Arc<AtomicBool>>,
    usages: UsagesWindow,
    call_graph: crate::call_graph_window::CallGraphWindow,
    call_graph_id: u64,
    usages_cancel: Option<Arc<AtomicBool>>,
    usage_index: Option<rdx::usage_index::UsageIndexHandle>,
    usages_id: u64,
    search_cache: Arc<Mutex<search::SearchCache>>,
    search_cancel: Option<Arc<AtomicBool>>,
    search_id: u64,
    /// The scan that stopped at the result limit, ready to continue.
    search_continuation: Option<SearchContinuation>,
    /// The query of the running or last search.
    search_query: SearchQuery,
    pending_search_metadata: Vec<(String, String)>,
    interactive_requests: Arc<Mutex<Vec<InteractiveRequest>>>,
    preferences_window: crate::preferences_window::PreferencesWindow,
    about_window: crate::about_window::AboutWindow,
    settings_store: SettingsStore,
    last_preferences: Settings,
    tx: mpsc::Sender<Event>,
    rx: mpsc::Receiver<Event>,
    generation: u64,
    engine: Option<NativeEngine>,
    shared_project: Option<ProjectSnapshot>,
    project: Option<Arc<Project>>,
    archive: Option<Arc<Archive>>,
    tree: Node,
    asset_grouping: AssetGrouping,
    path: Option<PathBuf>,
    initial: Option<PathBuf>,
    busy: bool,
    loading_project: bool,
    loading_started: Option<std::time::Instant>,
    loading_stage: &'static str,
    loading_limits: rdx::load_limits::LoadLimits,
    load_retry: Option<rdx::load_limits::LoadLimitExceeded>,
    asset_busy: bool,
    export_busy: bool,
    pending_dialog: Option<u64>,
    next_dialog_id: u64,
    status: String,
    filter: String,
    tabs: Vec<Tab>,
    selected: usize,
    revealed_tab: Option<Target>,
    tabs_auto_hide: bool,
    menu_auto_hide: bool,
    /// Requested Code search pool size; `0` is automatic.
    search_workers: usize,
    background_indexing: bool,
    background_indexer: Option<rdx::background_index::BackgroundIndexer>,
    menu_hovered: bool,
    menu_height: f32,
    tabs_hovered: bool,
    #[cfg(test)]
    tab_ui_controls: Vec<(String, egui::Rect)>,
    history: Vec<JumpLocation>,
    future: Vec<JumpLocation>,
    pending_history: Option<HistoryJump>,
    cancelled_history: Option<Target>,
    deferred_target: Option<Target>,
    /// Counts user navigations. Asynchronous view opens carry the serial they
    /// started under so a result that lands after a newer navigation is ignored.
    navigation_serial: u64,
    theme: CodeTheme,
    font_size: f32,
    code_font: CodeFont,
    word_wrap: bool,
    bundled_plugins: BundledPlugins,
    show_plugins: bool,
    plugin_busy: bool,
    plugin_output: String,
    plugin_output_context: Option<serde_json::Value>,
    plugin_export: Option<PluginExportTask>,
    project_plugins: Arc<rdx::plugin_analysis::Controller>,
    plugin_analysis_id: Option<String>,
    plugin_page: usize,
    plugin_arguments: std::collections::BTreeMap<String, String>,
    plugin_results: crate::plugin_window::ResultsWindow,
    diagnostics: Vec<String>,
    screenshot: crate::screenshot::RegionCapture,
    /// Pairs a remapped Ctrl/Cmd+primary press with its release (see `raw_input_hook`).
    screenshot_remapped_primary: bool,
    memory_bytes: Option<u64>,
    memory_sampled_at: std::time::Instant,
    project_dir: Option<PathBuf>,
    project_copy_apk: bool,
    project_version_notice: Option<String>,
    pending_project_restore: Option<LoadedProject>,
    missing_project_apk: Option<(PathBuf, String)>,
    save_project_modal: Option<SaveProjectModal>,
    project_save_task: Option<ProjectSaveTask>,
}

impl App {
    fn begin_dialog(&mut self) -> Option<u64> {
        if self.pending_dialog.is_some() {
            return None;
        }
        self.next_dialog_id = self.next_dialog_id.wrapping_add(1);
        self.pending_dialog = Some(self.next_dialog_id);
        Some(self.next_dialog_id)
    }
    fn open_new_instance(&mut self) {
        match std::env::current_exe().and_then(|exe| {
            std::process::Command::new(exe)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
        }) {
            Ok(mut child) => {
                // Reap the independent process when it exits without blocking the UI.
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
            Err(error) => {
                self.status = format!("Could not open a new RDX instance: {error}");
                self.diagnostics.push(self.status.clone());
            }
        }
    }

    pub fn new(cc: &eframe::CreationContext<'_>, initial: Option<PathBuf>) -> Self {
        let settings_store = SettingsStore::new();
        let (preferences, settings_error) = match settings_store.load() {
            Ok(preferences) => (preferences, None),
            Err(error) => (Settings::default(), Some(error)),
        };
        let appearance = restored_interface_theme(&preferences);
        let theme = restored_code_theme(&preferences);
        let font_size = preferences.font_size;
        let code_font = CodeFont::from_preference(&preferences.code_font).unwrap_or_default();
        crate::code_fonts::install(&cc.egui_ctx);
        let word_wrap = preferences.word_wrap;
        cc.egui_ctx.set_theme(appearance);
        let mut search = SearchWindow::default();
        search.restore_preferences(&preferences.search);
        let mut usages = UsagesWindow::default();
        usages.keep_open = preferences.usages_keep_open;
        let mut last_preferences = snapshot_preferences(
            &cc.egui_ctx,
            theme,
            font_size,
            code_font,
            word_wrap,
            search.preferences(),
            usages.keep_open,
        );
        last_preferences.tabs_auto_hide = preferences.tabs_auto_hide;
        last_preferences.menu_auto_hide = preferences.menu_auto_hide;
        last_preferences.search_workers = preferences.search_workers;
        last_preferences.background_indexing = preferences.background_indexing;
        last_preferences.alternate_fallback = preferences.alternate_fallback;
        crate::ui_style::install(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        Self {
            source_policies: Default::default(),
            alternate_fallback: preferences.alternate_fallback,
            render_recovery: Default::default(),
            toolbar_icon: None,
            application_icon: None,
            package_name: None,
            mcp_server: None,
            show_mcp: false,
            mcp_error: String::new(),
            mcp_auto_start: std::env::var_os("RDX_MCP_AUTO_START").is_some(),
            search,
            source_cancel: None,
            usages,
            call_graph: crate::call_graph_window::CallGraphWindow::default(),
            call_graph_id: 0,
            usages_cancel: None,
            usage_index: None,
            usages_id: 0,
            search_cache: Arc::new(Mutex::new(search::SearchCache::default())),
            search_cancel: None,
            search_id: 0,
            search_continuation: None,
            search_query: SearchQuery::default(),
            pending_search_metadata: Vec::new(),
            interactive_requests: Arc::new(Mutex::new(Vec::new())),
            preferences_window: Default::default(),
            about_window: Default::default(),
            settings_store,
            last_preferences,
            tx,
            rx,
            generation: 0,
            engine: None,
            shared_project: None,
            project: None,
            archive: None,
            tree: Node::default(),
            asset_grouping: AssetGrouping::default(),
            path: None,
            initial,
            busy: false,
            loading_project: false,
            loading_started: None,
            loading_stage: "Opening package…",
            loading_limits: Default::default(),
            load_retry: None,
            asset_busy: false,
            export_busy: false,
            pending_dialog: None,
            next_dialog_id: 0,
            status: if settings_error.is_some() {
                "Settings could not be restored — using defaults. See Diagnostics.".into()
            } else {
                "Ready — open an APK, XAPK, APKS, or DEX".into()
            },
            filter: String::new(),
            tabs: Vec::new(),
            selected: 0,
            revealed_tab: None,
            tabs_auto_hide: preferences.tabs_auto_hide,
            menu_auto_hide: preferences.menu_auto_hide,
            search_workers: preferences.search_workers,
            background_indexing: preferences.background_indexing,
            background_indexer: None,
            menu_hovered: false,
            menu_height: 48.0,
            tabs_hovered: false,
            #[cfg(test)]
            tab_ui_controls: Vec::new(),
            history: Vec::new(),
            future: Vec::new(),
            pending_history: None,
            cancelled_history: None,
            deferred_target: None,
            navigation_serial: 0,
            theme,
            font_size,
            code_font,
            word_wrap,
            bundled_plugins: BundledPlugins::default(),
            show_plugins: false,
            plugin_busy: false,
            plugin_output: String::new(),
            plugin_output_context: None,
            plugin_export: None,
            project_plugins: Arc::default(),
            plugin_analysis_id: None,
            plugin_page: 0,
            plugin_arguments: Default::default(),
            plugin_results: Default::default(),
            diagnostics: settings_error.into_iter().collect(),
            screenshot: crate::screenshot::RegionCapture::Idle,
            screenshot_remapped_primary: false,
            memory_bytes: process_memory_bytes(),
            memory_sampled_at: std::time::Instant::now(),
            project_dir: None,
            project_copy_apk: true,
            project_version_notice: None,
            pending_project_restore: None,
            missing_project_apk: None,
            save_project_modal: None,
            project_save_task: None,
        }
    }
    fn start_mcp(&mut self) {
        if let Some(snapshot) = self.shared_project.clone() {
            match rdx::mcp::Server::start_shared_plugins(snapshot, self.project_plugins.clone()) {
                Ok(server) => {
                    self.mcp_server = Some(server);
                    self.mcp_error.clear();
                }
                Err(error) => self.mcp_error = format!("{error:#}"),
            }
        }
    }

    fn mcp_panel(&mut self, ctx: &egui::Context) {
        if !self.show_mcp {
            return;
        }
        let mut open = self.show_mcp;
        egui::Window::new("MCP Server").open(&mut open).default_width(540.0).show(ctx, |ui| {
            ui.label("Connect agents to this RDX instance. Each window has its own project.");
            if let Some(server) = &self.mcp_server {
                let status = server.status();
                ui.label(format!("Status: {}", status.state));
                ui.label(format!("Instance: {}", server.instance_id));
                ui.label(format!("Project: {}", status.project_id));
                ui.label(format!("Package SHA-256: {}", status.apk_sha256));
                ui.label(format!("Requests served: {}", status.requests));
                if !status.active.is_empty() { ui.label(format!("Current request: {}", status.active)); if ui.button("Cancel current request").clicked() { server.cancel_request(); } }
                if !status.last_error.is_empty() { ui.colored_label(ui.visuals().error_fg_color, &status.last_error); }
                if ui.button("Stop server").clicked() { self.mcp_server = None; }
                ctx.request_repaint_after(std::time::Duration::from_millis(300));
            } else {
                ui.label("Status: Stopped");
                if ui.add_enabled(self.project.is_some() && !self.loading_project, egui::Button::new("Start server")).clicked() { self.start_mcp(); }
                if self.loading_project {
                    ui.label("Project loading is in progress. MCP becomes available when it finishes.");
                } else if self.project.is_none() && self.path.is_some() {
                    ui.label("Project loading did not complete. Resolve the loading error in Diagnostics, then reload before starting MCP.");
                } else if self.project.is_none() {
                    ui.label("Open an APK, XAPK, APKS, or DEX to enable this instance.");
                }
            }
            if ui.button("Copy MCP client configuration").clicked() {
                match rdx::mcp::client_config() { Ok(config) => ui.ctx().copy_text(config), Err(e) => self.mcp_error=e.to_string() }
            }
            if !self.mcp_error.is_empty() { ui.colored_label(ui.visuals().error_fg_color, &self.mcp_error); }
            ui.separator();
            ui.label("Available: classes, source, DEX, methods, fields, resource strings, DEX strings, manifest and direct subclasses.");
            ui.label("Opening or reloading a project stops its server. Start it again to share the new project.");
        });
        self.show_mcp = open;
    }

    fn open_file_find(&mut self) {
        if let Some(tab) = self.tabs.get_mut(self.selected)
            && let Content::Text(document) = &mut tab.content
        {
            document.open_find();
        }
    }

    fn persist_preferences(&mut self, ctx: &egui::Context) {
        let mut preferences = snapshot_preferences(
            ctx,
            self.theme,
            self.font_size,
            self.code_font,
            self.word_wrap,
            self.search.preferences(),
            self.usages.keep_open,
        );
        preferences.tabs_auto_hide = self.tabs_auto_hide;
        preferences.menu_auto_hide = self.menu_auto_hide;
        preferences.search_workers = self.search_workers;
        preferences.background_indexing = self.background_indexing;
        preferences.alternate_fallback = self.alternate_fallback;
        if preferences == self.last_preferences {
            return;
        }
        // Commit a drag when released rather than syncing disk for every pixel moved.
        if (preferences.font_size != self.last_preferences.font_size
            || preferences.search_workers != self.last_preferences.search_workers
            || preferences.search.max_results != self.last_preferences.search.max_results)
            && (ctx.input(|input| input.pointer.primary_down())
                || self.preferences_window.adjusting)
        {
            return;
        }
        // Write only when a preference changes, never on ordinary repaint frames.
        self.last_preferences = preferences.clone();
        if let Err(error) = self.settings_store.save(&preferences) {
            self.error(format!("Settings could not be saved: {error}"));
        }
    }
    fn rebuild_tree(&mut self) {
        self.tree = navigation::build(
            self.project.as_ref().map_or(&[], |p| p.classes.as_slice()),
            self.archive.as_ref().map_or(&[], |a| a.entries.as_slice()),
            &self.filter,
            self.asset_grouping,
        );
    }
    fn start_background_indexing(&mut self, ctx: &egui::Context) {
        self.background_indexer = None;
        if !self.background_indexing {
            return;
        }
        let (Some(snapshot), Some(project)) = (&self.shared_project, &self.project) else {
            return;
        };
        let wake_ctx = ctx.clone();
        let on_progress: Arc<dyn Fn() + Send + Sync> =
            Arc::new(move || wake_ctx.request_repaint_of(egui::ViewportId::ROOT));
        self.background_indexer = Some(rdx::background_index::BackgroundIndexer::start(
            snapshot.engine(),
            project.classes.clone(),
            self.generation,
            rdx::background_index::BackgroundIndexConfig {
                enabled: self.background_indexing,
                ..Default::default()
            },
            Some(on_progress),
        ));
    }

    fn apply_background_indexing_toggle(&mut self, previous: bool, ctx: &egui::Context) {
        if previous == self.background_indexing {
            return;
        }
        if let Some(indexer) = &self.background_indexer {
            indexer.set_enabled(self.background_indexing);
        } else if self.background_indexing && self.shared_project.is_some() && !self.loading_project
        {
            self.start_background_indexing(ctx);
        }
    }

    fn stop(&mut self) {
        if let Some(indexer) = self.background_indexer.take() {
            indexer.stop();
        }
        if let Some(export) = self.plugin_export.take() {
            export.cancel.store(true, Ordering::Relaxed);
        }
        self.plugin_output_context = None;
        self.project_plugins.cancel_all();
        self.project_plugins = Arc::new(self.project_plugins.fork_catalog());
        self.plugin_analysis_id = None;
        self.plugin_page = 0;
        self.plugin_results = Default::default();
        self.mcp_server = None;
        self.source_policies.clear();
        if let Some(cancel) = self.source_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        if let Some(index) = self.usage_index.take() {
            index.cancel_project();
        }
        self.pending_search_metadata.clear();
        self.interactive_requests = Arc::new(Mutex::new(Vec::new()));
        if let Some(cancel) = self.usages_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        if self.usages.running {
            self.usages
                .finish("Results search stopped — partial results".into(), vec![]);
        }
        if let Some(cancel) = self.search_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        if self.search.running {
            self.search.running = false;
            self.search.status = "Search stopped".into();
        }
        if let Some(cancel) = &self.call_graph.cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        self.call_graph = crate::call_graph_window::CallGraphWindow::default();
        self.call_graph_id = self.call_graph_id.wrapping_add(1);
        self.generation += 1;
        self.search_continuation = None;
        self.application_icon = None;
        self.package_name = None;
        self.search_cache = Arc::new(Mutex::new(search::SearchCache::default()));
        self.engine = None;
        self.shared_project = None;
        self.busy = false;
        self.loading_project = false;
        self.loading_started = None;
        self.loading_stage = "Opening package…";
        self.load_retry = None;
        self.asset_busy = false;
        self.export_busy = false;
        if let Some(task) = self.project_save_task.take() {
            task.cancel.store(true, Ordering::Relaxed);
        }
        self.project_dir = None;
        self.project_version_notice = None;
        self.pending_project_restore = None;
        self.save_project_modal = None;
    }
    fn limits_for_path(&self, path: &std::path::Path) -> rdx::load_limits::LoadLimits {
        if self.path.as_deref() == Some(path) {
            self.loading_limits
        } else {
            Default::default()
        }
    }
    fn open(&mut self, path: PathBuf, ctx: &egui::Context) {
        if let Some(dir) = rdx::project_file::resolve_project_dir(&path) {
            self.open_project_dir(dir, None, ctx);
            return;
        }
        self.missing_project_apk = None;
        let limits = self.limits_for_path(&path);
        self.open_with_limits(path, ctx, limits);
    }
    fn open_project_dir(
        &mut self,
        dir: PathBuf,
        apk_override: Option<PathBuf>,
        ctx: &egui::Context,
    ) {
        match rdx::project_file::read_project_manifest(&dir, apk_override.as_deref()) {
            Ok(loaded) => {
                self.missing_project_apk = None;
                let limits = self.limits_for_path(&loaded.resolved_apk);
                self.open_with_limits_and_project(
                    loaded.resolved_apk.clone(),
                    ctx,
                    limits,
                    Some(loaded),
                );
            }
            Err(error) => {
                let message = format!("{error:#}");
                if message.contains("APK_MISSING:") {
                    self.missing_project_apk = Some((dir, message.clone()));
                    self.status = "Saved project APK not found — locate the APK to open".into();
                } else {
                    self.missing_project_apk = None;
                    self.error(format!("Cannot open RDX project: {message}"));
                }
            }
        }
    }
    fn collect_saved_tabs(&self) -> Vec<SavedTab> {
        self.tabs
            .iter()
            .filter_map(|tab| match &tab.target {
                Target::Class(name) => Some(SavedTab::Class {
                    name: name.clone(),
                    pinned: tab.pinned,
                    bookmarked: tab.bookmarked,
                }),
                Target::File(index) => self.entry_name(*index).map(|path| SavedTab::File {
                    path,
                    pinned: tab.pinned,
                    bookmarked: tab.bookmarked,
                }),
                Target::ManifestSummary(index) => {
                    self.entry_name(*index)
                        .map(|path| SavedTab::ManifestSummary {
                            path,
                            pinned: tab.pinned,
                            bookmarked: tab.bookmarked,
                        })
                }
            })
            .collect()
    }
    fn begin_save_project(
        &mut self,
        dir: PathBuf,
        options: SaveProjectOptions,
        ctx: &egui::Context,
    ) {
        if self.project_save_task.is_some() {
            self.status = "A project save is already in progress".into();
            return;
        }
        let (Some(snapshot), Some(source_apk)) = (self.shared_project.clone(), self.path.clone())
        else {
            self.error("Open an APK, XAPK, APKS, or DEX before saving a project".into());
            return;
        };
        let dir = rdx::project_file::normalize_project_dir(&dir);
        let apk_display_name = source_apk
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "app.apk".into());
        let open_tabs = self.collect_saved_tabs();
        let active_tab = (!open_tabs.is_empty()).then_some(self.selected.min(open_tabs.len() - 1));
        let plugin_analyses = self.project_plugins.export_completed(snapshot.apk_sha256());
        let active_plugin_analysis = self
            .plugin_analysis_id
            .clone()
            .filter(|id| plugin_analyses.iter().any(|saved| saved.analysis_id == *id));
        let total_classes = snapshot.project().classes.len();
        let mut manifest = ProjectManifest {
            format_version: rdx::project_file::PROJECT_FORMAT_VERSION,
            rdx_version: env!("CARGO_PKG_VERSION").to_owned(),
            apk_sha256: snapshot.apk_sha256().to_owned(),
            apk_display_name,
            apk_path: None,
            embedded_apk: None,
            open_tabs,
            active_tab,
            plugin_analyses,
            active_plugin_analysis,
            cached_classes: 0,
            total_classes,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new((AtomicUsize::new(0), AtomicUsize::new(total_classes)));
        self.project_copy_apk = options.copy_apk;
        self.project_save_task = Some(ProjectSaveTask {
            cancel: cancel.clone(),
            progress: progress.clone(),
            pre_decompile_all: options.pre_decompile_all,
        });
        self.status = if options.pre_decompile_all {
            format!("Pre-decompiling {total_classes} classes before saving project…")
        } else {
            format!("Saving project to {}…", dir.display())
        };

        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let engine = snapshot.engine().clone();
            let index = engine.search_index();
            let classes = &snapshot.project().classes;
            let pre_arg = options
                .pre_decompile_all
                .then_some((&engine, classes.as_slice()));
            let result = rdx::project_file::save_project(
                &dir,
                &options,
                &mut manifest,
                &index,
                &source_apk,
                pre_arg,
                &cancel,
                |done, total| {
                    progress.0.store(done, Ordering::Relaxed);
                    progress.1.store(total, Ordering::Relaxed);
                },
            )
            .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::ProjectSaved(generation, result));
            ctx.request_repaint();
        });
    }
    fn pick_save_project_dir(&mut self, options: SaveProjectOptions, ctx: &egui::Context) {
        let Some(id) = self.begin_dialog() else {
            self.status = "Another dialog is already open".into();
            return;
        };
        let default_name = self
            .project_dir
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| {
                self.path.as_ref().and_then(|p| p.file_stem()).map(|s| {
                    format!(
                        "{}.{}",
                        s.to_string_lossy(),
                        rdx::project_file::PROJECT_EXTENSION
                    )
                })
            })
            .unwrap_or_else(|| format!("project.{}", rdx::project_file::PROJECT_EXTENSION));
        let mut dialog = rfd::AsyncFileDialog::new()
            .set_title("Save RDX Project (.rdxproj)")
            .set_file_name(default_name);
        if let Some(parent) = self
            .project_dir
            .as_deref()
            .or(self.path.as_deref())
            .and_then(|p| p.parent())
            .filter(|p| p.is_dir())
        {
            dialog = dialog.set_directory(parent);
        }
        let future = dialog.save_file();
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let path = pollster::block_on(future).map(|handle| handle.path().to_owned());
            let _ = tx.send(Event::Dialog(
                generation,
                id,
                DialogResult::SaveProjectDir(options, path),
            ));
            ctx.request_repaint();
        });
    }
    fn pick_open_file(&mut self, ctx: &egui::Context) {
        if let Some(id) = self.begin_dialog() {
            let future = rfd::AsyncFileDialog::new()
                .add_filter(
                    "Android packages and bytecode",
                    &["apk", "xapk", "apks", "dex"],
                )
                .pick_file();
            let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
            thread::spawn(move || {
                let path = pollster::block_on(future).map(|handle| handle.path().to_owned());
                let _ = tx.send(Event::Dialog(generation, id, DialogResult::Open(path)));
                ctx.request_repaint();
            });
        }
    }
    fn pick_open_project_dir(&mut self, ctx: &egui::Context) {
        let Some(id) = self.begin_dialog() else {
            self.status = "Another dialog is already open".into();
            return;
        };
        let future = rfd::AsyncFileDialog::new()
            .set_title("Open RDX Project (.rdxproj folder)")
            .pick_folder();
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let path = pollster::block_on(future).map(|handle| handle.path().to_owned());
            let _ = tx.send(Event::Dialog(
                generation,
                id,
                DialogResult::OpenProject(path),
            ));
            ctx.request_repaint();
        });
    }
    fn trigger_save_project(&mut self, save_as: bool, ctx: &egui::Context) {
        if self.shared_project.is_none() || self.loading_project {
            return;
        }
        if self.project_save_task.is_some() {
            self.status = "A project save is already in progress".into();
            return;
        }
        if !save_as && let Some(dir) = self.project_dir.clone() {
            self.begin_save_project(
                dir,
                SaveProjectOptions {
                    copy_apk: self.project_copy_apk,
                    pre_decompile_all: false,
                },
                ctx,
            );
            return;
        }
        self.save_project_modal = Some(SaveProjectModal {
            copy_apk: self.project_copy_apk,
            pre_decompile_all: false,
            save_as,
        });
    }
    fn restore_saved_project(&mut self, loaded: LoadedProject, ctx: &egui::Context) {
        let Some(snapshot) = self.shared_project.clone() else {
            return;
        };
        let index = snapshot.engine().search_index();
        let (_, restored_payloads, _, _) = index.stats();

        let restored_plugins = self.project_plugins.restore_completed(
            snapshot.apk_sha256(),
            loaded.manifest.plugin_analyses.clone(),
        );
        if let Some(active) = loaded.manifest.active_plugin_analysis.clone()
            && restored_plugins.contains(&active)
        {
            self.plugin_analysis_id = Some(active);
        } else if let Some(last) = restored_plugins.last().cloned() {
            self.plugin_analysis_id = Some(last);
        }

        let desired_active_index = loaded.manifest.active_tab;
        let mut active_restored_pos = None;
        let mut deferred_active_target = None;
        for (orig_idx, saved_tab) in loaded.manifest.open_tabs.iter().enumerate() {
            let is_active = desired_active_index == Some(orig_idx);
            match saved_tab {
                SavedTab::Class {
                    name,
                    pinned,
                    bookmarked,
                } => {
                    if let Some(code) = index.load_class_code(name) {
                        if self.display_code(name.clone(), code, None).is_ok()
                            && let Some(tab) = self.tabs.last_mut()
                        {
                            tab.pinned = *pinned;
                            tab.bookmarked = *bookmarked;
                            if is_active {
                                active_restored_pos = Some(self.tabs.len() - 1);
                            }
                        }
                    } else if is_active {
                        deferred_active_target = Some(Target::Class(name.clone()));
                    }
                }
                SavedTab::File { path, .. } => {
                    if is_active
                        && let Some(idx) = self.archive.as_ref().and_then(|a| {
                            a.entries.iter().find(|e| e.path == *path).map(|e| e.index)
                        })
                    {
                        deferred_active_target = Some(Target::File(idx));
                    }
                }
                SavedTab::ManifestSummary { path, .. } => {
                    if is_active
                        && let Some(idx) = self.archive.as_ref().and_then(|a| {
                            a.entries.iter().find(|e| e.path == *path).map(|e| e.index)
                        })
                    {
                        deferred_active_target = Some(Target::ManifestSummary(idx));
                    }
                }
            }
        }
        if let Some(pos) = active_restored_pos {
            self.selected = pos;
        } else if let Some(target) = deferred_active_target {
            self.choose_target(target, ctx);
        }

        if loaded.version_mismatch {
            self.project_version_notice = Some(format!(
                "Project saved with RDX {} (current {}) — using cached Java.",
                loaded.manifest.rdx_version,
                env!("CARGO_PKG_VERSION")
            ));
        }

        let total = snapshot.project().classes.len();
        let plugin_suffix = if restored_plugins.is_empty() {
            String::new()
        } else {
            format!(" · {} saved plugin result(s)", restored_plugins.len())
        };
        self.status =
            format!("Opened project · {restored_payloads}/{total} cached classes{plugin_suffix}");
    }
    fn refresh_project_cache(&mut self, ctx: &egui::Context) {
        if let Some(engine) = &mut self.engine {
            engine.clear_source_caches();
        } else if let Some(snapshot) = &self.shared_project {
            snapshot.engine().search_index().clear();
        }
        self.search_cache = Arc::new(Mutex::new(search::SearchCache::default()));
        self.project_version_notice = None;
        self.status = format!(
            "Decompiler cache cleared — classes will re-decompile with RDX {}",
            env!("CARGO_PKG_VERSION")
        );
        let active_class = self
            .tabs
            .get(self.selected)
            .and_then(|tab| match &tab.target {
                Target::Class(name)
                    if !name.starts_with("dex://")
                        && !name.starts_with(rdx::resource_table::PREFIX) =>
                {
                    Some(name.clone())
                }
                _ => None,
            });
        if let Some(class) = active_class {
            self.decompile(class, None, ctx);
        }
    }
    fn open_with_limits(
        &mut self,
        path: PathBuf,
        ctx: &egui::Context,
        limits: rdx::load_limits::LoadLimits,
    ) {
        self.open_with_limits_and_project(path, ctx, limits, None);
    }
    fn open_with_limits_and_project(
        &mut self,
        path: PathBuf,
        ctx: &egui::Context,
        limits: rdx::load_limits::LoadLimits,
        saved_project: Option<LoadedProject>,
    ) {
        self.stop();
        self.loading_limits = limits;
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(WINDOW_TITLE.into()));
        self.project = None;
        self.archive = None;
        self.search.results.clear();
        let keep_open = self.usages.keep_open;
        self.usages = UsagesWindow::default();
        self.usages.keep_open = keep_open;
        self.search.status.clear();
        self.tree = Node::default();
        self.tabs.clear();
        self.history.clear();
        self.future.clear();
        self.pending_history = None;
        self.cancelled_history = None;
        self.deferred_target = None;
        self.selected = 0;
        self.revealed_tab = None;
        self.filter.clear();
        self.plugin_output.clear();
        self.path = Some(path.clone());
        self.busy = true;
        self.loading_project = true;
        self.loading_started = Some(std::time::Instant::now());
        if let Some(loaded) = &saved_project {
            self.project_dir = Some(loaded.dir.clone());
            self.project_copy_apk = loaded.manifest.embedded_apk.is_some();
            self.pending_project_restore = Some(loaded.clone());
            self.loading_stage = "Opening saved project…";
            self.status = "Opening saved RDX project…".into();
        } else {
            self.loading_stage = "Opening package…";
            self.status = "Indexing Android package or DEX with native Rust…".into();
        }
        let saved_check = saved_project.map(|loaded| (loaded.dir, loaded.manifest.apk_sha256));
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = ProjectSnapshot::open_with(&path, |engine| {
                ctx.request_repaint();
                let project = if path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("dex"))
                {
                    let _ = tx.send(Event::IndexingStage(
                        generation,
                        "Reading classes and resources…",
                    ));
                    ctx.request_repaint();
                    engine.open_with_limits(&path, limits)?
                } else {
                    let source = rdx::package_container::PackageContainer::open(&path)?;
                    let archive = Arc::new(Archive::from_prepared(source.clone()));
                    let _ = tx.send(Event::Archive(generation, archive));
                    ctx.request_repaint();
                    engine.open_prepared_with_limits(source, limits)?
                };
                let _ = tx.send(Event::IndexingStage(
                    generation,
                    "Preparing manifest and app icon…",
                ));
                ctx.request_repaint();
                if let Ok(xml) = engine.read_resource("AndroidManifest.xml")
                    && let Ok(package) = rdx::manifest_summary::package_name(&xml)
                    && !package.trim().is_empty()
                    && !package.chars().any(char::is_control)
                {
                    let _ = tx.send(Event::PackageName(generation, package));
                }
                if let Some(container) = engine.prepared_container()
                    && let Some(icon) = rdx::app_icon::load(&container, engine.resource_table())
                {
                    let _ = tx.send(Event::AppIcon(generation, icon));
                }
                let _ = tx.send(Event::IndexingStage(
                    generation,
                    "Verifying loaded project…",
                ));
                ctx.request_repaint();
                Ok(project)
            })
            .and_then(|snapshot| {
                if let Some((project_dir, expected_sha)) = &saved_check {
                    anyhow::ensure!(
                        snapshot.apk_sha256().eq_ignore_ascii_case(expected_sha),
                        "APK SHA-256 mismatch for {}: expected {}, got {}",
                        path.display(),
                        expected_sha,
                        snapshot.apk_sha256()
                    );
                    let _ = tx.send(Event::IndexingStage(
                        generation,
                        "Restoring cached Java source…",
                    ));
                    ctx.request_repaint();
                    // Load snapshot in the background so the UI thread never blocks.
                    let _ = snapshot.engine().search_index().load_snapshot(project_dir);
                }
                Ok(snapshot)
            })
            .map_err(|e: anyhow::Error| {
                if limits == rdx::load_limits::LoadLimits::Standard
                    && let Some(limit) = e.downcast_ref::<rdx::load_limits::LoadLimitExceeded>()
                {
                    let _ = tx.send(Event::LoadLimit(generation, limit.clone()));
                }
                format!("{e:#}")
            });
            let _ = tx.send(Event::Opened(generation, result));
            ctx.request_repaint();
        });
    }
    fn choose_target(&mut self, target: Target, ctx: &egui::Context) {
        self.navigation_serial += 1;
        if self.busy
            && let Some(cancel) = &self.source_cancel
        {
            cancel.store(true, Ordering::Relaxed);
            self.pending_history = None;
            self.cancelled_history = None;
            self.deferred_target = Some(target.clone());
            if let Some(index) = self.tabs.iter().position(|tab| tab.target == target) {
                self.selected = index;
            }
            self.status = "Cancelling previous source request…".into();
            return;
        }
        if let Some(pending) = self.pending_history.take() {
            if pending.destination.target == target {
                self.pending_history = Some(pending);
                return;
            }
            self.cancelled_history = Some(pending.destination.target);
        }
        if self.cancelled_history.is_some() {
            if let Some(index) = self.tabs.iter().position(|tab| tab.target == target) {
                self.selected = index;
                self.deferred_target = None;
            } else {
                self.deferred_target = Some(target);
            }
            return;
        }
        if let Some(index) = self.tabs.iter().position(|tab| tab.target == target) {
            self.selected = index;
            if let Target::Class(name) = &target
                && !name.starts_with("dex://")
                && !name.starts_with(rdx::resource_table::PREFIX)
                && (self.alternate_fallback.enabled()
                    || self.source_policies.get(name).copied().unwrap_or_default()
                        != self.alternate_fallback)
            {
                self.decompile(name.clone(), None, ctx);
            }
            return;
        }
        match target {
            Target::Class(name) => self.decompile(name, None, ctx),
            Target::File(index) => self.open_asset(index, ctx),
            Target::ManifestSummary(index) => self.open_manifest_summary(index, ctx),
        }
    }
    fn decompile(&mut self, name: String, position: Option<usize>, ctx: &egui::Context) {
        let Some(mut engine) = self.engine.take() else {
            return;
        };
        self.busy = true;
        self.status = format!("Decompiling {name}…");
        let cancel = Arc::new(AtomicBool::new(false));
        self.source_cancel = Some(cancel.clone());
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = engine
                .decompile_shared_cancellable(&name, &cancel)
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Source(generation, name, position, engine, result));
            ctx.request_repaint();
        });
    }
    fn apply_fallback_change(
        &mut self,
        previous: rdx::alternate_source::FallbackEngine,
        ctx: &egui::Context,
    ) {
        if previous != self.alternate_fallback {
            if let Some(engine) = &self.engine {
                engine.set_alternate_source_engine(self.alternate_fallback);
            }
            if let Some(snapshot) = &self.shared_project {
                snapshot
                    .engine()
                    .set_alternate_source_engine(self.alternate_fallback);
            }
            let class = self
                .tabs
                .get(self.selected)
                .and_then(|tab| match &tab.target {
                    Target::Class(name)
                        if !name.starts_with("dex://")
                            && !name.starts_with(rdx::resource_table::PREFIX) =>
                    {
                        Some(name.clone())
                    }
                    _ => None,
                });
            if let Some(class) = class {
                self.decompile(class, None, ctx);
            }
        }
    }
    fn refresh_selected_source_policy(&mut self, ctx: &egui::Context) {
        if self.busy || self.engine.is_none() {
            return;
        }
        let Some(tab) = self.tabs.get(self.selected) else {
            return;
        };
        let Target::Class(name) = &tab.target else {
            return;
        };
        if !name.starts_with("dex://")
            && !name.starts_with(rdx::resource_table::PREFIX)
            && self.source_policies.get(name).copied().unwrap_or_default()
                != self.alternate_fallback
        {
            self.decompile(name.clone(), None, ctx);
        }
    }
    fn display_code(
        &mut self,
        name: String,
        code: impl Into<SharedCode>,
        position: Option<usize>,
    ) -> Result<(), String> {
        let code = code.into();
        self.source_policies
            .insert(name.clone(), self.alternate_fallback);
        let target = Target::Class(name.clone());
        if let Some(index) = self.tabs.iter().position(|tab| {
            tab.target == target
                && tab.source_hash.as_ref() == Some(&code.source_hash)
                && matches!(&tab.content, Content::Text(document) if document.text() == code.source.as_str())
        }) {
            let tab = &mut self.tabs[index];
            if let Content::Text(document) = &mut tab.content {
                // Validate the jump before updating metadata or selection. Keep
                // the document and its layout caches for unchanged source.
                if let Some(position) = position {
                    document.jump_to(position)?;
                }
                document.bytecode.declarations(&code.definitions);
                document.set_shared_links(code.links);
            }
            tab.loading_navigation = false;
            self.selected = index;
            self.refresh_manifest_links();
            return Ok(());
        }
        let resource = name.starts_with(rdx::resource_table::PREFIX);
        let mut document = CodeDocument::from_shared(
            code.source,
            code.links.clone(),
            if resource { "xml" } else { "java" },
        );
        document.bytecode.declarations(&code.definitions);
        document.set_shared_links(code.links);
        if let Some(position) = position {
            document.jump_to(position)?;
        }
        self.push_tab(Tab {
            manifest_view: None,
            pinned: false,
            bookmarked: false,
            loading_navigation: false,
            source_hash: Some(code.source_hash),
            target: Target::Class(name.clone()),
            name,
            content: Content::Text(Box::new(document)),
            note: None,
        })
    }
    fn build_call_graph(&mut self, origin: crate::call_graph_window::Origin, ctx: &egui::Context) {
        self.call_graph.visible = true;
        if let Some(cancel) = self.call_graph.cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        let (mut worker_engine, return_engine) = if let Some(snapshot) = &self.shared_project {
            (snapshot.engine().clone(), false)
        } else if let Some(engine) = self.engine.take() {
            self.busy = true;
            (engine, true)
        } else {
            self.call_graph.status = "Wait for the current engine operation, then retry.".into();
            return;
        };
        self.call_graph_id = self.call_graph_id.wrapping_add(1);
        let id = self.call_graph_id;
        self.call_graph.origin = Some(origin.clone());
        self.call_graph.set_graph(None, None);
        self.call_graph.status = "Building call graph…".into();
        let cancel = Arc::new(AtomicBool::new(false));
        self.call_graph.cancel = Some(cancel.clone());
        let (tx, generation, ctx, depth, direction, lambda_creators) = (
            self.tx.clone(),
            self.generation,
            ctx.clone(),
            self.call_graph.depth,
            self.call_graph.direction,
            self.call_graph.lambda_creators_requested(),
        );
        thread::spawn(move || {
            let _interactive = worker_engine.search_index().begin_interactive();
            let graph = match &origin {
                crate::call_graph_window::Origin::Location {
                    class,
                    offset,
                    hash,
                } => worker_engine.call_graph_at(
                    class,
                    *offset,
                    hash,
                    depth,
                    direction,
                    lambda_creators,
                    &cancel,
                ),
                crate::call_graph_window::Origin::Method(method_id) => worker_engine
                    .call_graph_for_method(method_id, depth, direction, lambda_creators, &cancel),
            };
            let result = graph
                .map_err(|e| format!("{e:#}"))
                .map(|graph| (graph, worker_engine.component_exposure().ok()));
            let returned = return_engine.then_some(worker_engine);
            let _ = tx.send(Event::CallGraph(generation, id, returned, result));
            ctx.request_repaint();
            ctx.request_repaint_of(crate::call_graph_window::CallGraphWindow::viewport_id());
        });
    }
    fn navigate_graph_method(&mut self, method: String, ctx: &egui::Context) {
        let Some(mut engine) = self.engine.take() else {
            self.call_graph.status =
                "Wait for the current engine operation, then click the method again.".into();
            return;
        };
        self.navigation_serial += 1;
        self.busy = true;
        let origin = self.current_location().unwrap_or(JumpLocation {
            target: Target::Class(rdx::call_graph::owner(&method).unwrap_or_default().into()),
            position: 0,
            source_hash: None,
        });
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = engine
                .navigate_graph_method_shared(&method)
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Navigated(generation, origin, Some(engine), result));
            ctx.request_repaint();
        });
    }
    fn navigate_analysis_owner(&mut self, owner: String, method: bool, ctx: &egui::Context) {
        let Some(snapshot) = self.shared_project.clone() else {
            return;
        };
        self.navigation_serial += 1;
        let origin = self.current_location().unwrap_or(JumpLocation {
            target: Target::Class(if method {
                rdx::call_graph::owner(&owner).unwrap_or_default().into()
            } else {
                owner.clone()
            }),
            position: 0,
            source_hash: None,
        });
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let mut engine = snapshot.engine().clone();
            let result = if method {
                engine.navigate_graph_method_shared(&owner)
            } else {
                engine.navigate_class_shared(&owner)
            }
            .map_err(|error| format!("{error:#}"));
            let _ = tx.send(Event::Navigated(generation, origin, None, result));
            ctx.request_repaint();
        });
    }
    fn find_usages(
        &mut self,
        class: String,
        offset: usize,
        hash: String,
        mode: UsageMode,
        ctx: &egui::Context,
    ) {
        let Some(mut engine) = self.engine.as_ref().cloned() else {
            self.usages.visible = true;
            self.usages
                .error("Wait for the current engine operation".into());
            return;
        };
        match mode {
            UsageMode::Subclasses => self.usages.begin_subclasses(class.clone()),
            UsageMode::Implementations => self.usages.begin_implementations(class.clone()),
            UsageMode::Usages => self.usages.begin(class.clone()),
            UsageMode::Callers | UsageMode::Callees => {
                self.usages.begin_method_xrefs(class.clone(), mode)
            }
        }
        self.status = self.usages.status.clone();
        self.usages_id += 1;
        if let Some(previous) = self.usages_cancel.take() {
            previous.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.usages_cancel = Some(cancel.clone());
        let (tx, generation, id, ctx) = (
            self.tx.clone(),
            self.generation,
            self.usages_id,
            ctx.clone(),
        );
        thread::spawn(move || {
            let _interactive = engine.search_index().begin_interactive();
            let emit = |update| {
                let _ = tx.send(Event::UsagesUpdate(generation, id, update));
                ctx.request_repaint();
                ctx.request_repaint_of(UsagesWindow::viewport_id());
            };
            let summary = match mode {
                UsageMode::Subclasses => {
                    usages::collect_subclasses(&mut engine, &class, offset, &hash, &cancel, emit)
                }
                UsageMode::Implementations => usages::collect_implementations(
                    &mut engine,
                    &class,
                    offset,
                    &hash,
                    &cancel,
                    emit,
                ),
                UsageMode::Usages => {
                    usages::collect(&mut engine, &class, offset, &hash, &cancel, emit)
                }
                UsageMode::Callers | UsageMode::Callees => usages::collect_method_xrefs(
                    &mut engine,
                    &class,
                    offset,
                    &hash,
                    &cancel,
                    mode,
                    emit,
                ),
            };
            let _ = tx.send(Event::UsagesDone(generation, id, engine, summary));
            ctx.request_repaint();
        });
    }
    fn navigate(&mut self, class: String, position: usize, hash: String, ctx: &egui::Context) {
        self.navigation_serial += 1;
        let Some(mut engine) = self.engine.take() else {
            if self.search_cancel.is_some() {
                let mut requests = self
                    .interactive_requests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                // Keep at most one pending jump: the most recent user action wins.
                replace_pending_navigation(
                    &mut requests,
                    InteractiveRequest::Navigate(class, position, hash),
                );
                self.status = "Resolving declaration after the current search batch…".into();
            }
            return;
        };
        self.busy = true;
        self.status = "Resolving declaration…".into();
        let cancel = Arc::new(AtomicBool::new(false));
        self.source_cancel = Some(cancel.clone());
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = engine
                .navigate_shared_cancellable(&class, position, &hash, &cancel)
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Navigated(
                generation,
                JumpLocation {
                    target: Target::Class(class),
                    position,
                    source_hash: Some(hash),
                },
                Some(engine),
                result,
            ));
            ctx.request_repaint();
        });
    }
    fn navigate_manifest(&mut self, class: String, origin: JumpLocation, ctx: &egui::Context) {
        self.navigation_serial += 1;
        let Some(mut engine) = self.engine.take() else {
            if self.search_cancel.is_some() {
                let mut requests = self
                    .interactive_requests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                // Class and source jumps share one latest-user-navigation slot.
                replace_pending_navigation(
                    &mut requests,
                    InteractiveRequest::NavigateClass(class, origin),
                );
                self.status = "Opening manifest component after the current search batch…".into();
            }
            return;
        };
        self.busy = true;
        self.status = format!("Opening {class}…");
        let cancel = Arc::new(AtomicBool::new(false));
        self.source_cancel = Some(cancel.clone());
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = engine
                .navigate_class_shared_cancellable(&class, &cancel)
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Navigated(generation, origin, Some(engine), result));
            ctx.request_repaint();
        });
    }
    fn refresh_manifest_links(&mut self) {
        let classes = self
            .project
            .as_ref()
            .map_or(&[][..], |p| p.classes.as_slice());
        for tab in &mut self.tabs {
            if is_manifest_path(&tab.name)
                && let Content::Text(document) = &mut tab.content
            {
                let mut links = document.resource_links();
                links.extend(crate::manifest_links::links(document.text(), classes));
                document.set_links(links);
                document.set_exported_components(crate::manifest_links::exported_components(
                    document.text(),
                ));
            }
        }
    }
    fn discard_cancelled_history(&mut self, target: &Target, ctx: &egui::Context) -> bool {
        if self.cancelled_history.as_ref() != Some(target) {
            return false;
        }
        self.cancelled_history = None;
        if let Some(target) = self.deferred_target.take() {
            self.choose_target(target, ctx);
        }
        true
    }
    fn current_location(&self) -> Option<JumpLocation> {
        let tab = self.tabs.get(self.selected)?;
        Some(JumpLocation {
            target: tab.target.clone(),
            source_hash: tab.source_hash.clone(),
            position: match &tab.content {
                Content::Text(document) => document.navigation_position(),
                Content::Summary(_) => 0,
                Content::Image { .. } => 0,
            },
        })
    }
    fn can_history(&self, forward: bool) -> bool {
        !self.busy
            && !self.asset_busy
            && self.pending_history.is_none()
            && self.cancelled_history.is_none()
            && !(if forward { &self.future } else { &self.history }).is_empty()
    }
    fn go_back(&mut self, ctx: &egui::Context) {
        self.go_history(false, ctx);
    }
    fn go_forward(&mut self, ctx: &egui::Context) {
        self.go_history(true, ctx);
    }
    fn finish_history(&mut self) {
        let Some(pending) = self.pending_history.take() else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(self.selected) else {
            return;
        };
        if tab.target != pending.destination.target
            || tab.source_hash != pending.destination.source_hash
        {
            self.error(
                "Source changed after cache eviction; reopen the reference before navigating"
                    .into(),
            );
            return;
        }
        if let Content::Text(document) = &mut tab.content
            && !document.text().is_empty()
            && let Err(error) = document.jump_to(pending.destination.position)
        {
            self.error(error);
            return;
        }
        let (from, to) = if pending.forward {
            (&mut self.future, &mut self.history)
        } else {
            (&mut self.history, &mut self.future)
        };
        from.pop();
        if let Some(origin) = pending.origin {
            to.push(origin);
            if to.len() > 100 {
                to.remove(0);
            }
        }
    }
    fn go_history(&mut self, forward: bool, ctx: &egui::Context) {
        if !self.can_history(forward) {
            return;
        }
        self.navigation_serial += 1;
        let location = (if forward { &self.future } else { &self.history })
            .last()
            .unwrap()
            .clone();
        let cached = self.tabs.iter().position(|tab| {
            tab.target == location.target && tab.source_hash == location.source_hash
        });
        if cached.is_none()
            && match &location.target {
                Target::Class(_) => self.engine.is_none(),
                Target::File(_) => self.archive.is_none(),
                Target::ManifestSummary(_) => self.engine.is_none(),
            }
        {
            return;
        }
        self.pending_history = Some(HistoryJump {
            forward,
            destination: location.clone(),
            origin: self.current_location(),
        });
        if let Some(index) = cached {
            self.selected = index;
            self.finish_history();
        } else {
            match location.target {
                Target::Class(class) => self.decompile(class, Some(location.position), ctx),
                Target::File(index) => self.open_asset(index, ctx),
                Target::ManifestSummary(index) => self.open_manifest_summary(index, ctx),
            }
        }
    }
    /// Cmd/Ctrl + right-drag anywhere in the RDX viewport selects a region to save as PNG.
    /// Returns the cropped capture and proposed file stem once a frame reply arrives.
    fn region_screenshot(
        &mut self,
        ctx: &egui::Context,
        document_area: Option<egui::Rect>,
    ) -> Option<(egui::ColorImage, String)> {
        use crate::screenshot::{self, RegionCapture};
        let screen = ctx.screen_rect();
        let (modifier, pressed, down, released, pointer) = ctx.input(|i| {
            (
                screenshot::modifier_held(&i.modifiers),
                i.pointer.secondary_pressed(),
                i.pointer.secondary_down(),
                i.pointer.secondary_released(),
                i.pointer.latest_pos(),
            )
        });
        match self.screenshot.clone() {
            RegionCapture::Idle => {
                if modifier
                    && pressed
                    && self.pending_dialog.is_none()
                    && let Some(anchor) = pointer
                    && screen.contains(anchor)
                {
                    self.screenshot = RegionCapture::Dragging { anchor };
                }
                None
            }
            RegionCapture::Dragging { anchor } => {
                let Some(current) = pointer else {
                    self.screenshot = RegionCapture::Idle;
                    return None;
                };
                if down && !released {
                    // Draw the live selection. This frame is never captured.
                    let (fill, stroke) = screenshot::overlay_colors(ctx.style().visuals.dark_mode);
                    let painter = ctx.layer_painter(egui::LayerId::new(
                        egui::Order::Foreground,
                        egui::Id::new("region_screenshot_overlay"),
                    ));
                    let rect = egui::Rect::from_two_pos(anchor, current).intersect(screen);
                    painter.rect_filled(rect, 0.0, fill);
                    painter.rect_stroke(
                        rect,
                        0.0,
                        egui::Stroke::new(1.0_f32, stroke),
                        egui::StrokeKind::Outside,
                    );
                    let scale = ctx.pixels_per_point();
                    let label = format!(
                        "{} × {} px",
                        (rect.width() * scale).round() as u32,
                        (rect.height() * scale).round() as u32
                    );
                    painter.text(
                        rect.right_bottom() + egui::vec2(4.0, 4.0),
                        egui::Align2::LEFT_TOP,
                        label,
                        egui::FontId::proportional(12.0),
                        stroke,
                    );
                    ctx.request_repaint();
                    return None;
                }
                // Released (or the button state was lost): capture if the drag was deliberate.
                self.screenshot = RegionCapture::Idle;
                let selected = screenshot::selection(anchor, current, screen)?;
                let document = document_area.and_then(|area| {
                    self.tabs
                        .get(self.selected)
                        .map(|tab| (area, tab.name.as_str()))
                });
                let (rect, caption, stem) = screenshot::capture_plan(selected, screen, document);
                if let Some(caption) = &caption {
                    Self::paint_caption(ctx, caption);
                }
                self.screenshot = RegionCapture::Pending {
                    caption,
                    since: ctx.input(|i| i.time),
                };
                self.status = "Capturing screenshot…".into();
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::new(
                    screenshot::Request { rect, stem },
                )));
                ctx.request_repaint();
                None
            }
            RegionCapture::Pending { caption, since } => {
                // eframe reads the pixels one frame after the request, so keep
                // the caption on screen until the reply arrives.
                if let Some(caption) = &caption {
                    Self::paint_caption(ctx, caption);
                }
                ctx.request_repaint();
                let reply = ctx.input(|i| {
                    i.events.iter().find_map(|event| match event {
                        egui::Event::Screenshot {
                            user_data, image, ..
                        } => user_data
                            .data
                            .as_ref()
                            .and_then(|data| data.downcast_ref::<screenshot::Request>().cloned())
                            .map(|request| (request, Arc::clone(image))),
                        _ => None,
                    })
                });
                let Some((request, image)) = reply else {
                    if ctx.input(|i| i.time) - since > screenshot::CAPTURE_TIMEOUT_SECONDS {
                        self.screenshot = RegionCapture::Idle;
                        self.error("Screenshot capture is not supported by this renderer".into());
                    }
                    return None;
                };
                self.screenshot = RegionCapture::Idle;
                let cropped = screenshot::crop(&image, request.rect, ctx.pixels_per_point());
                if cropped.is_none() {
                    self.error("Screenshot region was empty".into());
                }
                cropped.map(|image| (image, request.stem))
            }
        }
    }
    /// Draws the caption bar above everything else so it lands in the capture.
    fn paint_caption(ctx: &egui::Context, caption: &crate::screenshot::Caption) {
        use crate::screenshot;
        let bar = caption.bar;
        let (background, text) = screenshot::caption_colors(ctx.style().visuals.dark_mode);
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("region_screenshot_caption"),
        ));
        painter.rect_filled(bar, 0.0, background);
        let mut job = egui::text::LayoutJob::simple_singleline(
            caption.text.clone(),
            egui::FontId::monospace(12.0),
            text,
        );
        job.wrap.max_width = (bar.width() - 2.0 * screenshot::CAPTION_PADDING).max(0.0);
        job.wrap.max_rows = 1;
        job.wrap.break_anywhere = true;
        job.wrap.overflow_character = Some('…');
        let galley = ctx.fonts(|fonts| fonts.layout_job(job));
        let text_pos = bar.center() - galley.size() / 2.0;
        painter.galley(text_pos, galley, text);
    }
    fn save_screenshot(&mut self, image: egui::ColorImage, stem: String, ctx: &egui::Context) {
        let Some(id) = self.begin_dialog() else {
            self.status = "Another dialog is already open".into();
            return;
        };
        self.status = "Choose where to save the screenshot…".into();
        self.open_screenshot_dialog(id, image, PathBuf::from(format!("{stem}.png")), false, ctx);
    }
    fn open_screenshot_dialog(
        &mut self,
        id: u64,
        image: egui::ColorImage,
        proposed: PathBuf,
        reconfirm: bool,
        ctx: &egui::Context,
    ) {
        let mut dialog = rfd::AsyncFileDialog::new()
            .set_title(if reconfirm {
                "Confirm corrected PNG destination"
            } else {
                "Save screenshot"
            })
            .add_filter("PNG image", &["png"])
            .set_file_name(proposed.file_name().map_or_else(
                || "RDX-screenshot.png".to_owned(),
                |name| name.to_string_lossy().into_owned(),
            ));
        if let Some(parent) = proposed
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            dialog = dialog.set_directory(parent);
        }
        // Build the native dialog future on the UI thread (required by rfd on macOS).
        let future = dialog.save_file();
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result =
                pollster::block_on(future).map(|handle| {
                    match crate::screenshot::save_png(&image, handle.path()) {
                        Ok(crate::screenshot::PngDestination::Approved(path)) => {
                            DialogResult::Screenshot(Some(Ok(path)))
                        }
                        Ok(crate::screenshot::PngDestination::Reconfirm(corrected)) => {
                            DialogResult::ScreenshotRetry(image, corrected)
                        }
                        Err(error) => DialogResult::Screenshot(Some(Err(format!("{error:#}")))),
                    }
                });
            let _ = tx.send(Event::Dialog(
                generation,
                id,
                result.unwrap_or(DialogResult::Screenshot(None)),
            ));
            ctx.request_repaint();
        });
    }
    fn export_target(&mut self, target: Target, ctx: &egui::Context) {
        if self.export_busy || self.pending_dialog.is_some() {
            return;
        }
        let Some(id) = self.begin_dialog() else {
            return;
        };
        let future = rfd::AsyncFileDialog::new()
            .set_title("Choose export folder")
            .pick_folder();
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let directory = pollster::block_on(future).map(|handle| handle.path().to_owned());
            let _ = tx.send(Event::Dialog(
                generation,
                id,
                DialogResult::Export(target, directory),
            ));
            ctx.request_repaint();
        });
    }
    fn export_to_directory(&mut self, target: Target, directory: PathBuf, ctx: &egui::Context) {
        let cached = self
            .tabs
            .iter()
            .find(|tab| tab.target == target)
            .and_then(|tab| tab.text())
            .map(str::to_owned);
        if matches!(target, Target::Class(_)) && cached.is_none() && self.engine.is_none() {
            self.error(
                "Wait for the engine or reload the project before exporting this class".into(),
            );
            return;
        }
        let mut engine = if matches!(target, Target::Class(_)) && cached.is_none() {
            self.engine.take()
        } else {
            None
        };
        if engine.is_some() {
            self.busy = true;
        }
        self.export_busy = true;
        self.status = "Exporting…".into();
        let archive = self.archive.clone();
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = (|| -> anyhow::Result<PathBuf> {
                match target {
                    Target::File(index) => archive
                        .ok_or_else(|| anyhow::anyhow!("Package archive is unavailable"))?
                        .export(index, &directory),
                    Target::ManifestSummary(_) => {
                        let path = directory.join("Manifest-summary.md");
                        std::fs::write(
                            &path,
                            cached.ok_or_else(|| anyhow::anyhow!("Summary tab is unavailable"))?,
                        )?;
                        Ok(path)
                    }
                    Target::Class(name) => {
                        let source = match cached {
                            Some(source) => source,
                            None => engine
                                .as_mut()
                                .ok_or_else(|| anyhow::anyhow!("Decompiler is unavailable"))?
                                .decompile(&name)?,
                        };
                        let filename = if name.starts_with(rdx::resource_table::PREFIX) {
                            let last = name.rsplit('/').next().unwrap_or("resource");
                            if last.ends_with(".xml") {
                                last.to_owned()
                            } else {
                                format!("{last}.xml")
                            }
                        } else if name.starts_with("dex://") {
                            format!("{}.smali", name.rsplit('.').next().unwrap_or(&name))
                        } else {
                            format!("{}.java", name.rsplit('.').next().unwrap_or(&name))
                        };
                        rdx::export::write_source(&directory, &filename, &source)
                    }
                }
            })()
            .map_err(|error| format!("{error:#}"));
            let _ = tx.send(Event::Exported(generation, engine, result));
            ctx.request_repaint();
        });
    }
    fn start_search(&mut self, query: SearchQuery, ctx: &egui::Context) {
        // A fresh run drops the resume point of the stopped scan.
        self.search_continuation = None;
        let limit = self.search.max_results;
        self.launch_search(query, None, limit, ctx);
    }
    /// Continue the scan that stopped at the limit, once the limit has room
    /// and the query is unchanged.
    fn continue_search(&mut self, ctx: &egui::Context) {
        let Some(continuation) = self.search_continuation.take() else {
            return;
        };
        if continuation.query != self.search.query {
            return;
        }
        let room = self.search.room();
        if room == 0 || self.busy || self.engine.is_none() || self.project.is_none() {
            self.search_continuation = Some(continuation);
            return;
        }
        self.launch_search(continuation.query, Some(continuation.resume), room, ctx);
    }
    fn launch_search(
        &mut self,
        query: SearchQuery,
        resume: Option<search::SearchResume>,
        limit: usize,
        ctx: &egui::Context,
    ) {
        self.search_query = query.clone();
        let query = match CompiledQuery::new(query) {
            Ok(query) => query,
            Err(error) => {
                self.search.error(error);
                return;
            }
        };
        let Some(project) = &self.project else {
            self.search
                .error("Open an APK, XAPK, APKS, or DEX first".into());
            return;
        };
        let Some(mut engine) = self.engine.take() else {
            self.search
                .error("Wait for the current engine operation".into());
            return;
        };
        let classes = project.classes.clone();
        let archive = self.archive.clone();
        let workers = search::resolve_workers(self.search_workers);
        self.search_id += 1;
        if resume.is_some() {
            self.search.resume();
        } else {
            self.search.begin();
        }
        let options = search::ScanOptions {
            workers,
            limit,
            resume,
        };
        self.busy = true;
        self.status = searching_status(workers);
        let search_cache = self.search_cache.clone();
        let interactive_requests = self.interactive_requests.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        self.search_cancel = Some(cancel.clone());
        let (tx, generation, search_id, ctx) = (
            self.tx.clone(),
            self.generation,
            self.search_id,
            ctx.clone(),
        );
        thread::spawn(move || {
            let summary = search_worker_result(|| {
                let mut cache = search_cache
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                search::run_search_interactive(
                    &mut engine,
                    &mut cache,
                    generation,
                    &classes,
                    archive.as_deref(),
                    &query,
                    &cancel,
                    |update| {
                        let _ = tx.send(Event::SearchUpdate(generation, search_id, update));
                        SearchWindow::wake(&ctx);
                    },
                    |engine, cache| {
                        let request = interactive_requests
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .pop();
                        if let Some(request) = request {
                            request.execute(
                                engine,
                                cache,
                                archive.as_deref(),
                                &tx,
                                generation,
                                &ctx,
                            );
                        }
                    },
                    &options,
                )
            });
            if summary.is_err() {
                *search_cache
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = Default::default();
                search_cache.clear_poison();
            }
            let _ = tx.send(Event::SearchDone(generation, search_id, engine, summary));
            SearchWindow::wake(&ctx);
        });
    }
    fn open_search_hit(&mut self, hit: SearchHit, ctx: &egui::Context) {
        self.navigation_serial += 1;
        if let Some(pending) = self.pending_history.take() {
            self.cancelled_history = Some(pending.destination.target);
        }
        self.deferred_target = None;
        let policy_open = self.alternate_fallback.enabled()
            && matches!(hit.origin.target, SearchTarget::Class(_));
        if !policy_open && self.select_hit_in_open_view(&hit) {
            return;
        }
        if !policy_open && let Some(document) = hit.origin.retained.clone() {
            self.open_hit_document(hit, document);
            return;
        }
        // Hits carry no source. The engine thread reloads it from the session
        // index: between classes while a scan runs, otherwise on the next frame.
        self.status = if self.search_cancel.is_some() {
            format!(
                "Opening result after the current search batch · {}",
                hit.origin.name
            )
        } else {
            format!("Opening result · {}", hit.origin.name)
        };
        let mut requests = self
            .interactive_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        replace_pending_navigation(
            &mut requests,
            InteractiveRequest::OpenHit(hit, self.navigation_serial),
        );
        drop(requests);
        ctx.request_repaint();
    }
    /// Jump to the hit inside a view that already shows its exact source.
    /// Reports whether such a view exists, including when the jump itself fails.
    fn select_hit_in_open_view(&mut self, hit: &SearchHit) -> bool {
        let mut reused = None;
        for (index, tab) in self.tabs.iter_mut().enumerate() {
            match tab.reuse_search_hit(hit) {
                Ok(true) => {
                    reused = Some((index, tab.note.is_some()));
                    break;
                }
                Ok(false) => {}
                Err(error) => {
                    self.error(error);
                    return true;
                }
            }
        }
        let Some((index, retry_metadata)) = reused else {
            return false;
        };
        self.selected = index;
        self.future.clear();
        self.status = format!("Search match · {}:{}", hit.origin.name, hit.line);
        if retry_metadata
            && let (SearchTarget::Class(name), Some(hash)) =
                (&hit.origin.target, &hit.origin.source_hash)
        {
            self.queue_search_metadata(name, hash);
        }
        true
    }
    fn queue_search_metadata(&mut self, name: &str, hash: &str) {
        self.pending_search_metadata
            .retain(|(pending, _)| pending != name);
        self.pending_search_metadata
            .push((name.to_owned(), hash.to_owned()));
        if self.pending_search_metadata.len() > 8 {
            self.pending_search_metadata.remove(0);
        }
    }
    /// Show the source behind a hit. Offsets are trusted only while the source
    /// carries the hash recorded by the scan; a changed render opens on the line.
    fn open_hit_document(&mut self, hit: SearchHit, snapshot: Arc<SearchDocument>) {
        if let SearchTarget::Class(name) = &snapshot.target {
            // This callback receives native search snapshots, even if the user
            // changed the setting while the request was in flight.
            self.source_policies
                .insert(name.clone(), rdx::alternate_source::FallbackEngine::None);
        }
        if self.select_hit_in_open_view(&hit) {
            return;
        }
        let needs_metadata = (!snapshot.metadata_complete || snapshot.links.is_empty())
            && matches!(snapshot.target, SearchTarget::Class(_));
        if needs_metadata && let Some(hash) = &snapshot.source_hash {
            self.queue_search_metadata(&snapshot.name, hash);
        }
        let changed =
            hit.origin.source_hash.is_some() && snapshot.source_hash != hit.origin.source_hash;
        let mut document = CodeDocument::from_search(snapshot.clone());
        let jump = if changed {
            document.jump_to(line_start(&snapshot.source, hit.line))
        } else {
            document.jump_to_range(hit.start, hit.end)
        };
        if let Err(error) = jump {
            self.error(error);
            return;
        }
        if let Err(error) = self.push_tab(Tab {
            manifest_view: None,
            pinned: false,
            bookmarked: false,
            loading_navigation: needs_metadata,
            source_hash: snapshot.source_hash.clone(),
            target: hit_target(&snapshot.target),
            name: snapshot.name.clone(),
            content: Content::Text(Box::new(document)),
            note: None,
        }) {
            self.error(error);
            return;
        }
        self.future.clear();
        self.status = if changed {
            format!(
                "Search match · {}:{} · source changed since the search",
                snapshot.name, hit.line
            )
        } else if needs_metadata {
            format!("Opening result · {}", snapshot.name)
        } else {
            format!("Search match · {}:{}", snapshot.name, hit.line)
        };
    }
    fn load_pending_search_metadata(&mut self, ctx: &egui::Context) {
        if self.busy && self.search_cancel.is_none() {
            return;
        }
        while let Some((name, hash)) = self.pending_search_metadata.pop() {
            if self.tabs.iter().any(|tab| {
                tab.target == Target::Class(name.clone()) && tab.source_hash.as_ref() == Some(&hash)
            }) {
                let mut requests = self
                    .interactive_requests
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                requests.retain(|r| !matches!(r, InteractiveRequest::Metadata(n, _) if n == &name));
                if requests.len() >= 9 {
                    requests.remove(0);
                }
                requests.push(InteractiveRequest::Metadata(name, hash));
            }
        }
        if self.engine.is_none() {
            return;
        }
        let request = self
            .interactive_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop();
        let Some(request) = request else {
            return;
        };
        let mut engine = self.engine.take().expect("checked above");
        self.busy = true;
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        let (search_cache, archive) = (self.search_cache.clone(), self.archive.clone());
        thread::spawn(move || {
            {
                let mut cache = search_cache
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                request.execute(
                    &mut engine,
                    &mut cache,
                    archive.as_deref(),
                    &tx,
                    generation,
                    &ctx,
                );
            }
            let _ = tx.send(Event::InteractiveReady(generation, engine));
            ctx.request_repaint();
        });
    }
    fn entry_name(&self, index: usize) -> Option<String> {
        self.archive
            .as_ref()?
            .entries
            .iter()
            .find(|e| e.index == index)
            .map(|e| e.path.clone())
    }
    fn open_asset(&mut self, index: usize, ctx: &egui::Context) {
        let Some(archive) = self.archive.clone() else {
            return;
        };
        self.asset_busy = true;
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = archive.preview(index).map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Asset(generation, index, result));
            ctx.request_repaint();
        });
    }
    fn decode_resource(&mut self, index: usize, ctx: &egui::Context) {
        self.decode_resource_mode(index, ctx, false);
    }
    fn open_manifest_summary(&mut self, index: usize, ctx: &egui::Context) {
        self.navigation_serial += 1;
        if let Some(existing) = self
            .tabs
            .iter()
            .position(|tab| tab.target == Target::ManifestSummary(index))
        {
            self.selected = existing;
            return;
        }
        let (Some(name), Some(path), Some(engine)) = (
            self.entry_name(index),
            self.path.clone(),
            self.engine.take(),
        ) else {
            return;
        };
        self.busy = true;
        self.status = "Building manifest summary…".into();
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = (|| -> Result<String, String> {
                let path = std::fs::canonicalize(&path).map_err(|e| e.to_string())?;
                let code = engine
                    .read_resource_with_metadata(&name)
                    .map_err(|e| format!("{e:#}"))?;
                let digest = crate::manifest_summary::sha256(&path)?;
                crate::manifest_summary::render(
                    &code.source,
                    &path,
                    &digest,
                    engine.resource_table(),
                )
            })();
            let _ = tx.send(Event::ManifestSummary(generation, index, engine, result));
            ctx.request_repaint();
        });
    }
    fn decode_resource_mode(&mut self, index: usize, ctx: &egui::Context, refresh: bool) {
        let Some(name) = self.entry_name(index) else {
            return;
        };
        let Some(engine) = self.engine.take() else {
            return;
        };
        self.busy = true;
        self.status = format!("Decoding {name}…");
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let result = engine
                .read_resource_with_metadata(&name)
                .map_err(|e| format!("{e:#}"));
            let event = if refresh {
                Event::ResourceRefresh(generation, index, engine, result)
            } else {
                Event::Resource(generation, index, engine, result)
            };
            let _ = tx.send(event);
            ctx.request_repaint();
        });
    }
    fn select_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        self.navigation_serial += 1;
        if let Some(pending) = self.pending_history.take() {
            self.cancelled_history = Some(pending.destination.target);
        }
        self.deferred_target = None;
        self.selected = index;
    }
    fn tab_action(&mut self, index: usize, action: TabAction) {
        if index >= self.tabs.len() {
            return;
        }
        match action {
            TabAction::TogglePin => self.tabs[index].pinned = !self.tabs[index].pinned,
            TabAction::UnpinAll => self.tabs.iter_mut().for_each(|tab| tab.pinned = false),
            TabAction::ToggleBookmark => self.tabs[index].bookmarked = !self.tabs[index].bookmarked,
            TabAction::UnbookmarkAll => self.tabs.iter_mut().for_each(|tab| tab.bookmarked = false),
            TabAction::Close | TabAction::CloseOthers | TabAction::CloseAll => {
                self.navigation_serial += 1;
                if let Some(pending) = self.pending_history.take() {
                    self.cancelled_history = Some(pending.destination.target);
                }
                self.deferred_target = None;
                let selected = self.tabs.get(self.selected).map(|tab| tab.target.clone());
                let context = self.tabs[index].target.clone();
                self.tabs.retain(|tab| match action {
                    TabAction::Close => tab.target != context,
                    TabAction::CloseOthers => tab.pinned || tab.target == context,
                    TabAction::CloseAll => tab.pinned,
                    _ => unreachable!(),
                });
                self.selected = selected
                    .and_then(|selected| self.tabs.iter().position(|tab| tab.target == selected))
                    .unwrap_or(self.selected.min(self.tabs.len().saturating_sub(1)));
            }
        }
    }
    fn push_tab(&mut self, mut tab: Tab) -> Result<(), String> {
        if is_manifest_path(&tab.name)
            && let Content::Text(document) = &tab.content
        {
            tab.manifest_view = Some(crate::manifest_view::ManifestView::new(document.text()));
        }
        const BUDGET: usize = 64 * 1024 * 1024;
        let existing = self.tabs.iter().position(|old| old.target == tab.target);
        if let Some(index) = existing {
            tab.pinned = self.tabs[index].pinned;
            tab.bookmarked = self.tabs[index].bookmarked;
        }
        if tab.source_bytes() > BUDGET {
            return Err(
                "View exceeds the 64 MiB source budget; export it to inspect externally".into(),
            );
        }
        // Open views retain their source and navigation state. The disposable
        // rendering cache has its own budget; browsing never closes another view
        // or requires the user to close one before opening a declaration.
        if let Some(index) = existing {
            self.tabs.remove(index);
        }
        self.tabs.push(tab);
        self.selected = self.tabs.len() - 1;
        self.refresh_manifest_links();
        if self.pending_history.as_ref().is_some_and(|pending| {
            matches!(pending.destination.target, Target::File(_))
                && self.tabs[self.selected].target == pending.destination.target
        }) {
            self.finish_history();
        }
        Ok(())
    }
    fn trim_tab_sources(&mut self, budget: usize) {
        let mut retained = self.tabs.iter().map(Tab::source_bytes).sum::<usize>();
        if retained <= budget {
            return;
        }
        if let Some(engine) = &mut self.engine {
            engine.trim_source_cache(0);
        }
        for (index, tab) in self.tabs.iter_mut().enumerate() {
            if retained <= budget {
                break;
            }
            if index == self.selected || tab.loading_navigation {
                continue;
            }
            if let Content::Text(document) = &mut tab.content {
                let before = document.source_bytes();
                match document.page_out_source() {
                    Ok(_) => retained = retained.saturating_sub(before - document.source_bytes()),
                    Err(error) => {
                        let message = format!("Could not page inactive source to disk: {error}");
                        if !self.diagnostics.contains(&message) {
                            self.diagnostics.push(message);
                        }
                        break;
                    }
                }
            }
        }
    }
    fn trim_tab_layouts(&mut self, budget: usize) {
        let mut retained: usize = self
            .tabs
            .iter()
            .map(|tab| tab.retained_bytes().saturating_sub(tab.source_bytes()))
            .sum();
        for (index, tab) in self.tabs.iter_mut().enumerate() {
            if retained <= budget {
                break;
            }
            if index != self.selected {
                let before = tab.retained_bytes();
                if let Content::Text(document) = &mut tab.content {
                    document.discard_layout_cache();
                }
                retained -= before - tab.retained_bytes();
            }
        }
        // A single active layout may exceed the cache target. Keep it until
        // another view becomes active, preserving every source tab and position.
    }
    fn tab_bar(&mut self, ui: &mut egui::Ui) -> Option<Target> {
        let mut export = None;
        #[cfg(test)]
        self.tab_ui_controls.clear();
        let mut action = None;
        let mut selected = None;
        let selected_target = self.tabs.get(self.selected).map(|tab| tab.target.clone());
        let reveal = self.revealed_tab != selected_target;
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let views = ui
                    .menu_button("▾", |ui| {
                        let width = (ui.ctx().screen_rect().width() - 32.0).clamp(120.0, 420.0);
                        ui.set_min_width(width.min(260.0));
                        ui.set_max_width(width);
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                        egui::ScrollArea::vertical()
                            .max_height((ui.ctx().screen_rect().height() - 80.0).max(80.0))
                            .show(ui, |ui| {
                                for (index, tab) in self.tabs.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        if tab.pinned {
                                            icons::small(ui, Icon::Pin);
                                        }
                                        if tab.bookmarked {
                                            icons::small(ui, Icon::Bookmark);
                                        }
                                        let (icon_rect, _) = ui.allocate_exact_size(
                                            egui::vec2(14.0, 14.0),
                                            egui::Sense::hover(),
                                        );
                                        icons::paint(ui, icon_rect, tab_icon(tab));
                                        let label = format!(
                                            "{}{}",
                                            if index == self.selected { "✓ " } else { "" },
                                            tab.name
                                        );
                                        let response = ui
                                            .selectable_label(index == self.selected, label)
                                            .on_hover_text(&tab.name);
                                        #[cfg(test)]
                                        self.tab_ui_controls
                                            .push((format!("view:{}", tab.name), response.rect));
                                        if response.clicked() {
                                            selected = Some(index);
                                            ui.close_menu();
                                        }
                                    });
                                }
                            });
                    })
                    .response
                    .on_hover_text("Open views — all tabs, including offscreen views");
                #[cfg(test)]
                self.tab_ui_controls.push(("views".into(), views.rect));
                #[cfg(not(test))]
                let _ = views;
                ui.checkbox(&mut self.tabs_auto_hide, "Autohide")
                    .on_hover_text(
                        "Hide the tab bar until the pointer reaches the top of the viewer",
                    );
                if let Some(tab) = self.tabs.get(self.selected)
                    && let Some(text) = tab.text()
                    && icons::button(
                        ui,
                        Icon::Copy,
                        if matches!(tab.content, Content::Summary(_)) {
                            "Copy Markdown"
                        } else {
                            "Copy source"
                        },
                        true,
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(text.to_owned());
                }
                egui::ScrollArea::horizontal()
                    .id_salt("tabs")
                    .max_width(ui.available_width())
                    .show(ui, |ui| {
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let dark = ui.visuals().dark_mode;
                            for (i, tab) in self.tabs.iter().enumerate() {
                                let active = self.selected == i;
                                let label = match tab.target {
                                    Target::Class(_)
                                        if tab.name.starts_with(rdx::resource_table::PREFIX) =>
                                    {
                                        tab.name.rsplit('/').next()
                                    }
                                    Target::Class(_) => tab.name.rsplit('.').next(),
                                    Target::File(_) => tab.name.rsplit('/').next(),
                                    Target::ManifestSummary(_) => Some("Manifest summary"),
                                }
                                .unwrap_or(&tab.name);
                                let label = if tab.name.starts_with("dex://") {
                                    format!("{label} [DEX]")
                                } else {
                                    label.to_owned()
                                };

                                // Reserve background paint slot so one unified pill wraps icon + label + close.
                                let bg_idx = ui.painter().add(egui::Shape::Noop);
                                let mut close_clicked = false;
                                let mut close_hovered = false;
                                let mut label_clicked = false;
                                let mut middle_clicked = false;
                                let mut label_response: Option<egui::Response> = None;

                                let frame_resp = egui::Frame::new()
                                    .inner_margin(egui::Margin::symmetric(8, 3))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 5.0;
                                            if tab.pinned {
                                                let (r, _) = ui.allocate_exact_size(
                                                    egui::vec2(13.0, 13.0),
                                                    egui::Sense::hover(),
                                                );
                                                icons::paint(ui, r, Icon::Pin);
                                            }
                                            if tab.bookmarked {
                                                let (r, _) = ui.allocate_exact_size(
                                                    egui::vec2(13.0, 13.0),
                                                    egui::Sense::hover(),
                                                );
                                                icons::paint(ui, r, Icon::Bookmark);
                                            }
                                            let (icon_rect, icon_resp) = ui.allocate_exact_size(
                                                egui::vec2(15.0, 15.0),
                                                egui::Sense::click(),
                                            );
                                            icons::paint(ui, icon_rect, tab_icon(tab));
                                            if icon_resp.clicked() {
                                                label_clicked = true;
                                            }
                                            if icon_resp.middle_clicked() {
                                                middle_clicked = true;
                                            }

                                            let text_color = if active {
                                                ui.visuals().selection.stroke.color
                                            } else {
                                                ui.visuals().weak_text_color()
                                            };
                                            let mut text =
                                                egui::RichText::new(label).color(text_color);
                                            if active {
                                                text = text.strong();
                                            }
                                            let resp = ui
                                                .add(
                                                    egui::Label::new(text)
                                                        .selectable(false)
                                                        .sense(egui::Sense::click()),
                                                )
                                                .on_hover_text(&tab.name);
                                            if resp.clicked() {
                                                label_clicked = true;
                                            }
                                            if resp.middle_clicked() {
                                                middle_clicked = true;
                                            }
                                            label_response = Some(resp);

                                            // Close button housed cleanly inside the tab pill.
                                            let (close_rect, close_resp) = ui.allocate_exact_size(
                                                egui::vec2(16.0, 16.0),
                                                egui::Sense::click(),
                                            );
                                            close_hovered = close_resp.hovered();
                                            if close_hovered {
                                                ui.painter().circle_filled(
                                                    close_rect.center(),
                                                    7.5,
                                                    if dark {
                                                        egui::Color32::from_rgb(56, 68, 86)
                                                    } else {
                                                        egui::Color32::from_black_alpha(18)
                                                    },
                                                );
                                            }
                                            let x_color = if close_hovered {
                                                ui.visuals().text_color()
                                            } else if active {
                                                ui.visuals()
                                                    .selection
                                                    .stroke
                                                    .color
                                                    .gamma_multiply(0.8)
                                            } else {
                                                ui.visuals().weak_text_color().gamma_multiply(0.75)
                                            };
                                            let c = close_rect.center();
                                            let d = 3.1;
                                            let x_stroke = egui::Stroke::new(1.35_f32, x_color);
                                            ui.painter().line_segment(
                                                [c + egui::vec2(-d, -d), c + egui::vec2(d, d)],
                                                x_stroke,
                                            );
                                            ui.painter().line_segment(
                                                [c + egui::vec2(-d, d), c + egui::vec2(d, -d)],
                                                x_stroke,
                                            );
                                            if close_resp.on_hover_text("Close view").clicked() {
                                                close_clicked = true;
                                            }
                                        });
                                    });

                                let pill_rect = frame_resp.response.rect;
                                let pill_hovered = ui.rect_contains_pointer(pill_rect);

                                // Paint unified 3D-ish tab pill into the reserved background layer.
                                let mut bg_shapes = Vec::new();
                                let rounding = egui::CornerRadius::same(7);
                                if active {
                                    bg_shapes.push(egui::Shape::rect_filled(
                                        pill_rect.translate(egui::vec2(0.0, 1.2)),
                                        rounding,
                                        egui::Color32::from_black_alpha(if dark { 85 } else { 28 }),
                                    ));
                                    bg_shapes.push(egui::Shape::rect_filled(
                                        pill_rect,
                                        rounding,
                                        ui.visuals().selection.bg_fill,
                                    ));
                                    let accent = ui.visuals().selection.stroke.color;
                                    bg_shapes.push(egui::Shape::rect_stroke(
                                        pill_rect,
                                        rounding,
                                        egui::Stroke::new(1.0_f32, accent.gamma_multiply(0.32_f32)),
                                        egui::StrokeKind::Inside,
                                    ));
                                    // Crisp bottom active accent bar across the unified pill.
                                    bg_shapes.push(egui::Shape::line_segment(
                                        [
                                            pill_rect.left_bottom() + egui::vec2(8.0, -1.2),
                                            pill_rect.right_bottom() + egui::vec2(-8.0, -1.2),
                                        ],
                                        egui::Stroke::new(2.2_f32, accent),
                                    ));
                                } else if pill_hovered {
                                    bg_shapes.push(egui::Shape::rect_filled(
                                        pill_rect,
                                        rounding,
                                        ui.visuals().faint_bg_color,
                                    ));
                                    bg_shapes.push(egui::Shape::rect_stroke(
                                        pill_rect,
                                        rounding,
                                        egui::Stroke::new(
                                            1.0_f32,
                                            ui.visuals()
                                                .widgets
                                                .noninteractive
                                                .bg_stroke
                                                .color
                                                .gamma_multiply(0.55),
                                        ),
                                        egui::StrokeKind::Inside,
                                    ));
                                } else if i + 1 < self.tabs.len() && self.selected != i + 1 {
                                    // Hairline separator between adjacent inactive tabs.
                                    bg_shapes.push(egui::Shape::line_segment(
                                        [
                                            pill_rect.right_top() + egui::vec2(2.0, 6.0),
                                            pill_rect.right_bottom() + egui::vec2(2.0, -6.0),
                                        ],
                                        egui::Stroke::new(
                                            1.0_f32,
                                            ui.visuals()
                                                .widgets
                                                .noninteractive
                                                .bg_stroke
                                                .color
                                                .gamma_multiply(0.45),
                                        ),
                                    ));
                                }
                                ui.painter().set(bg_idx, egui::Shape::Vec(bg_shapes));

                                if reveal && active {
                                    frame_resp.response.scroll_to_me(Some(egui::Align::Center));
                                }
                                if close_clicked || middle_clicked {
                                    action = Some((i, TabAction::Close));
                                } else if label_clicked {
                                    selected = Some(i);
                                }
                                let ctx_target = label_response.unwrap_or(frame_resp.response);
                                ctx_target.context_menu(|ui| {
                                    if ui.button("Copy Name").clicked() {
                                        ui.ctx().copy_text(tab.name.clone());
                                        ui.close_menu();
                                    }
                                    ui.separator();
                                    for (label, operation) in [
                                        (
                                            if tab.pinned { "Unpin" } else { "Pin" },
                                            TabAction::TogglePin,
                                        ),
                                        ("Unpin All", TabAction::UnpinAll),
                                        (
                                            if tab.bookmarked {
                                                "Unbookmark"
                                            } else {
                                                "Bookmark"
                                            },
                                            TabAction::ToggleBookmark,
                                        ),
                                        ("Unbookmark All", TabAction::UnbookmarkAll),
                                    ] {
                                        if ui.button(label).clicked() {
                                            action = Some((i, operation));
                                            ui.close_menu();
                                        }
                                    }
                                    ui.separator();
                                    for (label, operation) in [
                                        ("Close", TabAction::Close),
                                        ("Close Others", TabAction::CloseOthers),
                                        ("Close All", TabAction::CloseAll),
                                    ] {
                                        if ui.button(label).clicked() {
                                            action = Some((i, operation));
                                            ui.close_menu();
                                        }
                                    }
                                    ui.separator();
                                    if ui
                                        .add_enabled(
                                            !self.export_busy,
                                            egui::Button::new(
                                                if matches!(tab.content, Content::Summary(_)) {
                                                    "Export Markdown…"
                                                } else {
                                                    "Export…"
                                                },
                                            ),
                                        )
                                        .clicked()
                                    {
                                        export = Some(tab.target.clone());
                                        ui.close_menu();
                                    }
                                });
                            }
                        });
                    });
            });
        });
        self.revealed_tab = selected_target;
        if let Some(index) = selected {
            self.select_tab(index);
        }
        if let Some((index, action)) = action {
            self.tab_action(index, action);
        }
        export
    }
    fn error(&mut self, error: String) {
        self.status = error
            .lines()
            .next()
            .unwrap_or("Native engine failed")
            .to_owned();
        self.diagnostics.push(error);
        if self.diagnostics.len() > 50 {
            self.diagnostics.remove(0);
        }
    }
    fn events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.rx.try_recv() {
            match event {
                Event::Dialog(generation, id, result) => {
                    if self.pending_dialog != Some(id) {
                        continue;
                    }
                    if generation == self.generation
                        && let DialogResult::ScreenshotRetry(image, corrected) = result
                    {
                        self.status = format!("Confirm PNG destination {}", corrected.display());
                        self.open_screenshot_dialog(id, image, corrected, true, ctx);
                        continue;
                    }
                    self.pending_dialog = None;
                    if generation != self.generation {
                        continue;
                    }
                    match result {
                        DialogResult::Open(Some(path)) => self.open(path, ctx),
                        DialogResult::OpenProject(Some(dir)) => {
                            self.open_project_dir(dir, None, ctx)
                        }
                        DialogResult::SaveProjectDir(options, Some(dir)) => {
                            self.begin_save_project(dir, options, ctx);
                        }
                        DialogResult::LocateProjectApk(dir, Some(apk)) => {
                            self.open_project_dir(dir, Some(apk), ctx);
                        }
                        DialogResult::Export(target, Some(directory)) => {
                            self.export_to_directory(target, directory, ctx);
                        }
                        DialogResult::PluginExport(request, path) => {
                            if let Some(path) = path {
                                self.start_plugin_export(*request, path, ctx);
                            } else {
                                self.plugin_results.export_status = Some(
                                    serde_json::json!({"status":"cancelled","message":"Export cancelled"}),
                                );
                            }
                        }
                        DialogResult::Plugin(Some(path)) => match Plugin::load(&path) {
                            Ok(plugin) => {
                                if let Err(error) = self.project_plugins.register(plugin) {
                                    self.error(format!("Plugin manifest: {error:#}"));
                                }
                            }
                            Err(error) => self.error(format!("Plugin manifest: {error:#}")),
                        },
                        DialogResult::Screenshot(Some(Ok(path))) => {
                            self.status = format!("Saved screenshot {}", path.display());
                        }
                        DialogResult::Screenshot(Some(Err(error))) => {
                            self.error(format!("Screenshot failed: {error}"));
                        }
                        DialogResult::Screenshot(None) => {
                            self.status = "Screenshot cancelled".into();
                        }
                        _ => {}
                    }
                }
                Event::PackageName(generation, package) if generation == self.generation => {
                    self.package_name = Some(package.clone());
                    ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!(
                        "{WINDOW_TITLE} ({package})"
                    )));
                }
                Event::AppIcon(generation, icon) if generation == self.generation => {
                    self.application_icon = Some(ctx.load_texture(
                        format!("application-icon-{generation}"),
                        egui::ColorImage::from_rgba_unmultiplied(
                            [icon.width() as usize, icon.height() as usize],
                            icon.as_raw(),
                        ),
                        egui::TextureOptions::LINEAR,
                    ));
                }
                Event::LoadLimit(generation, limit)
                    if generation == self.generation && self.loading_project =>
                {
                    self.load_retry = Some(limit);
                }
                Event::IndexingStage(generation, stage)
                    if generation == self.generation && self.loading_project =>
                {
                    self.loading_stage = stage;
                }
                Event::Archive(generation, archive) if generation == self.generation => {
                    self.archive = Some(archive);
                    self.loading_stage = "Reading classes and resources…";
                    self.rebuild_tree();
                }
                Event::Opened(generation, result) if generation == self.generation => {
                    self.busy = false;
                    self.loading_project = false;
                    self.loading_started = None;
                    match result {
                        Ok(snapshot) => {
                            let engine = snapshot.engine().clone();
                            engine.set_alternate_source_engine(self.alternate_fallback);
                            let project = snapshot.project().clone();
                            self.shared_project = Some(snapshot);
                            self.usage_index = engine.usage_index_handle();
                            self.status = format!(
                                "{} top-level classes · {} archive files",
                                project.classes.len(),
                                self.archive.as_ref().map_or(0, |a| a.entries.len())
                            );
                            if let Some(error) = engine.resource_error() {
                                self.diagnostics.push(error.to_owned());
                                self.status
                                    .push_str(" · resource names unavailable (see diagnostics)");
                            }
                            self.engine = Some(engine);
                            self.project = Some(project);
                            self.refresh_manifest_links();
                            self.rebuild_tree();
                            if let Some(loaded) = self.pending_project_restore.take() {
                                self.restore_saved_project(loaded, ctx);
                            }
                            self.start_background_indexing(ctx);
                        }
                        Err(error) => {
                            self.pending_project_restore = None;
                            self.error(error);
                        }
                    }
                }
                Event::Source(generation, name, position, engine, result)
                    if generation == self.generation =>
                {
                    self.busy = false;
                    self.engine = Some(engine);
                    self.source_cancel = None;
                    if let Some(target) = self.deferred_target.take() {
                        self.choose_target(target, ctx);
                        continue;
                    }
                    if self.discard_cancelled_history(&Target::Class(name.clone()), ctx) {
                        continue;
                    }
                    match result {
                        Ok(code)
                            if position.is_some()
                                && self.pending_history.as_ref().is_some_and(|pending| {
                                    pending.destination.source_hash.as_ref()
                                        != Some(&code.source_hash)
                                }) =>
                        {
                            self.pending_history = None;
                            self.error("Source changed after cache eviction; reopen the reference before navigating".into());
                        }
                        Ok(code) => match self.display_code(name, code, position) {
                            Ok(()) => {
                                if self.pending_history.is_some() {
                                    self.finish_history();
                                }
                                self.status =
                                    "Source ready · double-click a linked symbol to jump".into();
                            }
                            Err(error) => {
                                self.pending_history = None;
                                self.error(error);
                            }
                        },
                        Err(error) => {
                            self.pending_history = None;
                            self.error(format!("{error}. Reload if the engine stopped."));
                        }
                    }
                }
                Event::Navigated(generation, origin, engine, result)
                    if generation == self.generation =>
                {
                    if let Some(engine) = engine {
                        self.busy = false;
                        self.engine = Some(engine);
                        self.source_cancel = None;
                        if let Some(target) = self.deferred_target.take() {
                            self.choose_target(target, ctx);
                            continue;
                        }
                    }
                    match result {
                        Ok(target) => match self.display_code(
                            target.class,
                            target.code,
                            Some(target.position),
                        ) {
                            Ok(()) => {
                                if target.position == 0
                                    && let Some(tab) = self.tabs.get_mut(self.selected)
                                    && tab.text().is_some_and(|source| {
                                        rdx::alternate_source::contains_unverified(source)
                                    })
                                {
                                    tab.note = Some("Opened updated class at its start; an exact declaration position was unavailable.".into());
                                }
                                self.future.clear();
                                self.history.push(origin);
                                if self.history.len() > 100 {
                                    self.history.remove(0);
                                }
                                self.status =
                                    "Declaration ready · Back returns to the reference".into();
                            }
                            Err(error) => self.error(error),
                        },
                        Err(error) => self.error(error),
                    }
                }
                Event::Asset(generation, index, result) if generation == self.generation => {
                    self.asset_busy = false;
                    if self.discard_cancelled_history(&Target::File(index), ctx) {
                        continue;
                    }
                    let Some(name) = self.entry_name(index) else {
                        self.pending_history = None;
                        continue;
                    };
                    match result {
                        Ok(preview) => {
                            // Compiled Android XML is decoded natively when its index is ready.
                            if xml_preview_needs_resolution(&name, &preview)
                                && self.engine.as_ref().is_some_and(|engine| {
                                    !engine.resource_table().entries.is_empty()
                                })
                            {
                                self.decode_resource(index, ctx);
                                continue;
                            }
                            let (content, note) = match preview {
                                Preview::Text { text, syntax, note } => (
                                    Content::Text(Box::new(CodeDocument::new(text, &syntax))),
                                    note,
                                ),
                                Preview::Binary { text, note } => (
                                    Content::Text(Box::new(CodeDocument::new(text, "text"))),
                                    Some(note),
                                ),
                                Preview::Image {
                                    rgba,
                                    width,
                                    height,
                                } => {
                                    let image = egui::ColorImage::from_rgba_unmultiplied(
                                        [width as usize, height as usize],
                                        &rgba,
                                    );
                                    let texture = ctx.load_texture(
                                        format!("asset-{}-{index}", self.generation),
                                        image,
                                        egui::TextureOptions::LINEAR,
                                    );
                                    (
                                        Content::Image {
                                            texture,
                                            width,
                                            height,
                                        },
                                        None,
                                    )
                                }
                            };
                            self.status = if self.busy {
                                "Asset ready · native indexing is still processing".into()
                            } else {
                                "Asset ready".into()
                            };
                            if let Err(error) = self.push_tab(Tab {
                                manifest_view: None,
                                pinned: false,
                                bookmarked: false,
                                loading_navigation: false,
                                source_hash: None,
                                target: Target::File(index),
                                name,
                                content,
                                note,
                            }) {
                                self.pending_history = None;
                                self.error(error);
                            }
                        }
                        Err(error) => {
                            self.pending_history = None;
                            self.error(format!("{name}: {error}"));
                        }
                    }
                }
                Event::ResourceRefresh(generation, index, engine, result)
                    if generation == self.generation =>
                {
                    self.busy = false;
                    self.engine = Some(engine);
                    if let Some(tab) = self
                        .tabs
                        .iter_mut()
                        .find(|t| t.target == Target::File(index))
                    {
                        match result {
                            Ok(code) => {
                                let mut document = CodeDocument::new(code.source, "xml");
                                document.set_links(code.links);
                                tab.content = Content::Text(Box::new(document));
                                tab.note = Some("Android XML decoded natively".into());
                            }
                            Err(error) => {
                                tab.note = Some(format!("Android XML decode failed. {error}"));
                            }
                        }
                    }
                    self.refresh_manifest_links();
                }
                Event::Resource(generation, index, engine, result)
                    if generation == self.generation =>
                {
                    self.busy = false;
                    self.engine = Some(engine);
                    if self.discard_cancelled_history(&Target::File(index), ctx) {
                        continue;
                    }
                    match result {
                        Ok(code) => {
                            let Some(name) = self.entry_name(index) else {
                                self.pending_history = None;
                                continue;
                            };
                            let mut document = CodeDocument::new(code.source, "xml");
                            let mut links = code.links;
                            if is_manifest_path(&name) {
                                links.extend(crate::manifest_links::links(
                                    document.text(),
                                    &self
                                        .project
                                        .as_ref()
                                        .map(|p| p.classes.clone())
                                        .unwrap_or_default(),
                                ));
                            }
                            document.set_links(links);
                            if let Err(error) = self.push_tab(Tab {
                                manifest_view: None,
                                pinned: false,
                                bookmarked: false,
                                loading_navigation: false,
                                source_hash: None,
                                target: Target::File(index),
                                name,
                                content: Content::Text(Box::new(document)),
                                note: Some("Android XML decoded natively".into()),
                            }) {
                                self.pending_history = None;
                                self.error(error);
                                continue;
                            }
                            self.status = "Android XML ready".into();
                        }
                        Err(error) => {
                            self.error(error);
                            // Preserve a useful raw preview when a resource cannot be decoded.
                            if let Some(archive) = self.archive.clone() {
                                let tx = self.tx.clone();
                                let ctx = ctx.clone();
                                self.asset_busy = true;
                                thread::spawn(move || {
                                    let result = archive
                                        .preview(index)
                                        .map(|p| match p {
                                            Preview::Binary { text, note } => Preview::Text {
                                                text,
                                                syntax: "text".into(),
                                                note: Some(format!(
                                                    "Android XML decode failed. {note}"
                                                )),
                                            },
                                            Preview::Text { text, syntax, .. } => Preview::Text {
                                                text, syntax,
                                                note: Some("Android XML decode failed. Showing archive preview.".into()),
                                            },
                                            p => p,
                                        })
                                        .map_err(|e| format!("{e:#}"));
                                    let _ = tx.send(Event::Asset(generation, index, result));
                                    ctx.request_repaint();
                                });
                            }
                        }
                    }
                }
                Event::ManifestSummary(generation, index, engine, result)
                    if generation == self.generation =>
                {
                    self.busy = false;
                    self.engine = Some(engine);
                    match result {
                        Ok(summary) => {
                            let tab = Tab {
                                manifest_view: None,
                                pinned: false,
                                bookmarked: false,
                                loading_navigation: false,
                                source_hash: None,
                                target: Target::ManifestSummary(index),
                                name: "Manifest summary".into(),
                                content: Content::Summary(Box::new(SummaryDocument::new(summary))),
                                note: None,
                            };
                            if let Err(error) = self.push_tab(tab) {
                                self.error(error);
                            } else {
                                self.status = "Manifest summary ready".into();
                            }
                        }
                        Err(error) => self.error(format!("Manifest summary failed: {error}")),
                    }
                }
                Event::Exported(generation, engine, result) if generation == self.generation => {
                    self.export_busy = false;
                    if let Some(engine) = engine {
                        self.engine = Some(engine);
                        self.busy = false;
                    }
                    match result {
                        Ok(path) => self.status = format!("Exported {}", path.display()),
                        Err(error) => self.error(format!("Export failed: {error}")),
                    }
                }
                Event::CallGraph(generation, id, engine, result)
                    if generation == self.generation =>
                {
                    if let Some(engine) = engine {
                        self.engine = Some(engine);
                        self.busy = false;
                    }
                    if id != self.call_graph_id {
                        continue;
                    }
                    self.call_graph.cancel = None;
                    match result {
                        Ok((graph, exposure)) => {
                            let inferred = graph.edges.iter().filter(|e| e.inferred_only()).count();
                            self.call_graph.status = format!(
                                "{} methods · {} edges{} · click a method to open it{}",
                                graph.nodes.len(),
                                graph.edges.len(),
                                if inferred > 0 {
                                    format!(
                                        " ({inferred} dashed, inferred from callback allocation)"
                                    )
                                } else {
                                    String::new()
                                },
                                if exposure.is_none() {
                                    " · manifest unavailable, exported state unknown"
                                } else {
                                    ""
                                }
                            );
                            self.call_graph.set_graph(Some(graph), exposure);
                        }
                        Err(error) => self.call_graph.status = error,
                    }
                }
                Event::UsagesUpdate(generation, id, update)
                    if generation == self.generation && id == self.usages_id =>
                {
                    match update {
                        UsageUpdate::Target(label) => self.usages.label = label,
                        UsageUpdate::Batch(hits) => self.usages.append(hits),
                        UsageUpdate::Progress(status) => self.usages.status = status,
                    }
                }
                Event::UsagesDone(generation, id, _engine, summary)
                    if generation == self.generation && id == self.usages_id =>
                {
                    self.usages_cancel = None;
                    self.usages.finish(summary.status, summary.errors);
                    self.status = self.usages.status.clone();
                }
                Event::ProjectSaved(generation, result) if generation == self.generation => {
                    self.project_save_task = None;
                    match result {
                        Ok(summary) => {
                            self.project_dir = Some(summary.dir.clone());
                            self.project_version_notice = None;
                            let mut detail = format!(
                                "Saved project {} ({} cached classes",
                                summary.dir.display(),
                                summary.snapshot.payloads
                            );
                            if summary.pre_decompiled > 0 {
                                detail.push_str(&format!(
                                    ", {} newly decompiled",
                                    summary.pre_decompiled
                                ));
                            }
                            if summary.pre_decompile_errors > 0 {
                                detail.push_str(&format!(
                                    ", {} errors",
                                    summary.pre_decompile_errors
                                ));
                            }
                            if summary.copied_apk {
                                detail.push_str(", APK embedded");
                            }
                            detail.push(')');
                            self.status = detail;
                        }
                        Err(error) if error.contains("CANCELLED") => {
                            self.status = "Project save cancelled".into();
                        }
                        Err(error) => {
                            self.error(format!("Project save failed: {error}"));
                        }
                    }
                }
                Event::SearchUpdate(generation, id, update)
                    if generation == self.generation && id == self.search_id =>
                {
                    self.search.update(update);
                }
                Event::SearchMetadata(generation, name, hash, engine, result)
                    if generation == self.generation =>
                {
                    if let Some(engine) = engine {
                        self.busy = false;
                        self.engine = Some(engine);
                    }
                    if let Some(tab) = self.tabs.iter_mut().find(|tab| {
                        tab.target == Target::Class(name.clone())
                            && tab.source_hash.as_ref() == Some(&hash)
                    }) {
                        match result {
                            Ok(code) => {
                                if let Err(error) = tab.attach_search_metadata(&hash, code) {
                                    tab.note = Some(error);
                                }
                            }
                            Err(error) => {
                                tab.note = Some(format!("Navigation unavailable: {error}"))
                            }
                        }
                    }
                }
                Event::SearchDone(generation, id, engine, summary)
                    if generation == self.generation && id == self.search_id =>
                {
                    self.busy = false;
                    self.engine = Some(engine);
                    self.search_cancel = None;
                    match summary {
                        Ok(mut summary) => {
                            let resume = summary.resume.take();
                            self.search.finish(summary);
                            // The window drops a stop whose query changed meanwhile.
                            self.search_continuation = resume
                                .filter(|_| self.search.limited())
                                .map(|resume| SearchContinuation {
                                    query: self.search_query.clone(),
                                    resume,
                                });
                        }
                        Err(error) => self.search.error(error),
                    }
                    self.status = self.search.status.clone();
                    ctx.request_repaint_of(SearchWindow::viewport_id());
                }
                Event::InteractiveReady(generation, engine) if generation == self.generation => {
                    self.busy = false;
                    self.engine = Some(engine);
                }
                Event::BrowseHitSource(generation, serial, hit, result)
                    if generation == self.generation =>
                {
                    if serial != self.navigation_serial {
                        continue;
                    }
                    match result {
                        Ok((code, mapped)) => {
                            let name = hit.origin.name.clone();
                            let range = mapped.clone().unwrap_or(0..0);
                            if let Err(error) = self.display_code(name, code, None) {
                                self.error(error);
                                continue;
                            }
                            if let Some(tab) = self.tabs.get_mut(self.selected) {
                                let mut original_dex = false;
                                if let Content::Text(document) = &mut tab.content {
                                    if range.start < range.end {
                                        match document.jump_to_search_range(range.start, range.end)
                                        {
                                            Ok(original) => original_dex = original,
                                            Err(error) => {
                                                self.error(error);
                                                continue;
                                            }
                                        }
                                    } else if let Err(error) = document.jump_to(0) {
                                        self.error(error);
                                        continue;
                                    }
                                }
                                tab.note = if mapped.is_none() {
                                    Some("Source updated automatically. The native search range could not be mapped exactly; opened at class start.".into())
                                } else if original_dex {
                                    Some("Match is in original DEX; expand to inspect.".into())
                                } else {
                                    None
                                };
                            }
                            self.future.clear();
                            self.status = format!("Search match · {}", hit.origin.name);
                        }
                        Err(error) => self.error(error),
                    }
                }
                Event::HitSource(generation, serial, hit, result)
                    if generation == self.generation =>
                {
                    // The user moved on while the source was loading: the view
                    // they chose since keeps focus and the late result is dropped.
                    // A status still announcing this open would otherwise stick.
                    if serial != self.navigation_serial {
                        if self.status.starts_with("Opening result")
                            && self.status.ends_with(&hit.origin.name)
                        {
                            self.status.clear();
                        }
                        continue;
                    }
                    match result {
                        Ok(document) => self.open_hit_document(hit, document),
                        Err(error) => self.error(error),
                    }
                }
                Event::Plugin(generation, result) => {
                    self.plugin_busy = false;
                    if generation != self.generation {
                        continue;
                    }
                    match result {
                        Ok((context, output)) => {
                            self.plugin_output = output;
                            self.plugin_output_context = Some(context);
                        }
                        Err(error) => {
                            self.plugin_output_context = None;
                            self.plugin_output = error.clone();
                            self.error(error);
                        }
                    }
                }
                _ => {}
            }
        }
        // Upgrade previews opened while the DEX/resource index was still loading.
        // Keep tab selection and history intact, and never retry failed decodes each frame.
        if !self.busy
            && !self.asset_busy
            && self
                .engine
                .as_ref()
                .is_some_and(|engine| !engine.resource_table().entries.is_empty())
            && let Some(index) = self.tabs.iter().find_map(|tab| {
                if is_android_xml(&tab.name)
                    && !tab.note.as_deref().is_some_and(|note| {
                        note.starts_with("Android XML decoded natively")
                            || note.starts_with("Android XML decode failed.")
                    })
                    && let Target::File(index) = tab.target
                {
                    return Some(index);
                }
                None
            })
        {
            self.decode_resource_mode(index, ctx, true);
        }
    }
    fn load_limit_prompt(&mut self, ctx: &egui::Context) {
        let Some(failure) = self.load_retry.clone() else {
            return;
        };
        let Some(path) = self.path.clone() else {
            self.load_retry = None;
            return;
        };
        let higher = rdx::load_limits::LoadLimits::Large;
        let can_retry = failure.required_at_least <= higher.allowance(failure.resource);
        let mut visible = true;
        let mut retry = false;
        let mut cancel = false;
        egui::Window::new("Large APK loading")
            .id(egui::Id::new("large_apk_retry"))
            .anchor(egui::Align2::CENTER_CENTER,egui::Vec2::ZERO)
            .collapsible(false).resizable(false).default_width(510.0).open(&mut visible)
            .show(ctx,|ui| {
                ui.heading("This file exceeds the standard loading limits");
                ui.label(path.file_name().unwrap_or_default().to_string_lossy());
                ui.label(match failure.resource {
                    rdx::load_limits::LoadResource::Classes => format!("At least {} classes were encountered. The standard limit is {}.",failure.required_at_least,failure.limit),
                    _ => format!("This loading stage needs at least {} MiB. Its standard allowance is {} MiB.",failure.required_at_least.div_ceil(1024*1024),failure.limit/(1024*1024)),
                });
                ui.separator();
                if can_retry {
                    ui.label("Retry with the large-APK profile:");
                    ui.label("• 2 GiB retained parsed-DEX budget
• 600,000 classes
• 512 MiB combined DEX input
• 128 MiB per resource table
• 512 MiB decoded resource index");
                    ui.label("Total application RAM can be higher than the parsing budget. These limits apply to this project for this session.");
                } else {
                    ui.label("This input also exceeds the available large-APK profile. Loading remains stopped; diagnostics show the limit reached.");
                }
                ui.horizontal(|ui| {
                    retry=ui.add_enabled(can_retry,egui::Button::new("Retry with higher limits")).clicked();
                    cancel=ui.button("Cancel").clicked();
                });
            });
        if retry {
            self.open_with_limits(path, ctx, higher);
        } else if cancel || !visible {
            self.load_retry = None;
        }
    }

    fn indexing_banner(&self, ctx: &egui::Context) {
        // Independent of navigation/status text and toolbar auto-hide.
        if !self.loading_project {
            return;
        }
        let name = self
            .path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Project".into());
        let seconds = self
            .loading_started
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        egui::TopBottomPanel::top("project_indexing_banner")
            .frame(egui::Frame::default().fill(ctx.style().visuals.selection.bg_fill).inner_margin(10.0))
            .show(ctx,|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spinner();
                    ui.strong(format!("Indexing project · {name}"));
                    ui.label(format!("{seconds}s elapsed"));
                });
                ui.label(self.loading_stage);
                if self.loading_limits==rdx::load_limits::LoadLimits::Large {ui.weak("Large-APK limits enabled for this project");}
                ui.label(if self.archive.is_some() {
                    "You can browse archive files now. Class navigation, code search and analysis become available when indexing finishes."
                } else {
                    "Preparing project contents. Class navigation, code search and analysis become available when indexing finishes."
                });
            });
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }

    fn project_banners_and_modals(&mut self, ctx: &egui::Context) {
        if let Some(task) = &self.project_save_task {
            let done = task.progress.0.load(Ordering::Relaxed);
            let total = task.progress.1.load(Ordering::Relaxed);
            let pre_decompile = task.pre_decompile_all;
            let mut cancel_clicked = false;
            egui::TopBottomPanel::top("project_save_banner")
                .frame(
                    egui::Frame::default()
                        .fill(ctx.style().visuals.selection.bg_fill)
                        .inner_margin(8.0),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        if pre_decompile && total > 0 {
                            let pct = (done as f32 / total as f32).clamp(0.0, 1.0);
                            ui.strong(format!(
                                "Saving RDX project · pre-decompiling {done} / {total} classes ({:.0}%)",
                                pct * 100.0
                            ));
                            ui.add(
                                egui::ProgressBar::new(pct)
                                    .desired_width(180.0),
                            );
                        } else {
                            ui.strong("Saving RDX project snapshot…");
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_clicked = true;
                        }
                    });
                });
            if cancel_clicked && let Some(task) = &self.project_save_task {
                task.cancel.store(true, Ordering::Relaxed);
                self.status = "Cancelling project save…".into();
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }

        if let Some(notice) = self.project_version_notice.clone() {
            let mut refresh = false;
            let mut dismiss = false;
            egui::TopBottomPanel::top("project_version_notice_banner")
                .frame(
                    egui::Frame::default()
                        .fill(ctx.style().visuals.extreme_bg_color)
                        .inner_margin(8.0),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(ui.visuals().warn_fg_color, notice);
                        if ui.button("Refresh Cache").clicked() {
                            refresh = true;
                        }
                        if ui.button("Dismiss").clicked() {
                            dismiss = true;
                        }
                    });
                });
            if refresh {
                self.refresh_project_cache(ctx);
            } else if dismiss {
                self.project_version_notice = None;
            }
        }

        if let Some(mut modal) = self.save_project_modal.take() {
            let mut keep_open = true;
            let mut confirm = false;
            let (cached, total) = self.shared_project.as_ref().map_or((0, 0), |snap| {
                let (_, payloads, _, _) = snap.engine().search_index().stats();
                (payloads, snap.project().classes.len())
            });
            let existing_dir = if modal.save_as {
                None
            } else {
                self.project_dir.clone()
            };
            egui::Window::new(if modal.save_as {
                "Save Project As…"
            } else {
                "Save Project"
            })
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(420.0);
                ui.label(format!(
                    "Currently cached: {cached} of {total} classes (plus open tabs and plugin results)."
                ));
                ui.add_space(6.0);
                ui.checkbox(
                    &mut modal.pre_decompile_all,
                    "Pre-decompile all classes before saving",
                );
                ui.weak("Decompiles remaining classes in parallel so reopening and searching are instant. Leave unchecked for an immediate save of already-cached classes.");
                ui.add_space(6.0);
                ui.checkbox(
                    &mut modal.copy_apk,
                    "Copy APK into .rdxproj folder (standalone)",
                );
                ui.weak("Embeds a copy of the APK inside the project folder so it can be moved or shared without breaking references.");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let action_label = if existing_dir.is_some() {
                        "Save Project"
                    } else {
                        "Choose Location & Save…"
                    };
                    if ui.button(action_label).clicked() {
                        confirm = true;
                        keep_open = false;
                    }
                    if ui.button("Cancel").clicked() {
                        keep_open = false;
                    }
                });
            });
            if confirm {
                let options = SaveProjectOptions {
                    copy_apk: modal.copy_apk,
                    pre_decompile_all: modal.pre_decompile_all,
                };
                if let Some(dir) = existing_dir {
                    self.begin_save_project(dir, options, ctx);
                } else {
                    self.pick_save_project_dir(options, ctx);
                }
            } else if keep_open {
                self.save_project_modal = Some(modal);
            }
        }

        if let Some((dir, message)) = self.missing_project_apk.clone() {
            let mut locate = false;
            let mut dismiss = false;
            egui::Window::new("Locate Project APK")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(420.0);
                    ui.label(message.trim_start_matches("APK_MISSING:").trim());
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Locate APK…").clicked() {
                            locate = true;
                        }
                        if ui.button("Cancel").clicked() {
                            dismiss = true;
                        }
                    });
                });
            if locate {
                if let Some(id) = self.begin_dialog() {
                    let future = rfd::AsyncFileDialog::new()
                        .set_title("Locate APK/DEX for saved RDX project")
                        .add_filter(
                            "Android packages and bytecode",
                            &["apk", "xapk", "apks", "dex"],
                        )
                        .pick_file();
                    let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
                    thread::spawn(move || {
                        let path = pollster::block_on(future).map(|h| h.path().to_owned());
                        let _ = tx.send(Event::Dialog(
                            generation,
                            id,
                            DialogResult::LocateProjectApk(dir, path),
                        ));
                        ctx.request_repaint();
                    });
                }
            } else if dismiss {
                self.missing_project_apk = None;
            }
        }
    }

    fn open_plugins(&mut self, ctx: &egui::Context) {
        self.show_plugins = true;
        self.bundled_plugins.refresh_requested = true;
        let id = crate::plugin_window::manager_id();
        ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Focus);
    }

    fn choose_plugin_export(
        &mut self,
        plan: rdx::plugin_analysis::ExportPlan,
        ctx: &egui::Context,
    ) {
        if self
            .plugin_export
            .as_ref()
            .is_some_and(|task| task.status.lock().unwrap()["status"] == "running")
        {
            return;
        }
        let Some(id) = self.begin_dialog() else {
            return;
        };
        self.plugin_export = None;
        self.plugin_results.export_status = Some(
            serde_json::json!({"status":"choosing_path","message":"Choose an export destination"}),
        );
        let stem: String = plan
            .name
            .chars()
            .take(80)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let future = rfd::AsyncFileDialog::new()
            .set_title("Export plugin results")
            .add_filter("JSON results", &["json"])
            .set_file_name(format!(
                "{}-results.json",
                if stem.is_empty() { "plugin" } else { &stem }
            ))
            .save_file();
        let request = Box::new(PluginExportRequest {
            plan,
            snapshot: self.shared_project.clone(),
        });
        let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
        thread::spawn(move || {
            let path = pollster::block_on(future).map(|file| file.path().to_owned());
            let _ = tx.send(Event::Dialog(
                generation,
                id,
                DialogResult::PluginExport(request, path),
            ));
            ctx.request_repaint_of(egui::ViewportId::ROOT);
            ctx.request_repaint_of(crate::plugin_window::results_id());
        });
    }

    fn start_plugin_export(
        &mut self,
        request: PluginExportRequest,
        path: PathBuf,
        ctx: &egui::Context,
    ) {
        let cancel = Arc::new(AtomicBool::new(false));
        let status = Arc::new(Mutex::new(
            serde_json::json!({"status":"running","loads_query_pages":request.plan.loads_query_pages(),"plugin_name":request.plan.name,"message":"Exporting results…","path":path.display().to_string(),"pages":0,"items":0}),
        ));
        self.plugin_export = Some(PluginExportTask {
            cancel: cancel.clone(),
            status: status.clone(),
            reported: false,
        });
        let (controller, ctx) = (self.project_plugins.clone(), ctx.clone());
        thread::spawn(move || {
            let PluginExportRequest { plan, snapshot } = request;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                controller.export_json(plan, snapshot.as_ref(), &path, &cancel, |progress| {
                    let mut state = status.lock().unwrap();
                    state["pages"] = serde_json::json!(progress.pages);
                    state["items"] = serde_json::json!(progress.items);
                    state["message"] = serde_json::json!(format!(
                        "Exporting: {} results · {} pages",
                        progress.items, progress.pages
                    ));
                    ctx.request_repaint_of(egui::ViewportId::ROOT);
                })
            }))
            .unwrap_or_else(|_| Err(anyhow::anyhow!("Plugin result export failed unexpectedly")));
            let mut state = status.lock().unwrap();
            match outcome {
                Ok(summary) => {
                    state["status"] = serde_json::json!("complete");
                    state["bytes"] = serde_json::json!(summary.bytes);
                    state["message"] = serde_json::json!(format!(
                        "Exported {} results · {} pages to {}",
                        summary.items,
                        summary.pages,
                        path.display()
                    ));
                }
                Err(error) => {
                    state["status"] = serde_json::json!(if cancel.load(Ordering::Relaxed) {
                        "cancelled"
                    } else {
                        "failed"
                    });
                    state["message"] = serde_json::json!(format!(
                        "Export {} for {}: {error:#}",
                        if cancel.load(Ordering::Relaxed) {
                            "cancelled"
                        } else {
                            "failed"
                        },
                        path.display()
                    ));
                }
            }
            drop(state);
            ctx.request_repaint_of(egui::ViewportId::ROOT);
            ctx.request_repaint_of(crate::plugin_window::results_id());
            ctx.request_repaint_of(crate::plugin_window::manager_id());
        });
    }

    fn refresh_bundled_plugins(&mut self) {
        self.bundled_plugins.refresh_requested = false;
        self.project_plugins.refresh();
    }

    fn run_selected_plugin(
        &mut self,
        plugin: Arc<Plugin>,
        arguments: serde_json::Value,
        ctx: &egui::Context,
    ) {
        if plugin.protocol == 2 {
            if let Some(snapshot) = &self.shared_project {
                match self
                    .project_plugins
                    .start(snapshot.clone(), &plugin.id, arguments)
                {
                    Ok(job) => {
                        self.plugin_analysis_id = job["analysis_id"].as_str().map(str::to_owned);
                        self.plugin_page = 0;
                        self.plugin_results.open();
                        ctx.send_viewport_cmd_to(
                            crate::plugin_window::results_id(),
                            egui::ViewportCommand::Focus,
                        );
                    }
                    Err(error) => {
                        self.plugin_output = format!("{error:#}");
                        self.plugin_output_context = None;
                    }
                }
            }
        } else if let Some(tab) = self
            .tabs
            .get(self.selected)
            .filter(|tab| matches!(tab.target, Target::Class(_)))
            && let Some(source) = tab.text()
        {
            let (name, source, tx, generation, ctx) = (
                tab.name.clone(),
                source.to_owned(),
                self.tx.clone(),
                self.generation,
                ctx.clone(),
            );
            self.plugin_busy = true;
            let apk_sha256 = self
                .shared_project
                .as_ref()
                .map(|p| p.apk_sha256().to_owned());
            thread::spawn(move || {
                let context = serde_json::json!({"plugin_id":plugin.id,"plugin_name":plugin.name,"plugin_protocol":plugin.protocol,"capability":plugin.capability,"class_id":name,"arguments":arguments,"source_hash":rdx::engine::source_identity(&source),"apk_sha256":apk_sha256,"result_scope":"retained_analysis_result"});
                let result = plugin
                    .analyze_with_arguments(&name, &source, &arguments)
                    .and_then(|v| Ok((context, serde_json::to_string_pretty(&v)?)))
                    .map_err(|e| format!("Plugin failed: {e:#}"));
                let _ = tx.send(Event::Plugin(generation, result));
                ctx.request_repaint_of(egui::ViewportId::ROOT);
                ctx.request_repaint_of(crate::plugin_window::manager_id());
            });
        }
    }

    fn plugins_window(&mut self, ctx: &egui::Context) {
        if let Some(task) = &mut self.plugin_export {
            let status = task.status.lock().unwrap().clone();
            self.plugin_results.export_status = Some(status.clone());
            if status["status"] == "running" {
                ctx.request_repaint_after_for(
                    std::time::Duration::from_millis(200),
                    egui::ViewportId::ROOT,
                );
                ctx.request_repaint_after_for(
                    std::time::Duration::from_millis(200),
                    crate::plugin_window::results_id(),
                );
            } else if !task.reported {
                task.reported = true;
                self.status = status["message"]
                    .as_str()
                    .unwrap_or("Result export finished")
                    .into();
            }
        }
        if self.show_plugins {
            if self.bundled_plugins.refresh_requested {
                self.refresh_bundled_plugins();
            }
            ctx.show_viewport_immediate(
                crate::plugin_window::manager_id(),
                egui::ViewportBuilder::default()
                    .with_title("RDX — Plugins")
                    .with_inner_size([720.0, 440.0])
                    .with_min_inner_size([500.0, 300.0]),
                |ctx, _| self.plugin_manager_contents(ctx),
            );
        }
        if self.plugin_results.visible {
            let page = if let (Some(id), Some(snapshot)) =
                (&self.plugin_analysis_id, &self.shared_project)
            {
                self.project_plugins
                    .get(id, snapshot.apk_sha256(), self.plugin_page, 25, false)
                    .unwrap_or_else(|e| serde_json::json!({"error":format!("{e:#}")}))
            } else {
                serde_json::json!({})
            };
            let actions = self.plugin_results.show(ctx, &page);
            if actions.cancel_export
                && let Some(task) = &self.plugin_export
            {
                task.cancel.store(true, Ordering::Relaxed);
            }
            if let Some(scope) = actions.export
                && let (Some(id), Some(snapshot)) = (&self.plugin_analysis_id, &self.shared_project)
            {
                match self
                    .project_plugins
                    .prepare_export(id, snapshot.apk_sha256(), scope)
                {
                    Ok(plan) => self.choose_plugin_export(plan, ctx),
                    Err(error) => {
                        self.plugin_export = None;
                        self.plugin_results.export_status = Some(
                            serde_json::json!({"status":"failed","message":format!("Cannot export results: {error:#}")}),
                        )
                    }
                }
            }
            if actions.next_query || actions.previous_query {
                self.navigate_plugin_query(&page, actions.previous_query, ctx);
            }
            if actions.cancel
                && let (Some(id), Some(snapshot)) = (&self.plugin_analysis_id, &self.shared_project)
            {
                let _ = self
                    .project_plugins
                    .get(id, snapshot.apk_sha256(), 0, 25, true);
            }
            if actions.previous {
                self.plugin_page = self.plugin_results.previous_offsets.pop().unwrap_or(0);
            }
            if let Some(next) = actions.next {
                self.plugin_results.previous_offsets.push(self.plugin_page);
                self.plugin_page = next;
            }
            if let Some(method) = actions.method {
                self.navigate_analysis_owner(method, true, ctx);
            }
            if let Some(class) = actions.class {
                self.navigate_analysis_owner(class, false, ctx);
            }
        }
    }

    fn navigate_plugin_query(
        &mut self,
        page: &serde_json::Value,
        previous: bool,
        ctx: &egui::Context,
    ) {
        let Some(snapshot) = self.shared_project.clone() else {
            return;
        };
        let Some(plugin_id) = page["plugin_id"].as_str() else {
            return;
        };
        let restore = if previous {
            self.plugin_results.query_history.last().cloned()
        } else {
            None
        };
        let arguments = if let Some(position) = &restore {
            let mut args = page["arguments"].clone();
            args["offset"] = serde_json::json!(position.query_offset);
            args
        } else if previous {
            return;
        } else {
            page["next_query_arguments"].clone()
        };
        match self.project_plugins.start(snapshot, plugin_id, arguments) {
            Ok(job) => {
                self.plugin_analysis_id = job["analysis_id"].as_str().map(str::to_owned);
                if let Some(position) = restore {
                    self.plugin_results.query_history.pop();
                    self.plugin_page = position.view_offset;
                    self.plugin_results.previous_offsets = position.previous_offsets;
                } else {
                    self.plugin_results
                        .query_history
                        .push(crate::plugin_window::QueryPosition {
                            query_offset: page["query_page"]["offset"].as_u64().unwrap_or(0)
                                as usize,
                            view_offset: self.plugin_page,
                            previous_offsets: std::mem::take(
                                &mut self.plugin_results.previous_offsets,
                            ),
                        });
                    self.plugin_page = 0;
                }
                self.plugin_results.paging_error = None;
                ctx.request_repaint_of(crate::plugin_window::results_id());
            }
            Err(error) => {
                self.plugin_results.paging_error = Some(format!("Cannot load page: {error:#}"))
            }
        }
    }
    fn plugin_manager_contents(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) {
            self.show_plugins = false;
            return;
        }
        let plugins = self.project_plugins.plugins();
        let available = self.project_plugins.list();
        self.bundled_plugins.directory = available["discovery"]["directory"]
            .as_str()
            .map(PathBuf::from);
        self.bundled_plugins.messages = available["discovery"]["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        let mut run_request = None;
        let mut export_source_result = false;
        let mut cancel_source_export = false;
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Plugins");
            ui.label("Expand a plugin to see its description, options and examples, then run its analysis.");
            ui.weak("Running a plugin executes local code with your user permissions.");
            ui.horizontal(|ui| {
            if ui.button("Refresh").on_hover_text("Rescan the plugin folder. This does not run plugins.").clicked() {
                self.refresh_bundled_plugins();
            }
            if ui.button("Add plugin…").on_hover_text("Choose a plugin manifest from another folder.").clicked()
                && let Some(id) = self.begin_dialog()
            {
                let future = rfd::AsyncFileDialog::new()
                    .add_filter("Plugin manifest", &["json"])
                    .pick_file();
                let (tx, generation, ctx) = (self.tx.clone(), self.generation, ctx.clone());
                thread::spawn(move || {
                    let path = pollster::block_on(future).map(|h| h.path().to_owned());
                    let _ = tx.send(Event::Dialog(generation, id, DialogResult::Plugin(path)));
                    ctx.request_repaint_of(egui::ViewportId::ROOT);
                    ctx.request_repaint_of(crate::plugin_window::manager_id());
                });
            }
            });
            if let Some(directory) = &self.bundled_plugins.directory {
                ui.collapsing("Plugin folder", |ui| {
                    ui.monospace(directory.display().to_string());
                });
            }
            if !self.bundled_plugins.messages.is_empty() {
                ui.collapsing(format!("Plugin discovery messages ({})", self.bundled_plugins.messages.len()), |ui| {
                    for message in &self.bundled_plugins.messages { ui.label(message); }
                });
            }
            ui.add_space(8.0);
            ui.separator();
            let running = available["export_running"]==true || available["analyses"]
                .as_array()
                .is_some_and(|jobs| jobs.iter().any(|j| j["status"] == "running"));
            if running {
                ctx.request_repaint_after(std::time::Duration::from_millis(200));
                ctx.request_repaint_after_for(
                    std::time::Duration::from_millis(200),
                    egui::ViewportId::ROOT,
                );
            }
            egui::ScrollArea::vertical()
                .id_salt("plugin_manager_entries")
                .show(ui, |ui| {
                    let active_class = self
                        .tabs
                        .get(self.selected)
                        .filter(|t| matches!(t.target, Target::Class(_)));
                    for plugin in &plugins {
                        egui::CollapsingHeader::new(&plugin.name)
                            .id_salt(("plugin_entry", &plugin.id)).default_open(false)
                            .show(ui, |ui| {
                                if !plugin.description.is_empty() { ui.label(&plugin.description); }
                                ui.weak(if plugin.protocol==2 {"Analyzes the loaded project"} else {"Analyzes the active class"});
                                let text=self.plugin_arguments.entry(plugin.id.clone()).or_insert_with(||"{}".into());
                                if plugin.has_options() {
                                    let required=plugin.input_schema.is_some() && plugin.validate_arguments(&serde_json::json!({})).is_err();
                                    ui.strong(if required {"Required options (JSON)"} else if plugin.input_schema.is_some() {"Options (JSON; {} uses defaults)"} else {"Plugin options (JSON)"});
                                    ui.add(egui::TextEdit::multiline(text).code_editor().desired_rows(4).desired_width(f32::INFINITY).char_limit(16384));
                                    for example in &plugin.examples {
                                        ui.collapsing(format!("Example: {}", example.label), |ui| {
                                            let json=serde_json::to_string_pretty(&example.arguments).unwrap_or_default();
                                            ui.monospace(&json);
                                            ui.horizontal(|ui| {
                                                if ui.button("Use example").clicked() { *text=json.clone(); }
                                                if ui.button("Copy example").clicked() { ui.ctx().copy_text(json); }
                                            });
                                        });
                                    }
                                }
                                let parsed=serde_json::from_str::<serde_json::Value>(if text.trim().is_empty(){"{}"}else{text})
                                    .map_err(|e|format!("Invalid JSON: {e}"))
                                    .and_then(|args| plugin.validate_arguments(&args).map(|()|args).map_err(|e|e.to_string()));
                                let ready=if plugin.protocol==2 {self.shared_project.is_some() && !running} else {!self.plugin_busy && active_class.is_some_and(|t|t.text().is_some())};
                                if let Err(error)=&parsed {ui.label(error);}
                                if !ready {
                                    ui.weak(if plugin.protocol==2 {
                                        if running {"Wait for the current analysis, or cancel it in its results window."} else {"Load an APK or DEX project to run this analysis."}
                                    } else if self.plugin_busy {"Wait for the current class analysis."} else {"Open a class source tab to run this analysis."});
                                }
                                if ui.add_enabled(ready && parsed.is_ok(),egui::Button::new("Run analysis")).clicked() {
                                    run_request=Some((plugin.clone(),parsed.unwrap()));
                                }
                            });
                    }
                    if plugins.is_empty() {ui.label("No plugins found. Refresh the plugin folder or use Add plugin…");}
                    if let Some(jobs) = available["analyses"].as_array()
                        && !jobs.is_empty()
                    {
                        ui.separator();
                        ui.strong("Recent analyses");
                        for (index, job) in jobs.iter().enumerate() {
                            let id = job["analysis_id"].as_str().unwrap_or("");
                            let name = plugins
                                .iter()
                                .find(|p| Some(p.id.as_str()) == job["plugin_id"].as_str())
                                .map(|p| p.name.as_str())
                                .unwrap_or("Analysis");
                            let state = match job["status"].as_str() {
                                Some("complete") => "Ready",
                                Some("running") => "Running",
                                Some("cancelled") => "Cancelled",
                                _ => "Failed",
                            };
                            ui.horizontal_wrapped(|ui| {
                                ui.label(format!("Run {} · {} · {}", index + 1, name, state));
                                if ui.button("View results").clicked() {
                                    if self.plugin_analysis_id.as_deref() != Some(id) {
                                        self.plugin_page = 0;
                                        self.plugin_results.open();
                                    }
                                    self.plugin_analysis_id = Some(id.into());
                                    self.plugin_results.visible = true;
                                    ctx.send_viewport_cmd_to(
                                        crate::plugin_window::results_id(),
                                        egui::ViewportCommand::Focus,
                                    );
                                }
                            });
                        }
                    }
                    if self.plugin_busy {
                        ui.spinner();
                    }
                    if !self.plugin_output.is_empty() {
                        ui.separator();
                        if self.plugin_output_context.is_some() {
                            export_source_result=ui.add_enabled(!self.plugin_busy && self.plugin_results.export_status.as_ref().is_none_or(|s|!matches!(s["status"].as_str(),Some("running"|"choosing_path"))),egui::Button::new("Export results (JSON)…")).clicked();
                            if let Some(status)=&self.plugin_results.export_status {
                                if let Some(message)=status["message"].as_str(){ui.label(message);}
                                if status["status"]=="running" {cancel_source_export=ui.button("Cancel export").clicked();}
                            }
                        }
                        ui.label(&self.plugin_output);
                    }
                });
        });
        if cancel_source_export && let Some(task) = &self.plugin_export {
            task.cancel.store(true, Ordering::Relaxed);
        }
        if export_source_result && let Some(context) = &self.plugin_output_context {
            match serde_json::from_str(&self.plugin_output) {
                Ok(result) => self.choose_plugin_export(
                    rdx::plugin_analysis::ExportPlan::from_source(context.clone(), result),
                    ctx,
                ),
                Err(error) => {
                    self.plugin_export = None;
                    self.plugin_results.export_status = Some(
                        serde_json::json!({"status":"failed","message":format!("Cannot export results: {error}")}),
                    )
                }
            }
        }
        if let Some((plugin, arguments)) = run_request {
            self.run_selected_plugin(plugin, arguments, ctx);
        }
    }
}

fn xml_preview_needs_resolution(name: &str, preview: &Preview) -> bool {
    is_android_xml(name)
        && match preview {
            Preview::Text { note, .. } => !note
                .as_deref()
                .is_some_and(|n| n.starts_with("Android XML decode failed.")),
            Preview::Binary { .. } => true,
            Preview::Image { .. } => false,
        }
}

fn is_manifest_path(name: &str) -> bool {
    name == "AndroidManifest.xml"
        || (name.starts_with("splits/") && name.ends_with("/AndroidManifest.xml"))
}

fn is_android_xml(name: &str) -> bool {
    is_manifest_path(name)
        || (name.starts_with("res/") && name.ends_with(".xml"))
        || (name.starts_with("splits/") && name.contains("/res/") && name.ends_with(".xml"))
}

fn format_count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn tree_entry(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    badge: Option<&str>,
    selected: bool,
    enabled: bool,
) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| {
        let font = egui::TextStyle::Body.resolve(ui.style());
        let galley =
            ui.painter()
                .layout_no_wrap(label.to_owned(), font, egui::Color32::PLACEHOLDER);
        let badge_galley = badge.map(|b| {
            ui.painter().layout_no_wrap(
                b.to_owned(),
                egui::FontId::proportional(11.0),
                egui::Color32::PLACEHOLDER,
            )
        });
        let badge_extra = badge_galley.as_ref().map_or(0.0, |g| g.size().x + 18.0);
        let size = egui::vec2(
            galley.size().x + 28.0 + badge_extra,
            galley.size().y.max(18.0) + 4.0,
        );
        let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
        let visuals = ui.style().interact_selectable(&response, selected);
        if selected || response.hovered() || response.has_focus() {
            ui.painter().rect_filled(
                rect,
                4.0,
                if selected {
                    ui.visuals().selection.bg_fill
                } else {
                    visuals.bg_fill
                },
            );
            if selected {
                let marker = egui::Rect::from_min_max(
                    rect.min + egui::vec2(0.0, 3.0),
                    egui::pos2(rect.left() + 2.6, rect.bottom() - 3.0),
                );
                ui.painter()
                    .rect_filled(marker, 1.3, ui.visuals().selection.stroke.color);
            }
        }
        icons::paint(
            ui,
            egui::Rect::from_center_size(
                egui::pos2(rect.left() + 12.0, rect.center().y),
                egui::vec2(18.0, 18.0),
            ),
            icon,
        );
        let label_left = rect.left() + 26.0;
        let label_width = galley.size().x;
        ui.painter().galley(
            egui::pos2(label_left, rect.center().y - galley.size().y / 2.0),
            galley,
            visuals.text_color(),
        );
        if let Some(bg) = badge_galley {
            let pill_w = bg.size().x + 10.0;
            let pill_h = (bg.size().y + 3.0).max(15.0);
            let pill_rect = egui::Rect::from_min_size(
                egui::pos2(
                    label_left + label_width + 7.0,
                    rect.center().y - pill_h / 2.0,
                ),
                egui::vec2(pill_w, pill_h),
            );
            let (pill_fill, pill_border, pill_text) = crate::ui_style::pill_colors(ui);
            ui.painter().rect_filled(pill_rect, pill_h / 2.0, pill_fill);
            ui.painter().rect_stroke(
                pill_rect,
                pill_h / 2.0,
                egui::Stroke::new(1.0_f32, pill_border),
                egui::StrokeKind::Inside,
            );
            ui.painter().galley(
                egui::pos2(
                    pill_rect.left() + 5.0,
                    pill_rect.center().y - bg.size().y / 2.0,
                ),
                bg,
                pill_text,
            );
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, enabled, selected, label)
        });
        response
    })
    .inner
}
fn group_icon(name: &str, path: &str) -> Icon {
    if !path.is_empty() {
        return if path.starts_with("/Classes") {
            Icon::Package
        } else {
            Icon::Folder
        };
    }
    match name {
        "Classes" => Icon::Classes,
        "Assets" => Icon::Assets,
        "Resources" => Icon::Resources,
        "Manifest" => Icon::Manifest,
        "Libraries" => Icon::Libraries,
        "DEX bytecode" => Icon::Dex,
        "Signatures & metadata" => Icon::Signature,
        _ => Icon::Folder,
    }
}
fn file_icon(name: &str, target: &Target) -> Icon {
    if matches!(target, Target::Class(_)) {
        return Icon::Classes;
    }
    if is_manifest_path(name) {
        return Icon::Manifest;
    }
    match name
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "svg" => Icon::Image,
        "dex" => Icon::Dex,
        "so" => Icon::Libraries,
        "xml" | "json" | "js" | "html" | "css" => Icon::Code,
        "rsa" | "sf" | "mf" => Icon::Signature,
        _ => Icon::File,
    }
}
#[derive(Default)]
struct TreeActions {
    selected: Option<Target>,
    export: Option<Target>,
    manifest_summary: Option<usize>,
    asset_grouping: Option<AssetGrouping>,
}
fn draw_tree(
    ui: &mut egui::Ui,
    node: &Node,
    path: &str,
    active: Option<&Target>,
    ready: (bool, bool),
    asset_grouping: AssetGrouping,
    actions: &mut TreeActions,
) {
    // Keep asset directories before files without changing class/package ordering.
    let assets = path == "/Assets" || path.starts_with("/Assets/");
    let folders = node
        .children
        .iter()
        .filter(|(_, n)| !assets || !n.children.is_empty());
    let files = node
        .children
        .iter()
        .filter(|(_, n)| assets && n.children.is_empty());
    for (name, child) in folders.chain(files) {
        let key = format!("{path}/{name}");
        if !child.children.is_empty() {
            let id = ui.make_persistent_id(&key);
            let mut clicked = false;
            let mut header = egui::collapsing_header::CollapsingState::load_with_default_open(
                ui.ctx(),
                id,
                false,
            )
            .show_header(ui, |ui| {
                let badge = format_count(child.count);
                clicked = tree_entry(ui, group_icon(name, path), name, Some(&badge), false, true)
                    .clicked();
            });
            if clicked {
                header.toggle();
            }
            header.body(|ui| {
                if key == "/Assets" {
                    let mut grouping = asset_grouping;
                    ui.horizontal(|ui| {
                        ui.label("Group by");
                        egui::ComboBox::from_id_salt("asset_grouping")
                            .selected_text(grouping.label())
                            .show_ui(ui, |ui| {
                                for value in [AssetGrouping::Folder, AssetGrouping::FileType] {
                                    ui.selectable_value(&mut grouping, value, value.label());
                                }
                            });
                    });
                    if grouping != asset_grouping {
                        actions.asset_grouping = Some(grouping);
                    }
                    ui.push_id(asset_grouping, |ui| {
                        draw_tree(ui, child, &key, active, ready, asset_grouping, actions);
                    });
                } else {
                    draw_tree(ui, child, &key, active, ready, asset_grouping, actions);
                }
            });
        }
        for target in &child.targets {
            let enabled = match target {
                Target::Class(_) => ready.0,
                Target::File(_) => ready.1,
                Target::ManifestSummary(_) => ready.0,
            };
            let response = tree_entry(
                ui,
                file_icon(name, target),
                name,
                None,
                active == Some(target),
                enabled,
            )
            .on_hover_text(child.source_path.as_deref().unwrap_or(&key));
            if response.clicked() {
                actions.selected = Some(target.clone());
            }
            response.context_menu(|ui| {
                if let Target::File(index) = target
                    && is_manifest_path(name)
                    && ui
                        .add_enabled(ready.0, egui::Button::new("Manifest summary"))
                        .clicked()
                {
                    actions.manifest_summary = Some(*index);
                    ui.close_menu();
                }
                if ui.button("Export…").clicked() {
                    actions.export = Some(target.clone());
                    ui.close_menu();
                }
            });
        }
    }
}

const BYTES_PER_GB: f64 = 1024.0 * 1024.0 * 1024.0;
const BYTES_PER_MB: f64 = 1024.0 * 1024.0;

pub(crate) use rdx::background_index::process_memory_bytes;

pub(crate) fn format_memory_usage(bytes: u64) -> String {
    format!("usage: {:.2} GB", bytes as f64 / BYTES_PER_GB)
}

/// Keep the current status, class view controls, background indexing indicator,
/// memory usage and screenshot tip on one row.
pub(crate) fn status_row(
    ui: &mut egui::Ui,
    status: &str,
    busy: bool,
    asset_busy: bool,
    memory_bytes: Option<u64>,
    background_index: Option<rdx::background_index::BackgroundIndexProgress>,
    class_tabs: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        if busy || asset_busy {
            ui.spinner();
        }
        if asset_busy {
            ui.label(egui::RichText::new("Reading asset…").small());
        }
        // Give the controls priority over long paths and diagnostic messages.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let show_tip = ui.available_width() >= 560.0;
            if show_tip {
                ui.label(
                    egui::RichText::new(crate::screenshot::gesture_tip())
                        .small()
                        .weak(),
                );
                crate::icons::small(ui, crate::icons::Icon::Tip);
                ui.label(egui::RichText::new("Tip:").small().weak());
            }
            let mut right_has_item = show_tip;
            if let Some(bytes) = memory_bytes
                && ui.available_width() >= 280.0
            {
                if right_has_item {
                    ui.separator();
                }
                right_has_item = true;
                let gb = bytes as f64 / BYTES_PER_GB;
                let mb = bytes as f64 / BYTES_PER_MB;
                let tooltip = format!("RDX memory usage: {gb:.2} GB ({mb:.0} MB)");
                ui.label(
                    egui::RichText::new(format_memory_usage(bytes))
                        .small()
                        .weak(),
                )
                .on_hover_text(&tooltip);
                let (rect, response) =
                    ui.allocate_exact_size(egui::Vec2::splat(18.0), egui::Sense::hover());
                crate::icons::paint(ui, rect, crate::icons::Icon::Memory);
                response.on_hover_text(tooltip);
            }
            if let Some(progress) = background_index.filter(|p| p.should_show_status())
                && ui.available_width() >= 360.0
            {
                if right_has_item {
                    ui.separator();
                }
                ui.label(egui::RichText::new(progress.status_label()).small().weak())
                    .on_hover_text(progress.tooltip_text());
            }
            class_tabs(ui);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(egui::RichText::new(status).small()).truncate());
            });
        });
    });
}

/// Scope desktop menu styling to the labels; popup menus and toolbar controls
/// keep their usual visuals. A shared scope also preserves menu-to-menu hovering.
fn plain_menu_bar(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    ui.scope(|ui| {
        let style = ui.style_mut();
        style.spacing.button_padding = egui::vec2(6.0, 2.0);
        let widgets = &mut style.visuals.widgets;
        widgets.inactive.weak_bg_fill = egui::Color32::TRANSPARENT;
        widgets.inactive.bg_fill = egui::Color32::TRANSPARENT;
        for visual in [
            &mut widgets.inactive,
            &mut widgets.hovered,
            &mut widgets.active,
            &mut widgets.open,
        ] {
            visual.bg_stroke = egui::Stroke::NONE;
            visual.corner_radius = egui::CornerRadius::same(2);
            visual.expansion = 0.0;
        }
        add_contents(ui);
    });
}

impl eframe::App for App {
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        crate::screenshot::remap_modifier_primary(
            &mut raw_input.events,
            &mut self.screenshot_remapped_primary,
        );
    }

    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if rdx::session_cache::shutdown_requested() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        self.render_recovery.update(ctx);
        if self.memory_sampled_at.elapsed() >= std::time::Duration::from_secs(1) {
            self.memory_bytes = process_memory_bytes();
            self.memory_sampled_at = std::time::Instant::now();
        }
        if ctx.input(|i| i.focused) {
            ctx.request_repaint_after(std::time::Duration::from_secs(2));
        }
        self.events(ctx);
        if self.mcp_auto_start && self.project.is_some() && !self.loading_project {
            self.mcp_auto_start = false;
            self.start_mcp();
            self.show_mcp = true;
        }
        self.mcp_panel(ctx);
        if let Some(path) = self.initial.take() {
            self.open(path, ctx);
        }
        if let Some(path) = ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()))
        {
            self.open(path, ctx);
        }
        if ctx.input_mut(|input| {
            input.consume_key(
                egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
                egui::Key::F,
            )
        }) {
            self.search.open_mode(SearchMode::Code);
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::F)) {
            self.open_file_find();
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::ALT, egui::Key::ArrowLeft)) {
            self.go_back(ctx);
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::ALT, egui::Key::ArrowRight)) {
            self.go_forward(ctx);
        }
        let mut choose_file =
            ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::O));
        let mut choose_project = ctx.input_mut(|i| {
            i.consume_key(
                egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
                egui::Key::O,
            )
        });
        let mut trigger_save = false;
        let mut trigger_save_as = false;
        if ctx.input_mut(|i| {
            i.consume_key(
                egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
                egui::Key::S,
            )
        }) {
            trigger_save_as = true;
        } else if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::S)) {
            trigger_save = true;
        }
        let screen = ctx.screen_rect();
        let reveal = egui::Rect::from_min_size(
            screen.min,
            egui::vec2(
                screen.width(),
                if self.menu_hovered {
                    self.menu_height
                } else {
                    8.0
                },
            ),
        );
        let show_menu = !self.menu_auto_hide
            || ctx.input(|i| i.pointer.hover_pos().is_some_and(|p| reveal.contains(p)))
            || ctx.memory(|m| m.any_popup_open());
        self.menu_hovered = show_menu;
        let previous_fallback = self.alternate_fallback;
        if show_menu {
            let toolbar_frame = egui::Frame::new()
                .fill(ctx.style().visuals.window_fill)
                .inner_margin(egui::Margin::symmetric(8, 4));
            let toolbar_panel = egui::TopBottomPanel::top("toolbar").frame(toolbar_frame);
            let toolbar = toolbar_panel.show(ctx, |ui| {
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    let texture = self.toolbar_icon.get_or_insert_with(|| {
                        let icon =
                            image::load_from_memory(include_bytes!("../assets/icons/rdx.png"))
                                .expect("bundled app icon")
                                .resize_exact(48, 48, image::imageops::FilterType::Lanczos3)
                                .to_rgba8();
                        ctx.load_texture(
                            "rdx-toolbar-icon",
                            egui::ColorImage::from_rgba_unmultiplied([48, 48], &icon),
                            egui::TextureOptions::LINEAR,
                        )
                    });
                    let texture = self.application_icon.as_ref().unwrap_or(texture);
                    let size = texture.size_vec2();
                    let display_size = size * (24.0 / size.x.max(size.y));
                    let launch = ui
                        .add(
                            egui::Button::image(egui::Image::new((texture.id(), display_size)))
                                .frame(false),
                        )
                        .on_hover_text("Open a new RDX instance");
                    launch.widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::WidgetType::Button,
                            true,
                            "Open a new RDX instance",
                        )
                    });
                    if launch.clicked() {
                        self.open_new_instance();
                    }
                    ui.separator();
                    plain_menu_bar(ui, |ui| {
                        ui.menu_button("Rdx", |ui| {
                            if ui.button("About Rdx").clicked() {
                                self.about_window.visible = true;
                                ctx.send_viewport_cmd_to(
                                    crate::about_window::viewport_id(),
                                    egui::ViewportCommand::Focus,
                                );
                                ui.close_menu();
                            }
                        });
                        ui.menu_button("File", |ui| {
                            if ui.button("New instance").clicked() {
                                self.open_new_instance();
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui
                                .add(egui::Button::new("Open…").shortcut_text("Cmd/Ctrl+O"))
                                .clicked()
                            {
                                choose_file = true;
                                ui.close_menu();
                            }
                            if ui
                                .add(
                                    egui::Button::new("Open Project…")
                                        .shortcut_text("Cmd/Ctrl+Shift+O"),
                                )
                                .clicked()
                            {
                                choose_project = true;
                                ui.close_menu();
                            }
                            if ui
                                .add_enabled(
                                    self.path.is_some() && !self.busy,
                                    egui::Button::new("Reload"),
                                )
                                .clicked()
                            {
                                let target = self
                                    .project_dir
                                    .clone()
                                    .or_else(|| self.path.clone())
                                    .unwrap();
                                self.open(target, ctx);
                                ui.close_menu();
                            }
                            ui.separator();
                            let can_save = self.shared_project.is_some()
                                && !self.loading_project
                                && self.project_save_task.is_none();
                            if ui
                                .add_enabled(
                                    can_save,
                                    egui::Button::new("Save Project").shortcut_text("Cmd/Ctrl+S"),
                                )
                                .clicked()
                            {
                                trigger_save = true;
                                ui.close_menu();
                            }
                            if ui
                                .add_enabled(
                                    can_save,
                                    egui::Button::new("Save Project As…")
                                        .shortcut_text("Cmd/Ctrl+Shift+S"),
                                )
                                .clicked()
                            {
                                trigger_save_as = true;
                                ui.close_menu();
                            }
                        });
                        ui.menu_button("View", |ui| {
                            if ui.checkbox(&mut self.word_wrap, "Word wrap").clicked() {
                                ui.close_menu();
                            }
                            ui.separator();
                            if ui.button("Preferences…").clicked() {
                                self.preferences_window.visible = true;
                                ctx.send_viewport_cmd_to(
                                    crate::preferences_window::viewport_id(),
                                    egui::ViewportCommand::Focus,
                                );
                                ui.close_menu();
                            }
                        });
                        ui.menu_button("Search", |ui| {
                            let can_find = self
                                .tabs
                                .get(self.selected)
                                .is_some_and(|tab| matches!(tab.content, Content::Text(_)));
                            if ui
                                .add_enabled(
                                    can_find,
                                    egui::Button::new("Find in file…").shortcut_text("Cmd/Ctrl+F"),
                                )
                                .clicked()
                            {
                                self.open_file_find();
                                ui.close_menu();
                            }
                            ui.separator();
                            for mode in SearchMode::ALL {
                                if ui.button(mode.label()).clicked() {
                                    self.search.open_mode(mode);
                                    ui.close_menu();
                                }
                            }
                        });
                        ui.menu_button("Tools", |ui| {
                            if ui.button("MCP Server…").clicked() {
                                self.show_mcp = true;
                                ui.close_menu();
                            }
                            if ui.button("Plugins…").clicked() {
                                self.open_plugins(ctx);
                                ui.close_menu();
                            }
                        });
                        ui.menu_button("Navigate", |ui| {
                            if ui
                                .add_enabled(
                                    self.can_history(false),
                                    egui::Button::new("Back").shortcut_text("Alt+Left"),
                                )
                                .clicked()
                            {
                                self.go_back(ctx);
                                ui.close_menu();
                            }
                            if ui
                                .add_enabled(
                                    self.can_history(true),
                                    egui::Button::new("Forward").shortcut_text("Alt+Right"),
                                )
                                .clicked()
                            {
                                self.go_forward(ctx);
                                ui.close_menu();
                            }
                        });
                    });
                    ui.separator();
                    crate::ui_style::action_group(ui).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            choose_file |= icons::button(
                                ui,
                                Icon::Open,
                                "Open APK / XAPK / APKS / DEX (Cmd/Ctrl+O)",
                                true,
                            )
                            .clicked();
                            if icons::button(
                                ui,
                                Icon::Reload,
                                "Reload project",
                                self.path.is_some() && !self.busy,
                            )
                            .clicked()
                            {
                                self.open(self.path.clone().unwrap(), ctx);
                            }
                            if icons::button(
                                ui,
                                Icon::Back,
                                "Back to previous reference (Alt+Left)",
                                self.can_history(false),
                            )
                            .clicked()
                            {
                                self.go_back(ctx);
                            }
                            if icons::button(
                                ui,
                                Icon::Forward,
                                "Forward to next reference (Alt+Right)",
                                self.can_history(true),
                            )
                            .clicked()
                            {
                                self.go_forward(ctx);
                            }
                            if icons::button(ui, Icon::Plugin, "Manage plugins", true).clicked() {
                                self.open_plugins(ctx);
                            }
                            if icons::button(
                                ui,
                                Icon::Search,
                                "Code search (Cmd/Ctrl+Shift+F)",
                                true,
                            )
                            .clicked()
                            {
                                self.search.open_mode(SearchMode::Code);
                            }
                            let is_dark = ui.visuals().dark_mode;
                            if icons::button(
                                ui,
                                if is_dark {
                                    Icon::ThemeLight
                                } else {
                                    Icon::ThemeDark
                                },
                                if is_dark {
                                    "Switch to Light theme"
                                } else {
                                    "Switch to Dark theme"
                                },
                                true,
                            )
                            .clicked()
                            {
                                ctx.set_theme(if is_dark {
                                    egui::ThemePreference::Light
                                } else {
                                    egui::ThemePreference::Dark
                                });
                            }
                        });
                    });
                    // Keep the full label and selector together on narrow windows.
                    if ui.available_size_before_wrap().x
                        < crate::preferences_window::toolbar_controls_width(ui)
                    {
                        ui.end_row();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.checkbox(&mut self.menu_auto_hide, "Autohide");
                        let running = self.mcp_server.is_some();
                        let (rect, response) =
                            ui.allocate_exact_size(egui::vec2(62.0, 28.0), egui::Sense::click());
                        let color = if running {
                            if ui.visuals().dark_mode {
                                egui::Color32::from_rgb(90, 213, 145)
                            } else {
                                egui::Color32::from_rgb(25, 127, 75)
                            }
                        } else {
                            ui.visuals().weak_text_color()
                        };
                        let badge_fill = if running {
                            if ui.visuals().dark_mode {
                                egui::Color32::from_rgb(29, 53, 43)
                            } else {
                                egui::Color32::from_rgb(230, 246, 235)
                            }
                        } else {
                            ui.visuals().faint_bg_color
                        };
                        ui.painter().rect_filled(rect.shrink(1.0), 14.0, badge_fill);
                        if response.hovered() {
                            ui.painter().rect_stroke(
                                rect.shrink(1.0),
                                14.0,
                                ui.visuals().widgets.hovered.bg_stroke,
                                egui::StrokeKind::Inside,
                            );
                        }
                        ui.painter().circle_filled(
                            egui::pos2(rect.left() + 9.0, rect.center().y),
                            5.0,
                            color,
                        );
                        ui.painter().text(
                            egui::pos2(rect.left() + 21.0, rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            "MCP",
                            egui::TextStyle::Button.resolve(ui.style()),
                            ui.visuals().text_color(),
                        );
                        response.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::WidgetType::Button,
                                true,
                                "MCP server controls",
                            )
                        });
                        if response
                            .on_hover_text(if running {
                                "MCP active — open controls"
                            } else {
                                "MCP inactive — open controls"
                            })
                            .clicked()
                        {
                            self.show_mcp = true;
                        }
                        crate::preferences_window::fallback_selector(
                            ui,
                            "toolbar_fallback_decompiler",
                            &mut self.alternate_fallback,
                            self.busy,
                        );
                        crate::preferences_window::fallback_label(ui);
                    });
                });
                ui.add_space(3.0);
            });
            self.menu_height = toolbar.response.rect.height();
        } else {
            egui::TopBottomPanel::top("toolbar_reveal")
                .exact_height(5.0)
                .show(ctx, |ui| {
                    let rect = ui.max_rect();
                    ui.painter().hline(
                        rect.center().x - 16.0..=rect.center().x + 16.0,
                        rect.center().y,
                        ui.visuals().widgets.noninteractive.bg_stroke,
                    );
                });
        }
        self.about_window.show(ctx);
        let previous_background_indexing = self.background_indexing;
        self.preferences_window.show(
            ctx,
            crate::preferences_window::Controls {
                theme: &mut self.theme,
                font: &mut self.code_font,
                font_size: &mut self.font_size,
                fallback: &mut self.alternate_fallback,
                workers: &mut self.search_workers,
                background_indexing: &mut self.background_indexing,
                tabs_auto_hide: &mut self.tabs_auto_hide,
                menu_auto_hide: &mut self.menu_auto_hide,
                busy: self.busy,
            },
        );
        self.apply_fallback_change(previous_fallback, ctx);
        self.apply_background_indexing_toggle(previous_background_indexing, ctx);
        if choose_file {
            self.pick_open_file(ctx);
        }
        if choose_project {
            self.pick_open_project_dir(ctx);
        }
        if trigger_save {
            self.trigger_save_project(false, ctx);
        } else if trigger_save_as {
            self.trigger_save_project(true, ctx);
        }
        self.indexing_banner(ctx);
        self.project_banners_and_modals(ctx);
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            let background_index = self
                .background_indexer
                .as_ref()
                .filter(|indexer| indexer.generation() == self.generation)
                .map(|indexer| {
                    indexer.refresh_if_invalidated();
                    indexer.snapshot()
                });
            status_row(
                ui,
                &self.status,
                self.busy && !self.loading_project,
                self.asset_busy,
                self.memory_bytes,
                background_index,
                |ui| {
                    if let Some(tab) = self.tabs.get_mut(self.selected)
                        && !tab.loading_navigation
                        && let Target::Class(name) = &tab.target
                        && let Some(project) = &self.shared_project
                        && let Some(hash) = &tab.source_hash
                        && project.engine().dex_class(name).is_some()
                        && let Content::Text(document) = &mut tab.content
                    {
                        ui.separator();
                        document.show_class_tabs(ui, project, name, hash);
                    }
                },
            );
            if !self.diagnostics.is_empty() {
                egui::CollapsingHeader::new(format!("Diagnostics ({})", self.diagnostics.len()))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .max_height(120.0)
                            .show(ui, |ui| {
                                for message in &self.diagnostics {
                                    ui.label(message);
                                }
                            });
                    });
            }
        });
        let mut tree_actions = TreeActions::default();
        egui::SidePanel::left("project")
            .default_width(260.0)
            .width_range(200.0..=440.0)
            .resizable(true)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                let panel_left = ui.max_rect().left();
                let panel_w = ui.max_rect().width();
                let file_name = self
                    .path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned());
                if self.package_name.is_some() || file_name.is_some() {
                    let title = self
                        .package_name
                        .clone()
                        .or_else(|| file_name.clone())
                        .unwrap_or_else(|| "Loaded project".to_owned());
                    let subtitle = match (&self.package_name, &file_name, &self.project) {
                        (Some(_), Some(fname), Some(proj)) => {
                            format!("{fname} · {} classes", format_count(proj.classes.len()))
                        }
                        (Some(_), Some(fname), None) => fname.clone(),
                        (_, _, Some(proj)) => format!(
                            "{} classes · {} files",
                            format_count(proj.classes.len()),
                            format_count(proj.resources.len())
                        ),
                        _ => "PROJECT".to_owned(),
                    };
                    let card_h = 44.0;
                    let cr = egui::Rect::from_min_size(
                        egui::pos2(panel_left, ui.cursor().top()),
                        egui::vec2(panel_w, card_h),
                    );
                    // Reserve vertical height only so the card never restricts SidePanel shrinking.
                    ui.allocate_exact_size(egui::vec2(0.0, card_h), egui::Sense::hover());
                    ui.painter().rect_filled(
                        cr,
                        egui::CornerRadius::same(8),
                        ui.visuals().window_fill,
                    );
                    ui.painter().rect_stroke(
                        cr,
                        egui::CornerRadius::same(8),
                        egui::Stroke::new(
                            1.0_f32,
                            ui.visuals().widgets.noninteractive.bg_stroke.color,
                        ),
                        egui::StrokeKind::Inside,
                    );
                    let inner_rect = cr.shrink2(egui::vec2(9.0, 6.0));
                    ui.scope_builder(egui::UiBuilder::new().max_rect(inner_rect), |ui| {
                        ui.set_clip_rect(inner_rect);
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&title)
                                    .strong()
                                    .size(13.0)
                                    .color(ui.visuals().text_color()),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&title);
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&subtitle)
                                    .size(11.0)
                                    .color(ui.visuals().weak_text_color()),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&subtitle);
                    });
                    ui.add_space(7.0);
                } else {
                    ui.label(
                        egui::RichText::new("PROJECT")
                            .small()
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.add_space(7.0);
                }

                // Search input painted into max_rect width without mutating SidePanel min_rect.
                let sr = egui::Rect::from_min_size(
                    egui::pos2(panel_left, ui.cursor().top()),
                    egui::vec2(panel_w, 28.0),
                );
                ui.allocate_exact_size(egui::vec2(0.0, 28.0), egui::Sense::hover());
                let search_bg_idx = ui.painter().add(egui::Shape::Noop);
                let mut filter_changed = false;
                let has_text = !self.filter.is_empty();
                let icon_rect = egui::Rect::from_center_size(
                    egui::pos2(sr.left() + 14.0, sr.center().y),
                    egui::vec2(14.0, 14.0),
                );
                icons::paint(ui, icon_rect, Icon::Search);
                let right_pad = if has_text { 26.0 } else { 8.0 };
                let edit_rect = egui::Rect::from_min_max(
                    egui::pos2(sr.left() + 26.0, sr.top() + 5.0),
                    egui::pos2(
                        (sr.right() - right_pad).max(sr.left() + 40.0),
                        sr.bottom() - 4.0,
                    ),
                );
                let edit_resp = ui
                    .scope_builder(egui::UiBuilder::new().max_rect(edit_rect), |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.filter)
                                .frame(false)
                                .margin(egui::Margin::ZERO)
                                .hint_text("Search classes and files…")
                                .desired_width(edit_rect.width()),
                        )
                    })
                    .inner;
                filter_changed |= edit_resp.changed();
                let filter_focused = edit_resp.has_focus();
                if has_text {
                    let clr_rect = egui::Rect::from_center_size(
                        egui::pos2(sr.right() - 13.0, sr.center().y),
                        egui::vec2(16.0, 16.0),
                    );
                    let clr_resp = ui.interact(
                        clr_rect,
                        ui.id().with("project_filter_clear"),
                        egui::Sense::click(),
                    );
                    let dark = ui.visuals().dark_mode;
                    if clr_resp.hovered() {
                        ui.painter().circle_filled(
                            clr_rect.center(),
                            7.5,
                            if dark {
                                egui::Color32::from_rgb(56, 68, 86)
                            } else {
                                egui::Color32::from_black_alpha(16)
                            },
                        );
                    }
                    let xc = clr_rect.center();
                    let xd = 3.0;
                    let x_stroke = egui::Stroke::new(
                        1.35_f32,
                        if clr_resp.hovered() {
                            ui.visuals().text_color()
                        } else {
                            ui.visuals().weak_text_color()
                        },
                    );
                    ui.painter().line_segment(
                        [xc + egui::vec2(-xd, -xd), xc + egui::vec2(xd, xd)],
                        x_stroke,
                    );
                    ui.painter().line_segment(
                        [xc + egui::vec2(-xd, xd), xc + egui::vec2(xd, -xd)],
                        x_stroke,
                    );
                    if clr_resp.on_hover_text("Clear filter").clicked() {
                        self.filter.clear();
                        filter_changed = true;
                    }
                }
                let border_col = if filter_focused {
                    ui.visuals().selection.stroke.color
                } else {
                    ui.visuals().widgets.inactive.bg_stroke.color
                };
                ui.painter().set(
                    search_bg_idx,
                    egui::Shape::Vec(vec![
                        egui::Shape::rect_filled(
                            sr,
                            egui::CornerRadius::same(6),
                            ui.visuals().extreme_bg_color,
                        ),
                        egui::Shape::rect_stroke(
                            sr,
                            egui::CornerRadius::same(6),
                            egui::Stroke::new(
                                if filter_focused { 1.4_f32 } else { 1.0_f32 },
                                border_col,
                            ),
                            egui::StrokeKind::Inside,
                        ),
                    ]),
                );
                if filter_changed {
                    self.rebuild_tree();
                }
                ui.add_space(6.0);
                ui.spacing_mut().item_spacing.y = 2.0;
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if self.tree.count == 0 {
                            ui.weak(if self.loading_project {
                                "Preparing project contents…"
                            } else if self.filter.is_empty() {
                                "No contents loaded"
                            } else {
                                "No matching classes or files"
                            });
                        }
                        ui.push_id(("project_tree", self.generation), |ui| {
                            draw_tree(
                                ui,
                                &self.tree,
                                "",
                                self.tabs.get(self.selected).map(|t| &t.target),
                                (
                                    (self.engine.is_some() && !self.busy)
                                        || self.source_cancel.is_some(),
                                    !self.asset_busy,
                                ),
                                self.asset_grouping,
                                &mut tree_actions,
                            );
                        });
                    });
            });
        if let Some(grouping) = tree_actions.asset_grouping {
            self.asset_grouping = grouping;
            self.rebuild_tree();
        }
        if let Some(target) = tree_actions.selected {
            self.choose_target(target, ctx);
        }
        if let Some(index) = tree_actions.manifest_summary {
            self.choose_target(Target::ManifestSummary(index), ctx);
        }
        let mut export = tree_actions.export;
        let mut jump = None;
        let mut manifest_jump = None;
        let mut manifest_summary_request = None;
        let mut usage_request = None;
        let mut graph_request = None;
        let mut document_area = None;
        let mut welcome_action: Option<WelcomeAction> = None;
        egui::CentralPanel::default().show(ctx, |ui| {
            // Subtle 3D layering shadows along the top toolbar and left sidebar edges.
            let panel_rect = ui.max_rect();
            let dark = ui.visuals().dark_mode;
            crate::ui_style::paint_bottom_shadow(
                ui.painter(),
                panel_rect.x_range(),
                panel_rect.top(),
                dark,
            );
            crate::ui_style::paint_right_shadow(
                ui.painter(),
                panel_rect.left(),
                panel_rect.y_range(),
                dark,
            );
            if self.tabs.is_empty() {
                welcome_action = render_welcome_state(
                    ui,
                    self.toolbar_icon.as_ref(),
                    self.package_name.as_deref(),
                    self.path.as_deref(),
                    self.project.as_deref(),
                    self.loading_project,
                    self.busy,
                    self.engine.is_some(),
                );
            } else {
                let top = ui.cursor().min.y;
                let width = ui.available_width();
                let reveal_height = if self.tabs_hovered { 42.0 } else { 8.0 };
                let reveal_rect =
                    egui::Rect::from_min_size(ui.cursor().min, egui::vec2(width, reveal_height));
                let pointer_inside = ui.input(|i| {
                    i.pointer
                        .hover_pos()
                        .is_some_and(|p| reveal_rect.contains(p))
                });
                let show_tabs =
                    !self.tabs_auto_hide || pointer_inside || ui.memory(|m| m.any_popup_open());
                self.tabs_hovered = show_tabs;
                if show_tabs {
                    if let Some(target) = self.tab_bar(ui) {
                        export = Some(target);
                    }
                } else {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(width, 4.0), egui::Sense::hover());
                    ui.painter().hline(
                        rect.center().x - 16.0..=rect.center().x + 16.0,
                        top + 2.0,
                        ui.visuals().widgets.noninteractive.bg_stroke,
                    );
                }
                if let Some(tab) = self.tabs.get_mut(self.selected) {
                    if let Some(owner) = tab.name.strip_prefix("dex://") {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("X-Refs: exact DEX call-site view, not Java source.");
                            if ui
                                .add_enabled(
                                    !self.busy && self.engine.is_some(),
                                    egui::Button::new("Open Java source"),
                                )
                                .clicked()
                            {
                                let position = match &tab.content {
                                    Content::Text(document) => document.navigation_position(),
                                    _ => 0,
                                };
                                manifest_jump = Some((
                                    owner.to_owned(),
                                    JumpLocation {
                                        target: tab.target.clone(),
                                        position,
                                        source_hash: tab.source_hash.clone(),
                                    },
                                ));
                            }
                        });
                    }
                    if let Some(note) = &tab.note
                        && note != "Android XML decoded natively"
                    {
                        ui.label(note);
                    }
                    ui.separator();
                    if tab.loading_navigation {
                        if tab.note.is_none() {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label("Opening result… preparing navigation");
                            });
                        } else if ui.button("Retry opening result").clicked()
                            && let Some(hash) = &tab.source_hash
                        {
                            self.pending_search_metadata
                                .push((tab.name.clone(), hash.clone()));
                            tab.note = None;
                        }
                        return;
                    }
                    ui.push_id((&tab.name, self.generation), |ui| match &mut tab.content {
                        Content::Summary(document) => {
                            document_area =
                                Some(ui.available_rect_before_wrap().intersect(ui.clip_rect()));
                            document.show(ui, self.font_size);
                        }
                        Content::Text(document) => {
                            if let Some(view) = &mut tab.manifest_view {
                                let action =
                                    view.show(ui, !self.busy || self.search_cancel.is_some());
                                if action.summary
                                    && let Target::File(index) = tab.target
                                {
                                    manifest_summary_request = Some(index);
                                }
                                if let Some(class) = action.class {
                                    manifest_jump = Some((
                                        class,
                                        JumpLocation {
                                            target: tab.target.clone(),
                                            position: document.navigation_position(),
                                            source_hash: None,
                                        },
                                    ));
                                }
                                if !action.show_xml {
                                    return;
                                }
                            }
                            if let Target::Class(name) = &tab.target
                                && let Some(project) = &self.shared_project
                                && let Some(class) = project.engine().dex_class(name)
                            {
                                let area =
                                    ui.available_rect_before_wrap().intersect(ui.clip_rect());
                                if document.show_bytecode(
                                    ui,
                                    class,
                                    self.code_font.font_id(self.font_size),
                                ) {
                                    document_area = Some(area);
                                    return;
                                }
                            }
                            document.set_word_wrap(self.word_wrap);
                            document.set_code_font(self.code_font);
                            document.set_usages_enabled(
                                tab.source_hash.is_some() && self.engine.is_some() && !self.busy,
                            );
                            // Region capture requests pixels after this document is painted.
                            // Keep selection invisible through release and delayed renderer replies.
                            let clicked = if matches!(
                                self.screenshot,
                                crate::screenshot::RegionCapture::Idle
                            ) {
                                document.show(ui, self.theme, self.font_size)
                            } else {
                                document.show_with_selection(ui, self.theme, self.font_size, false)
                            };
                            document_area = document.document_body_rect();
                            if let Some(position) = clicked
                                && (!self.busy || self.search_cancel.is_some())
                            {
                                if let Some(hash) = &tab.source_hash {
                                    jump = Some((tab.name.clone(), position, hash.clone()));
                                } else if let Some(link) = document.link_at(position)
                                    && link.label.starts_with(rdx::resource_table::PREFIX)
                                {
                                    manifest_jump = Some((
                                        link.label.split(" | ").next().unwrap().to_owned(),
                                        JumpLocation {
                                            target: tab.target.clone(),
                                            position,
                                            source_hash: None,
                                        },
                                    ));
                                } else if is_manifest_path(&tab.name)
                                    && let Some(link) = document.link_at(position)
                                {
                                    manifest_jump = Some((
                                        link.label.clone(),
                                        JumpLocation {
                                            target: tab.target.clone(),
                                            position,
                                            source_hash: None,
                                        },
                                    ));
                                }
                            }
                            if let Some(offset) = document.take_usages_request()
                                && let Some(hash) = &tab.source_hash
                            {
                                usage_request = Some((
                                    tab.name.clone(),
                                    offset,
                                    hash.clone(),
                                    UsageMode::Usages,
                                ));
                            }
                            if let Some(offset) = document.take_subclasses_request()
                                && let Some(hash) = &tab.source_hash
                            {
                                usage_request = Some((
                                    tab.name.clone(),
                                    offset,
                                    hash.clone(),
                                    UsageMode::Subclasses,
                                ));
                            }
                            if let Some(offset) = document.take_implementations_request()
                                && let Some(hash) = &tab.source_hash
                            {
                                usage_request = Some((
                                    tab.name.clone(),
                                    offset,
                                    hash.clone(),
                                    UsageMode::Implementations,
                                ));
                            }
                            if let Some(offset) = document.take_call_graph_request()
                                && let Some(hash) = &tab.source_hash
                            {
                                graph_request = Some((tab.name.clone(), offset, hash.clone()));
                            }
                            if let Some((offset, callers)) = document.take_method_xrefs_request()
                                && let Some(hash) = &tab.source_hash
                            {
                                usage_request = Some((
                                    tab.name.clone(),
                                    offset,
                                    hash.clone(),
                                    if callers {
                                        UsageMode::Callers
                                    } else {
                                        UsageMode::Callees
                                    },
                                ));
                            }
                            if document.take_export_request() {
                                export = Some(tab.target.clone());
                            }
                        }
                        Content::Image {
                            texture,
                            width,
                            height,
                        } => {
                            ui.label(format!("{width} × {height} pixels"));
                            let viewport = egui::ScrollArea::both().show(ui, |ui| {
                                let available = ui.available_size();
                                let scale = (available.x / *width as f32)
                                    .min(available.y / *height as f32)
                                    .clamp(0.01, 1.0);
                                ui.image((
                                    texture.id(),
                                    egui::vec2(*width as f32 * scale, *height as f32 * scale),
                                ))
                                .context_menu(|ui| {
                                    if ui.button("Export…").clicked() {
                                        export = Some(tab.target.clone());
                                        ui.close_menu();
                                    }
                                });
                            });
                            document_area = Some(viewport.inner_rect);
                        }
                    });
                }
            }
        });
        if let Some(action) = welcome_action {
            match action {
                WelcomeAction::Apk => self.pick_open_file(ctx),
                WelcomeAction::Project => self.pick_open_project_dir(ctx),
                WelcomeAction::Plugins => self.open_plugins(ctx),
                WelcomeAction::Search => self.search.open_mode(SearchMode::Code),
                WelcomeAction::Preferences => {
                    self.preferences_window.visible = true;
                    ctx.send_viewport_cmd_to(
                        crate::preferences_window::viewport_id(),
                        egui::ViewportCommand::Focus,
                    );
                }
                WelcomeAction::ManifestSummary(index) => {
                    self.open_manifest_summary(index, ctx);
                }
            }
        }
        if let Some((image, stem)) = self.region_screenshot(ctx, document_area) {
            self.save_screenshot(image, stem, ctx);
        }
        if let Some(index) = manifest_summary_request {
            self.open_manifest_summary(index, ctx);
        }
        if let Some((class, offset, hash)) = graph_request {
            self.build_call_graph(
                crate::call_graph_window::Origin::Location {
                    class,
                    offset,
                    hash,
                },
                ctx,
            );
        }
        if let Some((class, offset, hash, mode)) = usage_request {
            self.find_usages(class, offset, hash, mode, ctx);
        }
        if let Some((class, origin)) = manifest_jump {
            self.navigate_manifest(class, origin, ctx);
        }
        if let Some((class, position, hash)) = jump {
            self.navigate(class, position, hash, ctx);
        }
        // Keep only the active class's on-demand bytecode buffer.
        for (index, tab) in self.tabs.iter_mut().enumerate() {
            if index != self.selected
                && let Content::Text(doc) = &mut tab.content
            {
                doc.bytecode.select_java();
            }
        }
        self.trim_tab_layouts(64 * 1024 * 1024);
        self.trim_tab_sources(128 * 1024 * 1024);
        self.load_limit_prompt(ctx);
        self.plugins_window(ctx);
        let actions = self.search.show(
            ctx,
            self.engine.is_some() && self.project.is_some() && !self.busy,
        );
        if actions.cancel
            && let Some(cancel) = &self.search_cancel
        {
            cancel.store(true, Ordering::Relaxed);
        }
        if let Some(query) = actions.start {
            self.start_search(query, ctx);
        }
        if actions.resume {
            self.continue_search(ctx);
        }
        if let Some(hit) = actions.open {
            self.open_search_hit(hit, ctx);
        }
        let actions = self.usages.show(ctx);
        if actions.cancel
            && let Some(cancel) = &self.usages_cancel
        {
            cancel.store(true, Ordering::Relaxed);
        }
        if let Some(hit) = actions.open {
            let location = format!("{} · {}:{}", self.usages.mode.title(), hit.kind, hit.line);
            self.open_search_hit(hit, ctx);
            self.status = location;
        }
        let graph_actions = self.call_graph.show(ctx);
        if let Some(method) = graph_actions.open_method {
            self.navigate_graph_method(method, ctx);
        }
        if let Some(method) = graph_actions.reroot_method {
            self.build_call_graph(crate::call_graph_window::Origin::Method(method), ctx);
        } else if graph_actions.rebuild
            && let Some(origin) = self.call_graph.origin.clone()
        {
            self.build_call_graph(origin, ctx);
        }
        self.persist_preferences(ctx);
        if let Some(target) = export {
            self.export_target(target, ctx);
        }
        self.refresh_selected_source_policy(ctx);
        self.load_pending_search_metadata(ctx);
    }
}
impl Drop for App {
    fn drop(&mut self) {
        self.stop();
    }
}

enum WelcomeAction {
    Apk,
    Project,
    Plugins,
    Search,
    Preferences,
    ManifestSummary(usize),
}

fn welcome_action_tile(
    ui: &mut egui::Ui,
    width: f32,
    icon: Icon,
    title: &str,
    subtitle: &str,
    enabled: bool,
) -> bool {
    let dark = ui.visuals().dark_mode;
    let height = 56.0;
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(width, height),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let hovered = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();
    let rounding = egui::CornerRadius::same(8);
    if hovered && !pressed {
        ui.painter().rect_filled(
            rect.translate(egui::vec2(0.0, 1.4)),
            rounding,
            egui::Color32::from_black_alpha(if dark { 85 } else { 24 }),
        );
    }
    let fill = if !enabled {
        ui.visuals().panel_fill.gamma_multiply(0.65)
    } else if pressed {
        ui.visuals().selection.bg_fill
    } else if hovered {
        ui.visuals().faint_bg_color
    } else {
        ui.visuals().panel_fill
    };
    let border_col = if hovered {
        ui.visuals().selection.stroke.color.gamma_multiply(0.55)
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke.color
    };
    ui.painter().rect_filled(rect, rounding, fill);
    ui.painter().rect_stroke(
        rect,
        rounding,
        egui::Stroke::new(1.0_f32, border_col),
        egui::StrokeKind::Inside,
    );
    let y_shift = if pressed { 0.8 } else { 0.0 };
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(rect.left() + 22.0, rect.center().y + y_shift),
        egui::vec2(22.0, 22.0),
    );
    let mut icon_ui = ui.new_child(egui::UiBuilder::new().max_rect(icon_rect));
    if !enabled {
        icon_ui.disable();
    }
    icons::paint(&icon_ui, icon_rect, icon);
    let text_rect = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 42.0, rect.top() + 9.0 + y_shift),
        egui::pos2(rect.right() - 10.0, rect.bottom() - 8.0 + y_shift),
    );
    let mut text_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(text_rect)
            .layout(egui::Layout::top_down(egui::Align::LEFT)),
    );
    text_ui.set_clip_rect(text_rect);
    text_ui.spacing_mut().item_spacing.y = 2.0;
    let title_col = if enabled {
        text_ui.visuals().text_color()
    } else {
        text_ui.visuals().weak_text_color().gamma_multiply(0.6)
    };
    let sub_col = if enabled {
        text_ui.visuals().weak_text_color()
    } else {
        text_ui.visuals().weak_text_color().gamma_multiply(0.5)
    };
    text_ui.add(
        egui::Label::new(
            egui::RichText::new(title)
                .strong()
                .size(13.0)
                .color(title_col),
        )
        .selectable(false)
        .truncate(),
    );
    text_ui.add(
        egui::Label::new(egui::RichText::new(subtitle).size(11.0).color(sub_col))
            .selectable(false)
            .truncate(),
    );
    enabled && response.clicked()
}

fn welcome_stat_pill(ui: &mut egui::Ui, icon: Icon, count: usize, label: &str) {
    let (fill, border, text_col) = crate::ui_style::pill_colors(ui);
    let frame = egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, border))
        .corner_radius(egui::CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(9, 4));
    frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            let (ir, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
            icons::paint(ui, ir, icon);
            ui.label(
                egui::RichText::new(format_count(count))
                    .strong()
                    .size(12.0)
                    .color(ui.visuals().text_color()),
            );
            ui.label(egui::RichText::new(label).size(12.0).color(text_col));
        });
    });
}

fn shortcut_chip(ui: &mut egui::Ui, keys: &str, label: &str) {
    let dark = ui.visuals().dark_mode;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        egui::Frame::new()
            .fill(ui.visuals().panel_fill)
            .stroke(egui::Stroke::new(
                1.0_f32,
                ui.visuals().widgets.noninteractive.bg_stroke.color,
            ))
            .corner_radius(egui::CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(5, 1))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(keys)
                        .size(11.0)
                        .strong()
                        .color(if dark {
                            ui.visuals().text_color()
                        } else {
                            ui.visuals().weak_text_color()
                        }),
                );
            });
        ui.label(
            egui::RichText::new(label)
                .size(11.5)
                .color(ui.visuals().weak_text_color()),
        );
    });
}

#[allow(clippy::too_many_arguments)]
fn render_welcome_state(
    ui: &mut egui::Ui,
    logo: Option<&egui::TextureHandle>,
    package_name: Option<&str>,
    path: Option<&std::path::Path>,
    project: Option<&Project>,
    loading_project: bool,
    busy: bool,
    engine_ready: bool,
) -> Option<WelcomeAction> {
    let mut chosen = None;
    let dark = ui.visuals().dark_mode;
    let avail_w = ui.available_width();
    let avail_h = ui.available_height();
    let card_w = (avail_w - 40.0).clamp(280.0, 560.0);
    let top_pad = ((avail_h - 370.0) * 0.35).clamp(20.0, 92.0);

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(top_pad);
            ui.horizontal(|ui| {
                let side_pad = ((ui.available_width() - card_w) * 0.5).max(8.0);
                ui.add_space(side_pad);

                let card_inner_w = (card_w - 48.0).max(220.0);
                let bg_idx = ui.painter().add(egui::Shape::Noop);
                let frame_resp = egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(24, 22))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(card_inner_w);
                            ui.vertical_centered(|ui| {
                            if let Some(proj) = project {
                                let file_name = path
                                    .and_then(|p| p.file_name())
                                    .map(|n| n.to_string_lossy().into_owned());
                                let title = package_name
                                    .map(str::to_owned)
                                    .or(file_name)
                                    .unwrap_or_else(|| "Loaded project".to_owned());
                                ui.label(
                                    egui::RichText::new(&title)
                                        .strong()
                                        .size(20.0)
                                        .color(ui.visuals().text_color()),
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new(
                                        "Select a class, resource, or asset from the sidebar, or start with a quick action:",
                                    )
                                    .size(12.5)
                                    .color(ui.visuals().weak_text_color()),
                                );
                                ui.add_space(12.0);
                                let assets_count = proj
                                    .resources
                                    .iter()
                                    .filter(|r| r.starts_with("assets/") || r.contains("/assets/"))
                                    .count();
                                let res_count = proj
                                    .resources
                                    .iter()
                                    .filter(|r| r.starts_with("res/") || r.contains("/res/"))
                                    .count();
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                                    welcome_stat_pill(ui, Icon::Classes, proj.classes.len(), "classes");
                                    welcome_stat_pill(ui, Icon::Resources, res_count, "resources");
                                    welcome_stat_pill(ui, Icon::Assets, assets_count, "assets");
                                });
                            } else {
                                if let Some(tex) = logo {
                                    ui.add(
                                        egui::Image::new((tex.id(), egui::vec2(52.0, 52.0)))
                                            .corner_radius(egui::CornerRadius::same(12)),
                                    );
                                    ui.add_space(8.0);
                                }
                                ui.label(
                                    egui::RichText::new("RDX")
                                        .strong()
                                        .size(22.0)
                                        .color(ui.visuals().text_color()),
                                );
                                ui.add_space(2.0);
                                ui.label(
                                    egui::RichText::new(if loading_project {
                                        "Opening package and indexing contents…"
                                    } else {
                                        "Native Android APK, XAPK, DEX & project inspector"
                                    })
                                    .size(13.0)
                                    .color(ui.visuals().weak_text_color()),
                                );
                            }
                        });

                        ui.add_space(18.0);

                        // 2-column quick action tile grid.
                        let two_col = card_inner_w >= 390.0;
                        let gap = 10.0;
                        let tile_w = if two_col {
                            ((card_inner_w - gap) * 0.5).floor()
                        } else {
                            card_inner_w
                        };

                        if let Some(proj) = project {
                            let manifest_idx = proj
                                .resources
                                .iter()
                                .position(|r| is_manifest_path(r));
                            let can_inspect = engine_ready && !busy;
                            let mut draw_row = |ui: &mut egui::Ui,
                                                a: (Icon, &str, &str, bool, Option<WelcomeAction>),
                                                b: (Icon, &str, &str, bool, Option<WelcomeAction>)| {
                                if two_col {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = gap;
                                        if welcome_action_tile(ui, tile_w, a.0, a.1, a.2, a.3) {
                                            chosen = a.4;
                                        }
                                        if welcome_action_tile(ui, tile_w, b.0, b.1, b.2, b.3) {
                                            chosen = b.4;
                                        }
                                    });
                                } else {
                                    if welcome_action_tile(ui, tile_w, a.0, a.1, a.2, a.3) {
                                        chosen = a.4;
                                    }
                                    ui.add_space(8.0);
                                    if welcome_action_tile(ui, tile_w, b.0, b.1, b.2, b.3) {
                                        chosen = b.4;
                                    }
                                }
                            };
                            draw_row(
                                ui,
                                (
                                    Icon::Manifest,
                                    "Manifest Summary",
                                    "Exported components & deep links",
                                    can_inspect && manifest_idx.is_some(),
                                    manifest_idx.map(WelcomeAction::ManifestSummary),
                                ),
                                (
                                    Icon::Search,
                                    "Code Search",
                                    "Search classes, strings & resources",
                                    can_inspect,
                                    Some(WelcomeAction::Search),
                                ),
                            );
                            ui.add_space(8.0);
                            draw_row(
                                ui,
                                (
                                    Icon::Plugin,
                                    "Run Plugins",
                                    "WebView, Intent & dependency audits",
                                    true,
                                    Some(WelcomeAction::Plugins),
                                ),
                                (
                                    Icon::Open,
                                    "Open Another APK…",
                                    "Switch to a different package",
                                    !busy,
                                    Some(WelcomeAction::Apk),
                                ),
                            );
                        } else {
                            let mut draw_row = |ui: &mut egui::Ui,
                                                a: (Icon, &str, &str, bool, WelcomeAction),
                                                b: (Icon, &str, &str, bool, WelcomeAction)| {
                                if two_col {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = gap;
                                        if welcome_action_tile(ui, tile_w, a.0, a.1, a.2, a.3) {
                                            chosen = Some(a.4);
                                        }
                                        if welcome_action_tile(ui, tile_w, b.0, b.1, b.2, b.3) {
                                            chosen = Some(b.4);
                                        }
                                    });
                                } else {
                                    if welcome_action_tile(ui, tile_w, a.0, a.1, a.2, a.3) {
                                        chosen = Some(a.4);
                                    }
                                    ui.add_space(8.0);
                                    if welcome_action_tile(ui, tile_w, b.0, b.1, b.2, b.3) {
                                        chosen = Some(b.4);
                                    }
                                }
                            };
                            draw_row(
                                ui,
                                (
                                    Icon::Open,
                                    "Open APK / DEX…",
                                    "Inspect .apk, .xapk, .apks, or .dex",
                                    !busy,
                                    WelcomeAction::Apk,
                                ),
                                (
                                    Icon::Folder,
                                    "Open Saved Project…",
                                    "Resume a cached .rdxproj bundle",
                                    !busy,
                                    WelcomeAction::Project,
                                ),
                            );
                            ui.add_space(8.0);
                            draw_row(
                                ui,
                                (
                                    Icon::Plugin,
                                    "Manage Plugins",
                                    "WebView, Intent & dependency audits",
                                    true,
                                    WelcomeAction::Plugins,
                                ),
                                (
                                    Icon::Settings,
                                    "Preferences",
                                    "Themes, code fonts & fallback engine",
                                    true,
                                    WelcomeAction::Preferences,
                                ),
                            );
                        }

                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(10.0);

                        let (k_open, k_search, k_find, k_nav) = if cfg!(target_os = "macos") {
                            ("Cmd+O", "Cmd+Shift+F", "Cmd+F", "Opt+Left/Right")
                        } else {
                            ("Ctrl+O", "Ctrl+Shift+F", "Ctrl+F", "Alt+Left/Right")
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(12.0, 6.0);
                            shortcut_chip(ui, k_open, "Open");
                            shortcut_chip(ui, k_search, "Code Search");
                            shortcut_chip(ui, k_find, "Find");
                            shortcut_chip(ui, k_nav, "History");
                        });

                        if project.is_none() {
                            ui.add_space(10.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    egui::RichText::new(
                                        "Tip: Drag and drop an APK, XAPK, DEX, or .rdxproj onto this window to open it.",
                                    )
                                    .size(11.0)
                                    .color(ui.visuals().weak_text_color()),
                                );
                            });
                        }
                        });
                    });

                let cr = frame_resp.response.rect;
                let rounding = egui::CornerRadius::same(12);
                ui.painter().set(
                    bg_idx,
                    egui::Shape::Vec(vec![
                        egui::Shape::rect_filled(
                            cr.translate(egui::vec2(0.0, 3.0)),
                            rounding,
                            egui::Color32::from_black_alpha(if dark { 95 } else { 22 }),
                        ),
                        egui::Shape::rect_filled(cr, rounding, ui.visuals().window_fill),
                        egui::Shape::rect_stroke(
                            cr,
                            rounding,
                            egui::Stroke::new(
                                1.0_f32,
                                ui.visuals().widgets.noninteractive.bg_stroke.color,
                            ),
                            egui::StrokeKind::Inside,
                        ),
                    ]),
                );
            });
            ui.add_space(24.0);
        });

    chosen
}

fn restored_interface_theme(settings: &Settings) -> egui::ThemePreference {
    match settings.interface_theme.as_str() {
        "light" => egui::ThemePreference::Light,
        "dark" => egui::ThemePreference::Dark,
        _ => egui::ThemePreference::System,
    }
}
fn restored_code_theme(settings: &Settings) -> CodeTheme {
    CodeTheme::from_preference(&settings.code_theme).unwrap_or_default()
}
fn snapshot_preferences(
    ctx: &egui::Context,
    theme: CodeTheme,
    font_size: f32,
    code_font: CodeFont,
    word_wrap: bool,
    search: SearchPreferences,
    usages_keep_open: bool,
) -> Settings {
    Settings {
        alternate_fallback: rdx::alternate_source::FallbackEngine::None,
        interface_theme: match ctx.options(|options| options.theme_preference) {
            egui::ThemePreference::System => "system",
            egui::ThemePreference::Light => "light",
            egui::ThemePreference::Dark => "dark",
        }
        .into(),
        code_theme: theme.preference_key().into(),
        font_size,
        code_font: code_font.preference_key().into(),
        word_wrap,
        usages_keep_open,
        tabs_auto_hide: false,
        menu_auto_hide: false,
        search_workers: 0,
        background_indexing: true,
        search_keep_open: search.keep_open,
        search,
    }
}

/// Drag control for the Code search pool: `0` reads "Auto"; explicit counts run
/// from one worker to the machine's cores, within the pool bound.
pub(crate) fn search_workers_control(workers: &mut usize) -> egui::DragValue<'_> {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    egui::DragValue::new(workers)
        .range(0..=cores.min(search::MAX_WORKERS))
        .speed(0.05)
        .custom_formatter(|value, _| format_workers(value))
        .custom_parser(parse_workers)
}

/// Text shown by the workers control: zero reads "Auto".
fn format_workers(value: f64) -> String {
    if value == 0.0 {
        "Auto".to_owned()
    } else {
        format!("{value:.0}")
    }
}

/// Typed input for the workers control: "auto" (any case) means zero.
fn parse_workers(text: &str) -> Option<f64> {
    let text = text.trim();
    if text.eq_ignore_ascii_case("auto") {
        Some(0.0)
    } else {
        text.parse::<f64>().ok()
    }
}

/// Status line for a running scan: "Searching project · 8 workers".
/// A scan that stopped at the result limit, and the query it belongs to.
struct SearchContinuation {
    query: SearchQuery,
    resume: search::SearchResume,
}

fn searching_status(workers: usize) -> String {
    format!(
        "Searching project · {workers} worker{}",
        if workers == 1 { "" } else { "s" }
    )
}

#[cfg(test)]
mod settings_tests {
    #[test]
    fn large_apk_choice_is_scoped_to_current_path_and_requires_explicit_retry() {
        use rdx::load_limits::{LoadLimitExceeded, LoadLimits, LoadResource};
        let mut app = navigation_test_app();
        let ctx = egui::Context::default();
        app.path = Some(PathBuf::from("/tmp/large.apk"));
        app.loading_project = true;
        app.tx
            .send(Event::LoadLimit(
                app.generation,
                LoadLimitExceeded {
                    resource: LoadResource::Classes,
                    limit: 250000,
                    required_at_least: 250001,
                },
            ))
            .unwrap();
        app.tx
            .send(Event::Opened(
                app.generation,
                Err("Class limit exceeded".into()),
            ))
            .unwrap();
        app.events(&ctx);
        assert!(app.load_retry.is_some());
        assert_eq!(app.loading_limits, LoadLimits::Standard);
        assert!(!app.loading_project);
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 820.0),
            )),
            ..Default::default()
        };
        let _ = ctx.run(input(), |ctx| app.load_limit_prompt(ctx));
        let output = ctx.run(input(), |ctx| app.load_limit_prompt(ctx));
        fn labels(s: &egui::epaint::Shape, out: &mut String) {
            match s {
                egui::epaint::Shape::Text(t) => out.push_str(t.galley.text()),
                egui::epaint::Shape::Vec(v) => {
                    for s in v {
                        labels(s, out)
                    }
                }
                _ => {}
            }
        }
        let mut text = String::new();
        for s in output.shapes {
            labels(&s.shape, &mut text);
        }
        assert!(text.contains("Retry with higher limits"), "{text}");
        assert!(text.contains("2 GiB"), "{text}");
        assert_eq!(
            app.loading_limits,
            LoadLimits::Standard,
            "rendering the prompt never opts in"
        );
        app.loading_limits = LoadLimits::Large;
        assert_eq!(
            app.limits_for_path(std::path::Path::new("/tmp/large.apk")),
            LoadLimits::Large
        );
        assert_eq!(
            app.limits_for_path(std::path::Path::new("/tmp/different.apk")),
            LoadLimits::Standard
        );
        app.stop();
        assert!(app.load_retry.is_none());
    }
    #[test]
    fn stale_limit_errors_and_malformed_inputs_do_not_offer_retry() {
        let mut app = navigation_test_app();
        let ctx = egui::Context::default();
        app.loading_project = true;
        app.tx
            .send(Event::LoadLimit(
                app.generation + 1,
                rdx::load_limits::LoadLimitExceeded {
                    resource: rdx::load_limits::LoadResource::Classes,
                    limit: 250000,
                    required_at_least: 250001,
                },
            ))
            .unwrap();
        app.tx
            .send(Event::Opened(app.generation, Err("Malformed DEX".into())))
            .unwrap();
        app.events(&ctx);
        assert!(app.load_retry.is_none());
    }
    #[test]
    fn indexing_banner_survives_navigation_status_and_has_no_guessed_percentage() {
        let mut app = navigation_test_app();
        app.loading_project = true;
        app.busy = false; // Other UI work must not hide project loading.
        app.status = "Asset ready".into();
        app.menu_auto_hide = true;
        app.path = Some(PathBuf::from("/tmp/example.apk"));
        app.loading_started = Some(std::time::Instant::now());
        app.loading_stage = "Reading classes and resources…";
        let ctx = egui::Context::default();
        let output = ctx.run(egui::RawInput::default(), |ctx| app.indexing_banner(ctx));
        fn labels(shape: &egui::epaint::Shape, out: &mut String) {
            match shape {
                egui::epaint::Shape::Text(t) => out.push_str(t.galley.text()),
                egui::epaint::Shape::Vec(v) => {
                    for s in v {
                        labels(s, out)
                    }
                }
                _ => {}
            }
        }
        let mut text = String::new();
        for shape in output.shapes {
            labels(&shape.shape, &mut text);
        }
        assert!(text.contains("Indexing project · example.apk"), "{text}");
        assert!(text.contains("Reading classes and resources"), "{text}");
        assert!(text.contains("elapsed"), "{text}");
        assert!(!text.contains('%'), "{text}");
        app.loading_project = false;
        let output = ctx.run(egui::RawInput::default(), |ctx| app.indexing_banner(ctx));
        let mut text = String::new();
        for shape in output.shapes {
            labels(&shape.shape, &mut text);
        }
        assert!(!text.contains("Indexing project"), "{text}");
    }

    #[test]
    fn indexing_stage_updates_ignore_old_projects_and_completed_loads() {
        let mut app = navigation_test_app();
        let ctx = egui::Context::default();
        app.loading_project = true;
        app.loading_stage = "Opening package…";
        app.tx
            .send(Event::IndexingStage(
                app.generation.wrapping_add(1),
                "stale",
            ))
            .unwrap();
        app.events(&ctx);
        assert_eq!(app.loading_stage, "Opening package…");
        app.tx
            .send(Event::IndexingStage(
                app.generation,
                "Reading classes and resources…",
            ))
            .unwrap();
        app.events(&ctx);
        assert_eq!(app.loading_stage, "Reading classes and resources…");
        app.loading_project = false;
        app.tx
            .send(Event::IndexingStage(app.generation, "late"))
            .unwrap();
        app.events(&ctx);
        assert_eq!(app.loading_stage, "Reading classes and resources…");
    }

    #[test]
    fn mcp_panel_exposes_controls_without_starting_a_service() {
        let mut app = navigation_test_app();
        app.show_mcp = true;
        app.path = Some(PathBuf::from("/tmp/failed.apk"));
        let ctx = egui::Context::default();
        let mut labels = String::new();
        for _ in 0..2 {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1280.0, 820.0),
                    )),
                    ..Default::default()
                },
                |ctx| app.mcp_panel(ctx),
            );
            for shape in output.shapes {
                if let egui::Shape::Text(text) = shape.shape {
                    labels.push_str(&text.galley.job.text);
                    labels.push('\n');
                }
            }
        }
        assert!(labels.contains("MCP Server"), "{labels}");
        assert!(labels.contains("Start server"), "{labels}");
        assert!(labels.contains("Copy MCP client configuration"), "{labels}");
        assert!(
            labels.contains("Project loading did not complete"),
            "{labels}"
        );
        assert!(app.mcp_server.is_none());
    }

    #[test]
    fn decoded_manifest_preview_still_needs_resource_resolution() {
        let preview = rdx::apk::Preview::Text {
            text: "<manifest/>".into(),
            syntax: "xml".into(),
            note: None,
        };
        assert!(super::xml_preview_needs_resolution(
            "AndroidManifest.xml",
            &preview
        ));
        assert!(super::xml_preview_needs_resolution(
            "splits/feature_chat/AndroidManifest.xml",
            &preview
        ));
        assert!(super::xml_preview_needs_resolution(
            "splits/config.en/res/values/strings.xml",
            &preview
        ));
        assert!(super::xml_preview_needs_resolution(
            "res/layout/main.xml",
            &preview
        ));
        assert!(!super::xml_preview_needs_resolution("notes.txt", &preview));
        let fallback = rdx::apk::Preview::Text {
            text: "<manifest/>".into(),
            syntax: "xml".into(),
            note: Some("Android XML decode failed. Showing archive preview.".into()),
        };
        assert!(!super::xml_preview_needs_resolution(
            "AndroidManifest.xml",
            &fallback
        ));
    }

    use super::*;
    #[test]
    fn summary_markdown_preserves_escaped_values() {
        let markdown = "# Manifest summary\n| Field | Value |\n| --- | --- |\n| Label | Literal \\<br\\> \\| \\`code\\`<br>next |\n    # still code\n";
        let doc = SummaryDocument::new(markdown.into());
        assert!(
            matches!(&doc.blocks[1], SummaryBlock::Row(key, val) if key == "Label" && val == "Literal <br> | `code`\nnext")
        );
        assert!(matches!(&doc.blocks[2], SummaryBlock::Code(line) if line == "# still code"));
    }
    #[test]
    #[ignore = "Set RDX_ZOOM_APK to the Zoom APK"]
    fn manifest_resources_resolve_before_and_after_index_ready() {
        let fixture = PathBuf::from(std::env::var_os("RDX_ZOOM_APK").unwrap());
        for manifest_first in [false, true] {
            let ctx = egui::Context::default();
            let archive = Arc::new(Archive::open(&fixture).unwrap());
            let index = archive
                .entries
                .iter()
                .find(|e| e.path == "AndroidManifest.xml")
                .unwrap()
                .index;
            let preview = archive.preview(index).unwrap();
            assert!(matches!(preview, Preview::Text { .. }));
            let snapshot = ProjectSnapshot::open(&fixture).unwrap();
            let mut app = navigation_test_app();
            app.archive = Some(archive);
            if manifest_first {
                app.tx
                    .send(Event::Asset(0, index, Ok(preview.clone())))
                    .unwrap();
                app.events(&ctx);
                assert_eq!(app.tabs.len(), 1);
            }
            app.tx.send(Event::Opened(0, Ok(snapshot))).unwrap();
            app.events(&ctx);
            if !manifest_first {
                app.tx.send(Event::Asset(0, index, Ok(preview))).unwrap();
                app.events(&ctx);
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while app.busy && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
                app.events(&ctx);
            }
            assert!(!app.busy, "resource refresh did not finish");
            assert_eq!(app.tabs.len(), 1);
            assert!(app.history.is_empty());
            let Content::Text(document) = &app.tabs[app.selected].content else {
                panic!("missing manifest")
            };
            assert!(
                document
                    .text()
                    .contains("@us.zoom.videomeetings:style/ZMTheme.MainWindow")
            );
            assert!(
                document
                    .resource_links()
                    .iter()
                    .any(|link| link.label.starts_with("resource://7f1306f1"))
            );
            let offset = document
                .text()
                .find("com.zipow.videobox.IMActivity")
                .unwrap();
            assert!(
                document
                    .link_at(document.text()[..offset].chars().count())
                    .is_some()
            );
        }
    }

    #[test]
    fn search_worker_panic_returns_engine_and_allows_next_search() {
        let ctx = egui::Context::default();
        let mut app = navigation_test_app();
        let mut engine = NativeEngine::start().unwrap();
        let project = engine
            .open(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk"))
            .unwrap();
        app.project = Some(Arc::new(project));
        app.search.begin();
        app.busy = true;
        app.search_cancel = Some(Arc::new(AtomicBool::new(true)));
        let result = search_worker_result(|| panic!("synthetic cleanup failure"));
        assert!(result.is_err());
        app.tx
            .send(Event::SearchDone(
                app.generation,
                app.search_id,
                engine,
                result,
            ))
            .unwrap();
        app.events(&ctx);
        assert!(!app.busy);
        assert!(!app.search.running);
        assert!(app.search_cancel.is_none());
        assert!(app.engine.is_some());
        assert!(app.search.status.contains("synthetic cleanup failure"));
        app.start_search(
            SearchQuery {
                text: "Target".into(),
                classes: true,
                code: false,
                ..Default::default()
            },
            &ctx,
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while app.search.running && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
            app.events(&ctx);
        }
        assert!(!app.search.running);
        assert!(!app.busy);
        assert!(!app.search.results.is_empty());
    }

    #[test]
    fn app_icon_resets_and_ignores_previous_project_results() {
        let ctx = egui::Context::default();
        let mut app = navigation_test_app();
        let icon = image::RgbaImage::from_pixel(48, 48, image::Rgba([10, 20, 30, 255]));
        app.tx
            .send(Event::AppIcon(app.generation, icon.clone()))
            .unwrap();
        app.events(&ctx);
        assert!(app.application_icon.is_some());
        let previous = app.generation;
        app.stop();
        assert!(app.application_icon.is_none());
        app.tx.send(Event::AppIcon(previous, icon)).unwrap();
        app.events(&ctx);
        assert!(app.application_icon.is_none());
    }

    #[test]
    fn shared_project_survives_busy_worker_and_stale_open_cannot_replace_it() {
        let ctx = egui::Context::default();
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let snapshot = ProjectSnapshot::open(&path).unwrap();
        let class = snapshot.project().classes[0].clone();
        let mut app = navigation_test_app();
        app.tx.send(Event::Opened(0, Ok(snapshot.clone()))).unwrap();
        app.events(&ctx);
        let mut worker = app.engine.take().unwrap();
        app.busy = true;
        let shared = app.shared_project.as_ref().unwrap();
        assert!(std::ptr::eq(
            shared.engine().dex_class(&class).unwrap(),
            worker.dex_class(&class).unwrap()
        ));
        assert!(!worker.decompile(&class).unwrap().is_empty());
        app.stop();
        assert!(app.shared_project.is_none());
        app.tx.send(Event::Opened(0, Ok(snapshot))).unwrap();
        app.events(&ctx);
        assert!(
            app.shared_project.is_none(),
            "Stale loader restored the old project"
        );
        assert!(app.engine.is_none());
        let next = ProjectSnapshot::open(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello.apk"),
        )
        .unwrap();
        let classes = next.project().classes.clone();
        app.tx
            .send(Event::Opened(app.generation, Ok(next)))
            .unwrap();
        app.events(&ctx);
        assert_eq!(
            app.shared_project.as_ref().unwrap().project().classes,
            classes
        );
    }

    #[test]
    fn memory_paging_keeps_open_tabs_bookmarks_and_active_source() {
        let mut app = navigation_test_app();
        for i in 0..12 {
            app.push_tab(sample_tab(i, 128 * 1024)).unwrap();
        }
        app.tabs[0].pinned = true;
        app.tabs[1].bookmarked = true;
        let selected = app.selected;
        let before = app.tabs.iter().map(Tab::source_bytes).sum::<usize>();
        app.trim_tab_sources(256 * 1024);
        let after = app.tabs.iter().map(Tab::source_bytes).sum::<usize>();
        assert!(after < before / 4);
        assert_eq!(app.tabs.len(), 12);
        assert_eq!(app.selected, selected);
        assert!(app.tabs[0].pinned && app.tabs[1].bookmarked);
        for tab in &app.tabs {
            assert_eq!(tab.text().unwrap().len(), 128 * 1024);
        }
    }

    #[test]
    #[ignore = "Explicit 192 MiB inactive-tab paging measurement"]
    fn memory_large_tab_paging_measurement() {
        let mut app = navigation_test_app();
        for i in 0..24 {
            app.push_tab(sample_tab(i, 8 * 1024 * 1024)).unwrap();
        }
        let before = app.tabs.iter().map(Tab::source_bytes).sum::<usize>();
        let started = std::time::Instant::now();
        app.trim_tab_sources(32 * 1024 * 1024);
        let seconds = started.elapsed().as_secs_f64();
        let after = app.tabs.iter().map(Tab::source_bytes).sum::<usize>();
        assert!(before >= 192 * 1024 * 1024);
        assert!(after <= 32 * 1024 * 1024);
        assert_eq!(app.tabs.len(), 24);
        assert_eq!(app.selected, 23);
        for tab in &app.tabs {
            let text = tab.text().unwrap();
            assert_eq!(text.len(), 8 * 1024 * 1024);
            assert!(text.bytes().all(|b| b == b'x'));
        }
        println!(
            "paging_measurement: {}",
            serde_json::json!({
                "before_source_heap_bytes": before,
                "after_source_heap_bytes": after,
                "tabs_preserved": app.tabs.len(), "seconds": seconds,
                "all_source_bytes_verified": true
            })
        );
    }

    fn navigation_test_app() -> App {
        let (tx, rx) = mpsc::channel();
        App {
            source_policies: Default::default(),
            alternate_fallback: rdx::alternate_source::FallbackEngine::None,
            render_recovery: Default::default(),
            toolbar_icon: None,
            application_icon: None,
            package_name: None,
            mcp_server: None,
            show_mcp: false,
            mcp_error: String::new(),
            mcp_auto_start: false,
            search: SearchWindow::default(),
            source_cancel: None,
            usages: UsagesWindow::default(),
            call_graph: crate::call_graph_window::CallGraphWindow::default(),
            call_graph_id: 0,
            usages_cancel: None,
            usage_index: None,
            usages_id: 0,
            search_cache: Arc::new(Mutex::new(search::SearchCache::default())),
            search_cancel: None,
            search_id: 0,
            search_continuation: None,
            search_query: SearchQuery::default(),
            pending_search_metadata: Vec::new(),
            interactive_requests: Arc::new(Mutex::new(Vec::new())),
            preferences_window: Default::default(),
            about_window: Default::default(),
            settings_store: SettingsStore::new(),
            search_workers: 0,
            background_indexing: false,
            background_indexer: None,
            last_preferences: Settings::default(),
            tx,
            rx,
            generation: 0,
            engine: None,
            shared_project: None,
            project: None,
            archive: None,
            tree: Node::default(),
            asset_grouping: AssetGrouping::default(),
            path: None,
            initial: None,
            busy: false,
            loading_project: false,
            loading_started: None,
            loading_stage: "Opening package…",
            loading_limits: Default::default(),
            load_retry: None,
            asset_busy: false,
            export_busy: false,
            pending_dialog: None,
            next_dialog_id: 0,
            status: String::new(),
            filter: String::new(),
            tabs: Vec::new(),
            selected: 0,
            revealed_tab: None,
            tabs_auto_hide: false,
            menu_auto_hide: false,
            menu_hovered: false,
            menu_height: 48.0,
            tabs_hovered: false,
            #[cfg(test)]
            tab_ui_controls: Vec::new(),
            history: Vec::new(),
            future: Vec::new(),
            pending_history: None,
            cancelled_history: None,
            deferred_target: None,
            navigation_serial: 0,
            theme: CodeTheme::Ocean,
            font_size: 14.0,
            code_font: CodeFont::default(),
            word_wrap: false,
            bundled_plugins: BundledPlugins::default(),
            show_plugins: false,
            plugin_busy: false,
            plugin_output: String::new(),
            plugin_output_context: None,
            plugin_export: None,
            project_plugins: Arc::default(),
            plugin_analysis_id: None,
            plugin_page: 0,
            plugin_arguments: Default::default(),
            plugin_results: Default::default(),
            diagnostics: Vec::new(),
            screenshot: crate::screenshot::RegionCapture::Idle,
            screenshot_remapped_primary: false,
            memory_bytes: None,
            memory_sampled_at: std::time::Instant::now(),
            project_dir: None,
            project_copy_apk: true,
            project_version_notice: None,
            pending_project_restore: None,
            missing_project_apk: None,
            save_project_modal: None,
            project_save_task: None,
        }
    }

    #[test]
    fn plugin_manager_starts_collapsed_and_keeps_options_per_plugin() {
        let temp = tempfile::tempdir().unwrap();
        for id in ["Guard", "Other"] {
            std::fs::write(temp.path().join(format!("{id}.json")),serde_json::json!({
                "protocol":2,"id":id,"name":id,"executable":"must-not-run","capability":"project.analyze",
                "description":"Analyze one selected method.",
                "input_schema":{"type":"object","properties":{"method_id":{"type":"string","minLength":1}},"required":["method_id"],"additionalProperties":false},
                "examples":[{"label":"Target method","arguments":{"method_id":"sample.Hello.answer()I"}}]
            }).to_string()).unwrap();
        }
        let mut app = navigation_test_app();
        app.project_plugins = Arc::new(rdx::plugin_analysis::Controller::with_plugin_directory(
            temp.path().to_owned(),
        ));
        let ctx = egui::Context::default();
        let render = |app: &mut App, time, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 1000.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| app.plugin_manager_contents(ctx),
            )
        };
        let labels = |output: &egui::FullOutput| {
            output
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) => Some(t.galley.job.text.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        render(&mut app, 0.0, vec![]);
        let closed = render(&mut app, 0.1, vec![]);
        assert!(!labels(&closed).iter().any(|text| text == "Run analysis"));
        assert!(app.plugin_arguments.is_empty());
        let click = |app: &mut App, output: &egui::FullOutput, label: &str, time: f64| {
            let point = output
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) if t.galley.job.text == label => {
                        Some(t.pos + t.galley.rect.center().to_vec2())
                    }
                    _ => None,
                })
                .unwrap();
            render(
                app,
                time,
                vec![
                    egui::Event::PointerMoved(point),
                    egui::Event::PointerButton {
                        pos: point,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            render(
                app,
                time + 0.1,
                vec![egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
            render(app, time + 0.5, vec![])
        };
        let opened = click(&mut app, &closed, "Guard", 0.2);
        let text = labels(&opened);
        assert!(text.iter().any(|s| s == "Required options (JSON)"));
        assert!(
            text.iter()
                .any(|s| s.contains("missing required field method_id"))
        );
        assert!(text.iter().any(|s| s == "Example: Target method"));
        assert_eq!(
            text.iter().filter(|s| s.as_str() == "Run analysis").count(),
            1
        );
        app.plugin_arguments.insert(
            "Guard".into(),
            "{\"method_id\":\"sample.Hello.answer()I\"}".into(),
        );
        let other = click(&mut app, &opened, "Other", 1.0);
        assert_eq!(
            labels(&other)
                .iter()
                .filter(|s| s.as_str() == "Run analysis")
                .count(),
            2
        );
        assert_eq!(app.plugin_arguments["Other"], "{}");
        assert!(app.plugin_arguments["Guard"].contains("sample.Hello"));
        assert!(
            app.project_plugins.list()["analyses"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(!app.plugin_busy);
    }

    #[test]
    fn plugin_query_navigation_preserves_filters_and_restores_view_offsets() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("plugin.json"),serde_json::json!({"protocol":2,"id":"paged","name":"Paged","executable":temp.path().join("does-not-exist"),"capability":"project.analyze","input_schema":{"type":"object","properties":{"offset":{"type":"integer"},"package_prefix":{"type":"string"}},"additionalProperties":false}}).to_string()).unwrap();
        let mut app = navigation_test_app();
        let snapshot = ProjectSnapshot::open(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello.apk"),
        )
        .unwrap();
        let hash = snapshot.apk_sha256().to_owned();
        app.shared_project = Some(snapshot);
        app.project_plugins = Arc::new(rdx::plugin_analysis::Controller::with_plugin_directory(
            temp.path().to_owned(),
        ));
        app.plugin_arguments.insert(
            "paged".into(),
            "{\"package_prefix\":\"edited.but.not.run\"}".into(),
        );
        app.plugin_page = 25;
        app.plugin_results.previous_offsets = vec![0];
        let ctx = egui::Context::default();
        let page = serde_json::json!({"plugin_id":"paged","arguments":{"package_prefix":"original.filter"},"query_page":{"offset":0},"next_query_arguments":{"package_prefix":"original.filter","offset":40}});
        app.navigate_plugin_query(&page, false, &ctx);
        assert_eq!(app.plugin_page, 0);
        assert_eq!(app.plugin_results.query_history.len(), 1);
        let id = app.plugin_analysis_id.clone().unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let failed = loop {
            let result = app.project_plugins.get(&id, &hash, 0, 25, false).unwrap();
            if result["status"] != "running" {
                break result;
            }
            assert!(std::time::Instant::now() < until);
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(failed["arguments"]["package_prefix"], "original.filter");
        app.navigate_plugin_query(&failed, true, &ctx);
        assert_eq!(app.plugin_page, 25);
        assert_eq!(app.plugin_results.previous_offsets, vec![0]);
        assert!(app.plugin_results.query_history.is_empty());
        let restored = app
            .project_plugins
            .get(
                app.plugin_analysis_id.as_ref().unwrap(),
                &hash,
                0,
                25,
                false,
            )
            .unwrap();
        assert_eq!(restored["arguments"]["offset"], 0);
        assert_eq!(restored["arguments"]["package_prefix"], "original.filter");
        let mut invalid = page;
        invalid["next_query_arguments"]["unexpected"] = serde_json::json!(true);
        app.navigate_plugin_query(&invalid, false, &ctx);
        assert_eq!(app.plugin_page, 25);
        assert!(app.plugin_results.query_history.is_empty());
        assert!(app.plugin_results.paging_error.is_some());
        app.stop();
        assert!(app.plugin_results.query_history.is_empty());
        assert!(app.plugin_analysis_id.is_none());
    }

    #[test]
    fn dialog_cancel_releases_guard_and_rejects_overlap() {
        let mut app = navigation_test_app();
        let id = app.begin_dialog().unwrap();
        assert!(app.begin_dialog().is_none());
        app.tx
            .send(Event::Dialog(app.generation, id, DialogResult::Open(None)))
            .unwrap();
        app.events(&egui::Context::default());
        assert_eq!(app.pending_dialog, None);
        assert!(app.begin_dialog().is_some());
    }

    #[test]
    fn plugin_export_dialog_cancel_and_stale_project_do_not_write_files() {
        let mut app = navigation_test_app();
        let temp = tempfile::tempdir().unwrap();
        let request = || {
            Box::new(PluginExportRequest {
                plan: rdx::plugin_analysis::ExportPlan::from_source(
                    serde_json::json!({"plugin_id":"test","arguments":{}}),
                    serde_json::json!({"value":1}),
                ),
                snapshot: None,
            })
        };
        let id = app.begin_dialog().unwrap();
        app.tx
            .send(Event::Dialog(
                app.generation,
                id,
                DialogResult::PluginExport(request(), None),
            ))
            .unwrap();
        app.events(&egui::Context::default());
        assert!(app.pending_dialog.is_none());
        assert!(app.plugin_export.is_none());
        assert_eq!(
            app.plugin_results.export_status.as_ref().unwrap()["status"],
            "cancelled"
        );
        let id = app.begin_dialog().unwrap();
        let old = app.generation;
        app.generation += 1;
        let out = temp.path().join("should-not-exist.json");
        app.tx
            .send(Event::Dialog(
                old,
                id,
                DialogResult::PluginExport(request(), Some(out.clone())),
            ))
            .unwrap();
        app.events(&egui::Context::default());
        assert!(!out.exists());
        assert!(app.plugin_export.is_none());
    }
    #[test]
    fn screenshot_save_cancel_releases_dialog_guard() {
        let mut app = navigation_test_app();
        let id = app.begin_dialog().unwrap();
        app.tx
            .send(Event::Dialog(
                app.generation,
                id,
                DialogResult::Screenshot(None),
            ))
            .unwrap();
        app.events(&egui::Context::default());
        assert_eq!(app.pending_dialog, None);
        assert_eq!(app.status, "Screenshot cancelled");
        assert!(app.begin_dialog().is_some());
    }
    #[test]
    fn region_screenshot_gives_up_when_the_renderer_never_replies() {
        use crate::screenshot::RegionCapture;
        let (mut app, _, _) = history_fixture();
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0));
        let frame = |app: &mut App, time, events| {
            ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(screen),
                    modifiers: egui::Modifiers::COMMAND,
                    events,
                    ..Default::default()
                },
                |ctx| {
                    app.region_screenshot(ctx, Some(screen));
                },
            )
        };
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::COMMAND,
        };
        frame(
            &mut app,
            0.0,
            vec![
                egui::Event::PointerMoved(egui::pos2(100.0, 100.0)),
                button(egui::pos2(100.0, 100.0), true),
            ],
        );
        frame(
            &mut app,
            0.1,
            vec![
                egui::Event::PointerMoved(egui::pos2(300.0, 250.0)),
                button(egui::pos2(300.0, 250.0), false),
            ],
        );
        assert!(matches!(app.screenshot, RegionCapture::Pending { .. }));
        // Still waiting shortly after; the caption stays up.
        frame(&mut app, 1.0, Vec::new());
        assert!(matches!(app.screenshot, RegionCapture::Pending { .. }));
        frame(&mut app, 3.0, Vec::new());
        assert_eq!(app.screenshot, RegionCapture::Idle);
        assert_eq!(
            app.status,
            "Screenshot capture is not supported by this renderer"
        );
    }

    #[test]
    fn region_screenshot_works_without_an_active_document() {
        use crate::screenshot::RegionCapture;
        let mut app = navigation_test_app();
        assert!(app.tabs.is_empty());
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0));
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::COMMAND,
        };
        let frame = |app: &mut App, time, events| {
            ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(screen),
                    modifiers: egui::Modifiers::COMMAND,
                    events,
                    ..Default::default()
                },
                |ctx| {
                    app.region_screenshot(ctx, None);
                },
            )
        };
        frame(&mut app, 0.0, vec![button(egui::pos2(15.0, 20.0), true)]);
        assert!(matches!(app.screenshot, RegionCapture::Dragging { .. }));
        let output = frame(&mut app, 0.1, vec![button(egui::pos2(300.0, 250.0), false)]);
        assert!(matches!(
            app.screenshot,
            RegionCapture::Pending { caption: None, .. }
        ));
        let request = output
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .unwrap()
            .commands
            .iter()
            .find_map(|command| match command {
                egui::ViewportCommand::Screenshot(user_data) => user_data
                    .data
                    .as_ref()
                    .and_then(|data| data.downcast_ref::<crate::screenshot::Request>().cloned()),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            request.rect,
            egui::Rect::from_min_max(egui::pos2(15.0, 20.0), egui::pos2(300.0, 250.0))
        );
        assert_eq!(request.stem, "RDX-screenshot");
    }

    #[test]
    fn region_screenshot_requests_capture_and_crops_reply() {
        use crate::screenshot::RegionCapture;
        let (mut app, _, _) = history_fixture();
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0));
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::COMMAND,
        };
        let frame = |app: &mut App, time, events, modifiers| {
            let mut captured = None;
            let output = ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(screen),
                    modifiers,
                    events,
                    ..Default::default()
                },
                |ctx| captured = app.region_screenshot(ctx, Some(screen)),
            );
            (captured, output)
        };
        // Without the modifier the right button is left to the context menu.
        frame(
            &mut app,
            0.0,
            vec![
                egui::Event::PointerMoved(egui::pos2(100.0, 100.0)),
                egui::Event::PointerButton {
                    pos: egui::pos2(100.0, 100.0),
                    button: egui::PointerButton::Secondary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            egui::Modifiers::NONE,
        );
        assert_eq!(app.screenshot, RegionCapture::Idle);
        frame(
            &mut app,
            0.1,
            vec![egui::Event::PointerButton {
                pos: egui::pos2(100.0, 100.0),
                button: egui::PointerButton::Secondary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
            egui::Modifiers::NONE,
        );
        // Modifier + right press starts a drag anchored at the pointer.
        frame(
            &mut app,
            0.2,
            vec![
                egui::Event::PointerMoved(egui::pos2(100.0, 100.0)),
                button(egui::pos2(100.0, 100.0), true),
            ],
            egui::Modifiers::COMMAND,
        );
        assert_eq!(
            app.screenshot,
            RegionCapture::Dragging {
                anchor: egui::pos2(100.0, 100.0)
            }
        );
        // Dragging draws the live selection overlay with its pixel size.
        let (captured, output) = frame(
            &mut app,
            0.3,
            vec![egui::Event::PointerMoved(egui::pos2(300.0, 250.0))],
            egui::Modifiers::COMMAND,
        );
        assert!(captured.is_none());
        assert!(matches!(app.screenshot, RegionCapture::Dragging { .. }));
        let labels: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.job.text.clone()),
                _ => None,
            })
            .collect();
        assert!(labels.iter().any(|l| l == "200 × 150 px"), "{labels:?}");
        // Release requests a frame capture tagged with the selection.
        let (captured, output) = frame(
            &mut app,
            0.4,
            vec![button(egui::pos2(300.0, 250.0), false)],
            egui::Modifiers::COMMAND,
        );
        assert!(captured.is_none());
        assert!(matches!(app.screenshot, RegionCapture::Pending { .. }));
        assert_eq!(app.status, "Capturing screenshot…");
        // The caption bar naming the class is painted from the release frame on.
        let texts = |output: &egui::FullOutput| -> Vec<String> {
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) => Some(text.galley.job.text.clone()),
                    _ => None,
                })
                .collect()
        };
        let captions = texts(&output);
        assert!(
            captions.iter().any(|c| c == "sample.Target"),
            "{captions:?}"
        );
        let request = output
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .unwrap()
            .commands
            .iter()
            .find_map(|command| match command {
                egui::ViewportCommand::Screenshot(user_data) => user_data
                    .data
                    .as_ref()
                    .and_then(|data| data.downcast_ref::<crate::screenshot::Request>().cloned()),
                _ => None,
            })
            .expect("screenshot command");
        // Selection plus the 22 pt caption bar below it.
        assert_eq!(
            request.rect,
            egui::Rect::from_min_max(egui::pos2(100.0, 100.0), egui::pos2(300.0, 272.0))
        );
        assert_eq!(request.stem, "sample.Target");
        // Unrelated screenshot replies are ignored; ours is cropped and handed back.
        let reply = |user_data| egui::Event::Screenshot {
            viewport_id: egui::ViewportId::ROOT,
            user_data,
            image: Arc::new(egui::ColorImage::new([800, 600], egui::Color32::RED)),
        };
        let (captured, output) = frame(
            &mut app,
            0.5,
            vec![reply(egui::UserData::default())],
            egui::Modifiers::NONE,
        );
        assert!(captured.is_none());
        assert!(matches!(app.screenshot, RegionCapture::Pending { .. }));
        // eframe reads the pixels a frame later, so the caption is still painted.
        let captions = texts(&output);
        assert!(
            captions.iter().any(|c| c == "sample.Target"),
            "{captions:?}"
        );
        let (captured, _) = frame(
            &mut app,
            0.6,
            vec![reply(egui::UserData::new(request))],
            egui::Modifiers::NONE,
        );
        let (image, stem) = captured.expect("cropped capture");
        assert_eq!(image.size, [200, 172]);
        assert_eq!(stem, "sample.Target");
        assert_eq!(app.screenshot, RegionCapture::Idle);
        assert!(
            app.pending_dialog.is_none(),
            "save dialog is the caller's job"
        );
        // A tiny drag is an accidental click and is dropped.
        frame(
            &mut app,
            0.7,
            vec![
                egui::Event::PointerMoved(egui::pos2(50.0, 50.0)),
                button(egui::pos2(50.0, 50.0), true),
            ],
            egui::Modifiers::COMMAND,
        );
        let (captured, output) = frame(
            &mut app,
            0.8,
            vec![
                egui::Event::PointerMoved(egui::pos2(52.0, 51.0)),
                button(egui::pos2(52.0, 51.0), false),
            ],
            egui::Modifiers::COMMAND,
        );
        assert!(captured.is_none());
        assert_eq!(app.screenshot, RegionCapture::Idle);
        assert!(
            output
                .viewport_output
                .get(&egui::ViewportId::ROOT)
                .is_none_or(|v| !v
                    .commands
                    .iter()
                    .any(|c| matches!(c, egui::ViewportCommand::Screenshot(_))))
        );
    }
    #[test]
    fn stale_dialog_result_cannot_act_or_clear_new_guard() {
        let mut app = navigation_test_app();
        let old_id = app.begin_dialog().unwrap();
        let old_generation = app.generation;
        app.stop();
        assert_eq!(app.pending_dialog, Some(old_id));
        app.status = "unchanged".into();
        app.tx
            .send(Event::Dialog(
                old_generation,
                old_id,
                DialogResult::Export(Target::File(0), Some(std::env::temp_dir())),
            ))
            .unwrap();
        app.events(&egui::Context::default());
        assert_eq!(app.pending_dialog, None);
        assert_eq!(app.status, "unchanged");
        assert!(!app.export_busy);
        let stale_open_id = app.begin_dialog().unwrap();
        let stale_open_generation = app.generation;
        app.stop();
        app.tx
            .send(Event::Dialog(
                stale_open_generation,
                stale_open_id,
                DialogResult::Open(Some(
                    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk"),
                )),
            ))
            .unwrap();
        app.events(&egui::Context::default());
        assert!(app.path.is_none());
        assert_eq!(app.pending_dialog, None);
        let new_id = app.begin_dialog().unwrap();
        app.tx
            .send(Event::Dialog(
                app.generation,
                old_id,
                DialogResult::Open(Some(
                    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk"),
                )),
            ))
            .unwrap();
        app.events(&egui::Context::default());
        assert_eq!(app.pending_dialog, Some(new_id));
        assert!(app.path.is_none());
        app.tx
            .send(Event::Dialog(
                app.generation,
                new_id,
                DialogResult::Plugin(None),
            ))
            .unwrap();
        app.events(&egui::Context::default());
        assert_eq!(app.pending_dialog, None);
    }
    #[test]
    fn archive_tree_survives_failed_dex_indexing() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let source = rdx::package_container::PackageContainer::open(&path).unwrap();
        let archive = Arc::new(Archive::from_prepared(source));
        let manifest = archive
            .entries
            .iter()
            .find(|entry| entry.path == "AndroidManifest.xml")
            .unwrap()
            .index;
        let mut app = navigation_test_app();
        app.tx.send(Event::Archive(0, archive)).unwrap();
        app.tx
            .send(Event::Opened(0, Err("DEX indexing failed".into())))
            .unwrap();
        app.events(&egui::Context::default());
        assert!(app.project.is_none());
        assert_eq!(
            app.entry_name(manifest).as_deref(),
            Some("AndroidManifest.xml")
        );
        assert!(app.tree.count > 0);
    }

    #[test]
    fn manifest_jump_and_back_work_before_after_loading_and_during_search_completion() {
        for manifest_first in [false, true] {
            for searching in [false, true] {
                let ctx = egui::Context::default();
                let fixture =
                    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
                let archive = Arc::new(Archive::open(&fixture).unwrap());
                let index = archive
                    .entries
                    .iter()
                    .find(|e| e.path == "AndroidManifest.xml")
                    .unwrap()
                    .index;
                let mut preview = archive.preview(index).unwrap();
                if let Preview::Text { text, .. } = &mut preview {
                    *text = text.replace("<application", "<!-- 🦀 -->\n<application");
                }
                let mut app = navigation_test_app();
                app.archive = Some(archive);
                let snapshot = ProjectSnapshot::open(&fixture).unwrap();
                if manifest_first {
                    app.tx
                        .send(Event::Asset(0, index, Ok(preview.clone())))
                        .unwrap();
                    app.events(&ctx);
                }
                app.tx.send(Event::Opened(0, Ok(snapshot))).unwrap();
                app.events(&ctx);
                if !manifest_first {
                    app.tx.send(Event::Asset(0, index, Ok(preview))).unwrap();
                    app.events(&ctx);
                }
                let Content::Text(document) = &app.tabs[app.selected].content else {
                    panic!("missing manifest")
                };
                let byte = document.text().find(".Target").unwrap();
                let position = document.text()[..byte].chars().count();
                let class = document
                    .link_at(position)
                    .expect("manifest link not attached")
                    .label
                    .clone();
                let origin = JumpLocation {
                    target: Target::File(index),
                    position,
                    source_hash: None,
                };
                let held_engine = if searching {
                    app.busy = true;
                    app.search_cancel = Some(Arc::new(AtomicBool::new(false)));
                    app.engine.take()
                } else {
                    None
                };
                app.navigate_manifest(class, origin.clone(), &ctx);
                if let Some(engine) = held_engine {
                    assert_eq!(
                        app.interactive_requests.lock().unwrap().len(),
                        1,
                        "manifest jump was dropped while search owned the engine"
                    );
                    // Search ends after its last interactive poll: the UI must
                    // still drain this final queued request when ownership returns.
                    app.tx
                        .send(Event::SearchDone(
                            0,
                            0,
                            engine,
                            Ok(search::SearchSummary::default()),
                        ))
                        .unwrap();
                    app.events(&ctx);
                    app.load_pending_search_metadata(&ctx);
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                loop {
                    app.events(&ctx);
                    if app.tabs[app.selected].target == Target::Class("sample.Target".into())
                        && app.engine.is_some()
                    {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "jump did not finish: {}",
                        app.status
                    );
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                assert_eq!(app.history.len(), 1);
                assert_eq!(app.history[0].target, origin.target);
                assert_eq!(app.history[0].position, position);
                app.go_back(&ctx);
                assert_eq!(app.tabs[app.selected].target, Target::File(index));
                assert!(app.history.is_empty());
                let Content::Text(document) = &app.tabs[app.selected].content else {
                    panic!("manifest lost")
                };
                assert_eq!(document.link_at(position).unwrap().label, "sample.Target");
                assert_eq!(app.future.len(), 1);
                app.go_forward(&ctx);
                assert_eq!(
                    app.tabs[app.selected].target,
                    Target::Class("sample.Target".into())
                );
                assert!(app.future.is_empty());
                assert_eq!(app.history.len(), 1);
                assert!(app.diagnostics.is_empty(), "{:?}", app.diagnostics);
            }
        }
    }

    fn sample_tab(index: usize, bytes: usize) -> Tab {
        Tab {
            manifest_view: None,
            pinned: false,
            bookmarked: false,
            loading_navigation: false,
            source_hash: None,
            target: Target::File(index),
            name: format!("assets/very-long-view-name-{index}.txt"),
            content: Content::Text(Box::new(CodeDocument::new("x".repeat(bytes), "text"))),
            note: None,
        }
    }
    #[test]
    fn manifest_layout_pressure_keeps_classes_navigation_and_selection() {
        let ctx = egui::Context::default();
        let mut app = navigation_test_app();
        for index in 0..3 {
            let mut tab = sample_tab(index, 64);
            tab.target = Target::Class(format!("sample.Class{index}"));
            tab.name = format!("sample.Class{index}");
            let Content::Text(document) = &mut tab.content else {
                unreachable!()
            };
            document.set_links(vec![rdx::engine::CodeLink {
                start: 0,
                end: 6,
                label: "sample.Target".into(),
            }]);
            app.push_tab(tab).unwrap();
        }
        app.tabs[0].bookmarked = true;
        app.history.push(app.current_location().unwrap());
        let mut manifest = sample_tab(3, 0);
        manifest.name = "AndroidManifest.xml".into();
        manifest.content = Content::Text(Box::new(CodeDocument::new(
            "<manifest package=\"sample\"><application/></manifest>".into(),
            "xml",
        )));
        app.push_tab(manifest).unwrap();
        for tab in &mut app.tabs {
            let Content::Text(document) = &mut tab.content else {
                unreachable!()
            };
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    document.show(ui, CodeTheme::Ocean, 14.0);
                });
            });
            assert!(tab.retained_bytes() > tab.source_bytes());
        }
        let selected = app.selected;
        let active_bytes = app.tabs[selected].retained_bytes();
        // Exercise the same pressure boundary with tiny real rendered layouts.
        // The active layout alone exceeds this budget, as a large manifest can.
        app.trim_tab_layouts(1);
        assert_eq!(app.tabs.len(), 4);
        assert_eq!(app.selected, selected);
        assert_eq!(app.tabs[selected].retained_bytes(), active_bytes);
        assert!(app.tabs[selected].manifest_view.is_some());
        for (index, tab) in app.tabs[..3].iter().enumerate() {
            assert_eq!(tab.target, Target::Class(format!("sample.Class{index}")));
            assert_eq!(tab.retained_bytes(), tab.source_bytes());
            let Content::Text(document) = &tab.content else {
                unreachable!()
            };
            assert_eq!(document.text(), "x".repeat(64));
            assert_eq!(document.link_at(0).unwrap().label, "sample.Target");
        }
        assert!(app.tabs[0].bookmarked);
        assert_eq!(app.history.len(), 1);
        app.select_tab(0);
        app.trim_tab_layouts(1);
        assert_eq!(app.tabs.len(), 4);
        assert_eq!(app.selected, 0);
        assert_eq!(app.tabs[3].retained_bytes(), app.tabs[3].source_bytes());
    }

    #[test]
    fn source_buffers_do_not_consume_the_disposable_layout_budget() {
        let ctx = egui::Context::default();
        let mut app = navigation_test_app();
        for index in 0..2 {
            app.push_tab(sample_tab(index, 256)).unwrap();
            let Content::Text(document) = &mut app.tabs[index].content else {
                unreachable!()
            };
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    document.show(ui, CodeTheme::Ocean, 14.0);
                });
            });
        }
        let retained: Vec<_> = app.tabs.iter().map(Tab::retained_bytes).collect();
        let layouts: usize = app
            .tabs
            .iter()
            .map(|tab| tab.retained_bytes() - tab.source_bytes())
            .sum();
        assert!(layouts > 0);
        app.trim_tab_layouts(layouts);
        assert_eq!(
            app.tabs.iter().map(Tab::retained_bytes).collect::<Vec<_>>(),
            retained
        );
        app.trim_tab_layouts(0);
        assert_eq!(app.tabs[0].retained_bytes(), app.tabs[0].source_bytes());
        assert_eq!(app.tabs[1].retained_bytes(), retained[1]);
    }

    #[test]
    fn browsing_more_than_eight_views_preserves_every_tab_and_position() {
        for pinned in [false, true] {
            let mut app = navigation_test_app();
            for index in 0..16 {
                let mut tab = sample_tab(index, 64);
                tab.pinned = pinned;
                tab.bookmarked = index == 2;
                let Content::Text(document) = &mut tab.content else {
                    unreachable!()
                };
                document.jump_to(index + 1).unwrap();
                document.set_links(vec![rdx::engine::CodeLink {
                    start: 0,
                    end: 6,
                    label: "sample.Target".into(),
                }]);
                app.push_tab(tab).unwrap();
            }
            assert_eq!(app.tabs.len(), 16);
            assert_eq!(app.selected, 15);
            app.select_tab(2);
            app.trim_tab_layouts(1);
            assert_eq!(app.selected, 2);
            for (index, tab) in app.tabs.iter().enumerate() {
                assert_eq!(tab.target, Target::File(index));
                assert_eq!(tab.pinned, pinned);
                assert_eq!(tab.bookmarked, index == 2);
                let Content::Text(document) = &tab.content else {
                    unreachable!()
                };
                assert_eq!(document.navigation_position(), index + 1);
                assert_eq!(document.link_at(0).unwrap().label, "sample.Target");
            }
        }
    }

    #[test]
    fn pinned_tab_admission_is_transactional_and_refresh_keeps_flags() {
        let mut app = navigation_test_app();
        for index in 0..8 {
            let mut tab = sample_tab(index, 64);
            tab.pinned = true;
            app.push_tab(tab).unwrap();
        }
        app.selected = 3;
        app.push_tab(sample_tab(8, 64)).unwrap();
        assert_eq!(app.tabs.len(), 9);
        assert_eq!(app.selected, 8);
        assert!(app.tabs[..8].iter().all(|tab| tab.pinned));
        app.tabs[3].bookmarked = true;
        app.push_tab(sample_tab(3, 128)).unwrap();
        assert!(app.tabs[app.selected].pinned && app.tabs[app.selected].bookmarked);
        app.tab_action(0, TabAction::TogglePin);
        app.push_tab(sample_tab(9, 64)).unwrap();
        assert_eq!(app.tabs.len(), 10);
        app.tab_action(0, TabAction::Close);
        app.push_tab(sample_tab(8, 64)).unwrap();
        assert_eq!(app.tabs.len(), 9);
        assert!(!app.tabs.iter().any(|tab| tab.target == Target::File(0)));
    }
    #[test]
    fn aggregate_source_above_cache_budget_keeps_pinned_and_unpinned_views() {
        for pinned in [false, true] {
            let mut app = navigation_test_app();
            for index in 0..2 {
                let mut tab = sample_tab(index, 24 * 1024 * 1024);
                tab.pinned = pinned;
                app.push_tab(tab).unwrap();
            }
            let mut tab = sample_tab(2, 24 * 1024 * 1024);
            tab.pinned = pinned;
            app.push_tab(tab).unwrap();
            app.trim_tab_layouts(64 * 1024 * 1024);
            assert_eq!(app.tabs.len(), 3);
            assert_eq!(app.selected, 2);
            assert!(app.tabs.iter().all(|tab| tab.pinned == pinned));
            assert!(app.tabs.iter().map(Tab::source_bytes).sum::<usize>() > 64 * 1024 * 1024);
        }
    }
    #[test]
    fn tab_context_actions_preserve_pins_selection_and_reference_history() {
        let mut app = navigation_test_app();
        for index in 0..4 {
            app.push_tab(sample_tab(index, 64)).unwrap();
        }
        app.select_tab(2);
        app.history.push(app.current_location().unwrap());
        app.tab_action(0, TabAction::TogglePin);
        app.tab_action(1, TabAction::ToggleBookmark);
        assert!(app.tabs[1].bookmarked);
        app.tab_action(1, TabAction::UnbookmarkAll);
        assert!(app.tabs.iter().all(|tab| !tab.bookmarked));
        app.tab_action(1, TabAction::Close);
        assert_eq!(app.tabs[app.selected].target, Target::File(2));
        app.tab_action(app.selected, TabAction::CloseOthers);
        assert_eq!(app.tabs.len(), 2);
        assert_eq!(app.tabs[app.selected].target, Target::File(2));
        app.tab_action(app.selected, TabAction::CloseAll);
        assert_eq!(app.tabs.len(), 1);
        assert!(app.tabs[0].pinned);
        assert_eq!(app.history.len(), 1, "closed references remain reopenable");
        app.tab_action(0, TabAction::Close);
        assert!(app.tabs.is_empty(), "explicit close can close pinned tabs");
        assert_eq!(app.selected, 0);
        app.push_tab(sample_tab(4, 64)).unwrap();
        app.tab_action(0, TabAction::TogglePin);
        app.tab_action(0, TabAction::UnpinAll);
        assert!(!app.tabs[0].pinned);
    }
    #[test]
    fn overflow_menu_lists_full_names_and_selects_offscreen_tab() {
        let ctx = egui::Context::default();
        let mut app = navigation_test_app();
        for index in 0..8 {
            app.push_tab(sample_tab(index, 64)).unwrap();
        }
        app.selected = 0;
        let render = |app: &mut App, events| {
            let mut height = 0.0;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(320.0, 600.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let start = ui.cursor().min.y;
                        app.tab_bar(ui);
                        height = ui.cursor().min.y - start;
                    });
                },
            );
            assert!(height < 60.0, "tab strip wrapped: {height}");
        };
        let click = |position| {
            vec![
                egui::Event::PointerMoved(position),
                egui::Event::PointerButton {
                    pos: position,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
                egui::Event::PointerButton {
                    pos: position,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ]
        };
        render(&mut app, vec![]);
        let button = app
            .tab_ui_controls
            .iter()
            .find(|(name, _)| name == "views")
            .unwrap()
            .1;
        assert!(
            button.max.x < 320.0 && button.min.x > 250.0,
            "dropdown must stay at the right edge: {button:?}"
        );
        render(&mut app, click(button.center()));
        render(&mut app, vec![]); // Allow the popup to settle its measured size.
        assert_eq!(
            app.tab_ui_controls
                .iter()
                .filter(|(name, _)| name.starts_with("view:"))
                .count(),
            8
        );
        let last = app
            .tab_ui_controls
            .iter()
            .find(|(name, _)| name == "view:assets/very-long-view-name-7.txt")
            .unwrap()
            .1;
        render(&mut app, click(last.center()));
        assert_eq!(app.selected, 7);
    }

    #[test]
    fn display_code_reuses_document_and_refreshes_links_for_unchanged_source() {
        let mut app = navigation_test_app();
        let mut code = DecompiledCode {
            source: "class Target {}".into(),
            source_hash: "same".into(),
            links: vec![],
            definitions: vec![],
        };
        app.display_code("sample.Target".into(), code.clone(), Some(0))
            .unwrap();
        let Content::Text(document) = &app.tabs[0].content else {
            panic!("source document")
        };
        let original = &**document as *const CodeDocument;
        app.tabs[0].pinned = true;
        app.tabs[0].bookmarked = true;
        code.links.push(rdx::engine::CodeLink {
            start: 6,
            end: 12,
            label: "Target".into(),
        });
        app.display_code("sample.Other".into(), code.clone(), None)
            .unwrap();
        app.display_code("sample.Target".into(), code, Some(6))
            .unwrap();
        assert_eq!(app.selected, 0);
        assert_eq!(app.tabs.len(), 2);
        assert!(app.tabs[0].pinned && app.tabs[0].bookmarked);
        let Content::Text(document) = &app.tabs[0].content else {
            panic!("source document")
        };
        assert_eq!(&**document as *const CodeDocument, original);
        assert_eq!(document.navigation_position(), 6);
        assert_eq!(document.link_at(6).unwrap().label, "Target");
    }

    #[test]
    fn display_code_rejects_invalid_reuse_jump_without_changing_selection_or_links() {
        let mut app = navigation_test_app();
        let mut code = DecompiledCode {
            source: "class Target {}".into(),
            source_hash: "same".into(),
            links: vec![],
            definitions: vec![],
        };
        app.display_code("sample.Target".into(), code.clone(), Some(6))
            .unwrap();
        app.display_code("sample.Other".into(), code.clone(), None)
            .unwrap();
        code.links.push(rdx::engine::CodeLink {
            start: 6,
            end: 12,
            label: "new".into(),
        });
        assert!(
            app.display_code("sample.Target".into(), code, Some(usize::MAX))
                .is_err()
        );
        assert_eq!(app.selected, 1);
        let Content::Text(document) = &app.tabs[0].content else {
            panic!("source document")
        };
        assert_eq!(document.navigation_position(), 6);
        assert!(document.link_at(6).is_none());
    }

    #[test]
    fn display_code_replaces_document_when_source_or_hash_changes() {
        for (source, hash) in [("class Changed {}", "same"), ("class Target {}", "changed")] {
            let mut app = navigation_test_app();
            let mut code = DecompiledCode {
                source: "class Target {}".into(),
                source_hash: "same".into(),
                links: vec![],
                definitions: vec![],
            };
            app.display_code("sample.Target".into(), code.clone(), Some(6))
                .unwrap();
            code.source = source.into();
            code.source_hash = hash.into();
            app.display_code("sample.Target".into(), code, None)
                .unwrap();
            let Content::Text(document) = &app.tabs[0].content else {
                panic!("source document")
            };
            assert_eq!(document.text(), source);
            assert_eq!(document.navigation_position(), 0);
            assert_eq!(app.tabs[0].source_hash.as_deref(), Some(hash));
        }
    }

    fn wait_for_history(app: &mut App, ctx: &egui::Context) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while app.pending_history.is_some() || app.cancelled_history.is_some() {
            app.events(ctx);
            assert!(
                std::time::Instant::now() < deadline,
                "history stalled: {}",
                app.status
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    fn history_fixture() -> (App, usize, PathBuf) {
        let fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let archive = Arc::new(Archive::open(&fixture).unwrap());
        let index = archive
            .entries
            .iter()
            .find(|e| e.path == "AndroidManifest.xml")
            .unwrap()
            .index;
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&fixture).unwrap();
        let code = engine.decompile_with_metadata("sample.Target").unwrap();
        let mut app = navigation_test_app();
        app.archive = Some(archive);
        app.project = Some(Arc::new(project));
        app.engine = Some(engine);
        app.display_code("sample.Target".into(), code, Some(7))
            .unwrap();
        app.history.push(JumpLocation {
            target: Target::File(index),
            source_hash: None,
            position: 10,
        });
        (app, index, fixture)
    }
    #[test]
    fn changing_class_cancels_source_and_discards_stale_completion() {
        let ctx = egui::Context::default();
        let (mut app, _, _) = history_fixture();
        let mut worker = app.engine.take().unwrap();
        let stale = worker.decompile_shared("sample.Caller").unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        app.busy = true;
        app.source_cancel = Some(cancel.clone());
        app.choose_target(Target::Class("sample.Target".into()), &ctx);
        assert!(cancel.load(Ordering::Relaxed));
        app.tx
            .send(Event::Source(
                app.generation,
                "sample.Caller".into(),
                None,
                worker,
                Ok(stale),
            ))
            .unwrap();
        app.events(&ctx);
        assert_eq!(
            app.current_location().unwrap().target,
            Target::Class("sample.Target".into())
        );
        assert!(!app.tabs.iter().any(|tab| tab.name == "sample.Caller"));
        assert!(!app.busy && app.source_cancel.is_none());
    }

    #[test]
    fn stopping_project_cancels_source_worker() {
        let mut app = navigation_test_app();
        let cancel = Arc::new(AtomicBool::new(false));
        app.source_cancel = Some(cancel.clone());
        let generation = app.generation;
        app.stop();
        assert!(cancel.load(Ordering::Relaxed));
        assert!(app.generation > generation);
        assert!(app.source_cancel.is_none());
    }

    #[test]
    #[ignore = "requires RDX_ANDROGUARD_TEST_APK and the release helper"]
    fn real_g_search_open_upgrades_retained_reused_and_queued_native_views() {
        fn check_details(shown: &CodeDocument) {
            let collapsed = shown.display_text();
            assert!(!collapsed.contains("// method_id="));
            assert!(!collapsed.contains("// Androguard diagnostic:"));
            assert!(!collapsed.contains("original DEX: dex://"));
            let hit = shown.original_search_match().unwrap();
            let mut expanded = CodeDocument::new(shown.text().to_owned(), "java");
            expanded.jump_to_range(hit.start, hit.end).unwrap();
            let projected = expanded.display_text();
            let details = projected
                .find("// method_id=")
                .expect("expanded method details");
            let native = projected[details..].find(".method ").unwrap() + details;
            assert!(details < native);
            assert!(projected[details..native].contains("native_failure="));
            assert!(projected[details..native].contains("original DEX: dex://"));
            assert!(!projected.contains("RDX_ORIGINAL_DEX_"));
            assert!(!expanded.clipboard_source().contains("RDX_ORIGINAL_DEX_"));
        }
        const CLASS: &str = "com.facebook.appevents.codeless.internal.g";
        const NEEDLE: &str = "com.facebook.react.ReactRootView";
        let apk = PathBuf::from(
            std::env::var_os("RDX_ANDROGUARD_TEST_APK").expect("set RDX_ANDROGUARD_TEST_APK"),
        );
        let mut engine = NativeEngine::default();
        let project = engine
            .open_with_limits(&apk, rdx::load_limits::LoadLimits::Large)
            .unwrap();
        let native = engine.decompile_for_search(CLASS).unwrap();
        let method = native
            .source
            .find(&format!(".method {CLASS}.a("))
            .expect("failed native method a");
        let needle = method
            + native.source[method..]
                .find(NEEDLE)
                .expect("ReactRootView in failed a");
        let start = native.source[..needle].chars().count();
        let document = Arc::new(SearchDocument {
            target: SearchTarget::Class(CLASS.into()),
            name: CLASS.into(),
            source: native.source.clone(),
            syntax: "java".into(),
            links: native.links.clone(),
            source_hash: Some(native.source_hash.clone()),
            metadata_complete: true,
        });
        let (mut app, ctx) = (navigation_test_app(), egui::Context::default());
        app.project = Some(Arc::new(project));
        app.engine = Some(engine);
        app.alternate_fallback = rdx::alternate_source::FallbackEngine::Androguard;
        app.engine
            .as_ref()
            .unwrap()
            .set_alternate_source_enabled(true);
        let original_methods = regex::Regex::new(r"(?m)^\.method ").unwrap();
        for route in ["retained", "reused", "queued"] {
            if route == "reused" {
                app.alternate_fallback = rdx::alternate_source::FallbackEngine::None;
                app.display_code(CLASS.into(), native.clone(), None)
                    .unwrap();
                app.alternate_fallback = rdx::alternate_source::FallbackEngine::Androguard;
            } else {
                app.tabs.clear();
            }
            let origin = if route == "retained" {
                search::HitOrigin::retaining(document.clone())
            } else {
                search::HitOrigin::indexed(&document)
            };
            let hit = SearchHit {
                origin,
                start,
                end: start + NEEDLE.chars().count(),
                line: 1,
                kind: "Code".into(),
                node: format!("{CLASS}.a"),
                preview: NEEDLE.into(),
                preview_match: 0..NEEDLE.len(),
            };
            app.open_search_hit(hit, &ctx);
            assert!(
                !app.interactive_requests.lock().unwrap().is_empty(),
                "{route} must use policy-aware open"
            );
            app.load_pending_search_metadata(&ctx);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
            while app.busy || app.engine.is_none() {
                app.events(&ctx);
                assert!(
                    std::time::Instant::now() < deadline,
                    "{route}: {}",
                    app.status
                );
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            let tab = &app.tabs[app.selected];
            let source = tab.text().unwrap();
            assert_eq!(
                source
                    .matches(rdx::alternate_source::UNVERIFIED_WARNING)
                    .count(),
                3,
                "{route}"
            );
            assert!(
                source.contains(&format!(".method {CLASS}.a(")),
                "full original DEX remains present"
            );
            for declaration in original_methods.find_iter(&native.source) {
                let end = declaration.start()
                    + native.source[declaration.start()..]
                        .find("\n.end method\n")
                        .unwrap()
                    + "\n.end method\n".len();
                assert!(
                    source.contains(&native.source[declaration.start()..end]),
                    "{route}: every original method is byte-for-byte present"
                );
            }
            let Content::Text(shown) = &tab.content else {
                panic!("text source")
            };
            let position = shown
                .original_search_match()
                .expect("exact native search match retained")
                .start;
            assert_eq!(
                source
                    .chars()
                    .skip(position)
                    .take(NEEDLE.chars().count())
                    .collect::<String>(),
                NEEDLE,
                "{route}: exact hit relocation"
            );
            assert!(
                shown.original_search_is_collapsed(),
                "{route}: initial search open keeps DEX collapsed"
            );
            assert!(!shown.display_text().contains("RDX_ORIGINAL_DEX_"));
            assert!(!shown.clipboard_source().contains("RDX_ORIGINAL_DEX_"));
            check_details(shown);
            assert_eq!(
                app.source_policies.get(CLASS),
                Some(&rdx::alternate_source::FallbackEngine::Androguard)
            );
            assert!(
                tab.note
                    .as_deref()
                    .is_some_and(|note| note.contains("original DEX"))
            );
        }
        // Same loaded APK, the latest user-reported class initializer.
        const ADJUST: &str = "com.adjust.sdk.sig.m";
        const ADJUST_NEEDLE: &str = "com.adjust.sdk.sig.t0";
        let native = app
            .engine
            .as_mut()
            .unwrap()
            .decompile_for_search(ADJUST)
            .unwrap();
        let method = native
            .source
            .find(&format!(".method {ADJUST}.<clinit>("))
            .expect("failed adjust class initializer");
        let byte = method
            + native.source[method..]
                .find(ADJUST_NEEDLE)
                .expect("adjust t0 reference");
        let start = native.source[..byte].chars().count();
        let document = Arc::new(SearchDocument {
            target: SearchTarget::Class(ADJUST.into()),
            name: ADJUST.into(),
            source: native.source,
            syntax: "java".into(),
            links: native.links,
            source_hash: Some(native.source_hash),
            metadata_complete: true,
        });
        app.open_search_hit(
            SearchHit {
                origin: search::HitOrigin::retaining(document),
                start,
                end: start + ADJUST_NEEDLE.chars().count(),
                line: 1,
                kind: "Code".into(),
                node: format!("{ADJUST}.<clinit>"),
                preview: ADJUST_NEEDLE.into(),
                preview_match: 0..ADJUST_NEEDLE.len(),
            },
            &ctx,
        );
        app.load_pending_search_metadata(&ctx);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        while app.busy || app.engine.is_none() {
            app.events(&ctx);
            assert!(
                std::time::Instant::now() < deadline,
                "adjust search open: {}",
                app.status
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let tab = &app.tabs[app.selected];
        let Content::Text(shown) = &tab.content else {
            panic!("adjust text source")
        };
        assert!(shown.original_search_is_collapsed());
        let hit = shown.original_search_match().unwrap();
        assert_eq!(
            shown
                .text()
                .chars()
                .skip(hit.start)
                .take(hit.len())
                .collect::<String>(),
            ADJUST_NEEDLE
        );
        assert!(
            shown
                .display_text()
                .contains(rdx::alternate_source::UNVERIFIED_WARNING)
        );
        assert!(!shown.display_text().contains("RDX_ORIGINAL_DEX_"));
        assert!(!shown.clipboard_source().contains("RDX_ORIGINAL_DEX_"));
        check_details(shown);
        assert!(
            tab.note
                .as_deref()
                .is_some_and(|note| note == "Match is in original DEX; expand to inspect.")
        );
    }

    #[test]
    fn usages_worker_keeps_interactive_engine_available() {
        let fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::start().unwrap();
        engine.open(&fixture).unwrap();
        let code = engine.decompile_with_metadata("sample.Target").unwrap();
        let link = code.links.first().expect("fixture reference");
        let (mut app, ctx) = (navigation_test_app(), egui::Context::default());
        app.usage_index = engine.usage_index_handle();
        app.engine = Some(engine);
        app.find_usages(
            "sample.Target".into(),
            link.start,
            code.source_hash,
            UsageMode::Usages,
            &ctx,
        );
        assert!(app.engine.is_some());
        assert!(!app.busy);
        app.busy = true;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while app.usages.running && std::time::Instant::now() < deadline {
            app.events(&ctx);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(!app.usages.running, "usage worker stalled");
        assert!(app.engine.is_some());
        assert!(
            app.busy,
            "usage completion reset an unrelated engine operation"
        );
        app.stop();
    }
    #[test]
    fn forward_restores_evicted_class_and_back_restores_asset_position() {
        let ctx = egui::Context::default();
        let (mut app, index, _) = history_fixture();
        app.go_back(&ctx);
        assert!(app.pending_history.is_some());
        assert_eq!(
            app.history.len(),
            1,
            "pending action must not consume history"
        );
        wait_for_history(&mut app, &ctx);
        assert_eq!(app.current_location().unwrap().position, 10);
        assert_eq!(app.current_location().unwrap().target, Target::File(index));
        assert_eq!(app.future.len(), 1);
        app.tabs.retain(|tab| tab.target == Target::File(index));
        app.selected = 0;
        app.go_forward(&ctx);
        wait_for_history(&mut app, &ctx);
        assert_eq!(
            app.current_location().unwrap().target,
            Target::Class("sample.Target".into())
        );
        assert_eq!(app.current_location().unwrap().position, 7);
        assert!(app.future.is_empty());
        assert_eq!(app.history.len(), 1);
        assert!(app.diagnostics.is_empty(), "{:?}", app.diagnostics);
    }
    #[test]
    fn failed_history_display_preserves_stacks_and_allows_retry() {
        let ctx = egui::Context::default();
        let (mut app, _, _) = history_fixture();
        let mut location = app.current_location().unwrap();
        location.position = usize::MAX;
        app.future.push(location.clone());
        let mut engine = app.engine.take().unwrap();
        let code = engine.decompile_with_metadata("sample.Target").unwrap();
        app.pending_history = Some(HistoryJump {
            forward: true,
            destination: location,
            origin: app.current_location(),
        });
        app.busy = true;
        app.tx
            .send(Event::Source(
                0,
                "sample.Target".into(),
                Some(usize::MAX),
                engine,
                Ok(Arc::new(code.into())),
            ))
            .unwrap();
        app.events(&ctx);
        assert!(app.pending_history.is_none());
        assert_eq!(app.future.len(), 1);
        assert!(app.can_history(true));
        assert!(!app.diagnostics.is_empty());
    }
    #[test]
    fn new_reference_clears_forward_and_project_reload_clears_both() {
        let ctx = egui::Context::default();
        let (mut app, _, fixture) = history_fixture();
        app.go_back(&ctx);
        wait_for_history(&mut app, &ctx);
        let origin = app.current_location().unwrap();
        let mut engine = app.engine.take().unwrap();
        let target = engine.navigate_class_shared("sample.Target").unwrap();
        app.tx
            .send(Event::Navigated(0, origin, Some(engine), Ok(target)))
            .unwrap();
        app.events(&ctx);
        assert!(app.future.is_empty());
        assert_eq!(app.history.len(), 1);
        app.future.push(app.current_location().unwrap());
        app.open(fixture, &ctx);
        assert!(app.future.is_empty() && app.history.is_empty());
        assert!(app.pending_history.is_none());
    }
    #[test]
    fn choosing_another_cached_tab_discards_pending_history_completion() {
        let ctx = egui::Context::default();
        let (mut app, _, _) = history_fixture();
        app.go_back(&ctx);
        app.choose_target(Target::Class("sample.Target".into()), &ctx);
        wait_for_history(&mut app, &ctx);
        assert_eq!(
            app.current_location().unwrap().target,
            Target::Class("sample.Target".into())
        );
        assert_eq!(app.history.len(), 1);
        assert!(app.future.is_empty());
    }

    #[test]
    fn deferred_manifest_navigation_replaces_older_jump_and_preserves_origin() {
        let origin = JumpLocation {
            source_hash: None,
            target: Target::File(7),
            position: 19,
        };
        let mut requests = vec![
            InteractiveRequest::Metadata("sample.Hello".into(), "hash".into()),
            InteractiveRequest::OpenHit(sample_hit("sample.Hello", Some("old"), 3), 1),
            InteractiveRequest::Navigate("sample.Hello".into(), 3, "old".into()),
        ];
        replace_pending_navigation(
            &mut requests,
            InteractiveRequest::NavigateClass("sample.Target".into(), origin.clone()),
        );
        assert_eq!(requests.len(), 2, "metadata plus the latest navigation");
        assert!(matches!(requests[0], InteractiveRequest::Metadata(..)));

        let request = requests.pop().unwrap();
        let mut engine = NativeEngine::start().unwrap();
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.dex");
        engine.open(&fixture).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        request.execute(
            &mut engine,
            &mut search::SearchCache::default(),
            None,
            &tx,
            11,
            &egui::Context::default(),
        );
        let event = rx.recv().unwrap();
        let Event::Navigated(generation, returned_origin, None, result) = event else {
            panic!("deferred class jump emitted the wrong event");
        };
        assert_eq!(generation, 11);
        assert_eq!(returned_origin.target, origin.target);
        assert_eq!(returned_origin.position, origin.position);
        let target = result.unwrap();
        assert_eq!(target.class, "sample.Target");
    }

    #[test]
    fn repeated_search_hit_preserves_existing_navigation_document() {
        let source = "return target;";
        let mut document = CodeDocument::new(source.into(), "java");
        document.set_links(vec![rdx::engine::CodeLink {
            start: 7,
            end: 13,
            label: "sample.Target".into(),
        }]);
        let mut tab = Tab {
            manifest_view: None,
            pinned: false,
            bookmarked: false,
            loading_navigation: false,
            source_hash: Some("original".into()),
            target: Target::Class("sample.Hello".into()),
            name: "sample.Hello".into(),
            content: Content::Text(Box::new(document)),
            note: None,
        };
        let mut hit = sample_hit("sample.Hello", Some("original"), 7);
        let Content::Text(document) = &tab.content else {
            unreachable!()
        };
        let original_address = document.as_ref() as *const CodeDocument;
        let original_bytes = document.retained_bytes();
        assert!(tab.reuse_search_hit(&hit).unwrap());
        let Content::Text(document) = &tab.content else {
            unreachable!()
        };
        assert_eq!(document.as_ref() as *const CodeDocument, original_address);
        assert_eq!(document.retained_bytes(), original_bytes);
        // The lightweight hit has no links; keeping the allocation and retained
        // metadata proves opening it has not replaced the navigable document.
        assert!(original_bytes > CodeDocument::new(source.into(), "java").retained_bytes());
        assert!(tab.note.is_none());
        Arc::get_mut(&mut hit.origin).unwrap().source_hash = Some("changed".into());
        assert!(!tab.reuse_search_hit(&hit).unwrap());
        Arc::get_mut(&mut hit.origin).unwrap().source_hash = Some("original".into());
        Arc::get_mut(&mut hit.origin).unwrap().target = SearchTarget::Class("sample.Other".into());
        assert!(!tab.reuse_search_hit(&hit).unwrap());
        Arc::get_mut(&mut hit.origin).unwrap().target = SearchTarget::Class("sample.Hello".into());
        Arc::get_mut(&mut hit.origin).unwrap().source_hash = None;
        assert!(
            !tab.reuse_search_hit(&hit).unwrap(),
            "unhashed sources are reloaded"
        );
        assert_eq!(tab.text(), Some(source));
    }

    /// A six-character match at `start` in a class whose hit carries no source.
    fn sample_hit(class: &str, hash: Option<&str>, start: usize) -> SearchHit {
        SearchHit {
            origin: Arc::new(search::HitOrigin {
                target: SearchTarget::Class(class.into()),
                name: class.into(),
                syntax: "java".into(),
                source_hash: hash.map(str::to_owned),
                retained: None,
            }),
            start,
            end: start + 6,
            line: 1,
            kind: "Code".into(),
            node: String::new(),
            preview: "target".into(),
            preview_match: 0..6,
        }
    }

    #[test]
    fn late_native_search_result_is_not_marked_as_an_alternate_view() {
        let mut app = navigation_test_app();
        app.alternate_fallback = rdx::alternate_source::FallbackEngine::Androguard;
        let document = Arc::new(SearchDocument {
            target: SearchTarget::Class("sample.Hello".into()),
            name: "sample.Hello".into(),
            source: "target".into(),
            syntax: "java".into(),
            links: vec![],
            source_hash: Some("native".into()),
            metadata_complete: true,
        });
        app.open_hit_document(sample_hit("sample.Hello", Some("native"), 0), document);
        assert_eq!(
            app.source_policies.get("sample.Hello"),
            Some(&rdx::alternate_source::FallbackEngine::None)
        );
        assert!(app.alternate_fallback.enabled());
    }

    #[test]
    fn opened_hits_reload_source_through_the_request_queue() {
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&fixture).unwrap();
        let mut app = navigation_test_app();
        let ctx = egui::Context::default();
        let query = CompiledQuery::new(SearchQuery {
            text: "doubleValue".into(),
            ..Default::default()
        })
        .unwrap();
        let mut hits = Vec::new();
        {
            let mut cache = app.search_cache.lock().unwrap();
            search::run_search(
                &mut engine,
                &mut cache,
                app.generation,
                &project.classes,
                None,
                &query,
                &AtomicBool::new(false),
                |update| {
                    if let SearchUpdate::Batch(batch) = update {
                        hits.extend(batch);
                    }
                },
            );
        }
        let hit = hits
            .iter()
            .find(|hit| hit.origin.name == "sample.Caller")
            .expect("fixture hit")
            .clone();
        assert!(hit.origin.retained.is_none(), "scan hits carry no source");
        let target = Target::Class(hit.origin.name.clone());
        let wait_for_open = |app: &mut App, hash: Option<&str>| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                app.events(&ctx);
                if app.engine.is_some()
                    && app.tabs.get(app.selected).is_some_and(|tab| {
                        tab.target == target && tab.source_hash.as_deref() == hash
                    })
                {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "hit did not open: {}",
                    app.status
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };

        // Idle engine: the next frame dispatches the reload, then the view opens on the match.
        app.engine = Some(engine);
        app.open_search_hit(hit.clone(), &ctx);
        assert_eq!(app.status, format!("Opening result · {}", hit.origin.name));
        assert!(
            app.tabs.is_empty(),
            "nothing opens before the source is back"
        );
        app.load_pending_search_metadata(&ctx);
        assert!(
            app.engine.is_none() && app.busy,
            "the reload owns the engine"
        );
        wait_for_open(&mut app, hit.origin.source_hash.as_deref());
        assert!(
            app.status.ends_with(&format!(":{}", hit.line)),
            "{}",
            app.status
        );
        let Content::Text(document) = &app.tabs[app.selected].content else {
            panic!("hit did not open a source document");
        };
        assert_eq!(document.navigation_position(), hit.start);
        let text = document.text().to_owned();
        assert_eq!(
            text.chars()
                .skip(hit.start)
                .take(hit.end - hit.start)
                .collect::<String>(),
            "doubleValue"
        );

        // Running scan: the request waits for the search thread, which services it
        // between classes; here the scan ends first and the UI drains the queue.
        app.busy = true;
        app.search_cancel = Some(Arc::new(AtomicBool::new(false)));
        let held = app.engine.take().unwrap();
        app.tabs.clear();
        app.open_search_hit(hit.clone(), &ctx);
        assert!(
            app.status
                .starts_with("Opening result after the current search batch")
        );
        assert_eq!(app.interactive_requests.lock().unwrap().len(), 1);
        app.tx
            .send(Event::SearchDone(
                0,
                0,
                held,
                Ok(search::SearchSummary::default()),
            ))
            .unwrap();
        app.events(&ctx);
        app.load_pending_search_metadata(&ctx);
        wait_for_open(&mut app, hit.origin.source_hash.as_deref());
        let Content::Text(document) = &app.tabs[app.selected].content else {
            panic!("deferred hit did not open a source document");
        };
        assert_eq!(document.navigation_position(), hit.start);

        // A hit whose recorded hash no longer matches the render opens on its line
        // instead of trusting stale offsets.
        let mut stale = hit.clone();
        stale.origin = Arc::new(search::HitOrigin {
            target: hit.origin.target.clone(),
            name: hit.origin.name.clone(),
            syntax: hit.origin.syntax.clone(),
            source_hash: Some("stale".into()),
            retained: None,
        });
        app.open_search_hit(stale.clone(), &ctx);
        app.load_pending_search_metadata(&ctx);
        wait_for_open(&mut app, hit.origin.source_hash.as_deref());
        assert!(
            app.status.ends_with("source changed since the search"),
            "{}",
            app.status
        );
        let Content::Text(document) = &app.tabs[app.selected].content else {
            panic!("stale hit did not open a source document");
        };
        assert_eq!(document.navigation_position(), line_start(&text, hit.line));
        assert_eq!(
            app.tabs.len(),
            1,
            "the stale open replaced the view for the same class"
        );

        // Reopening a hit of an open view jumps in place without a reload.
        app.open_search_hit(hit.clone(), &ctx);
        assert!(app.interactive_requests.lock().unwrap().is_empty());
        assert!(
            app.status.ends_with(&format!(":{}", hit.line)),
            "{}",
            app.status
        );
        let Content::Text(document) = &app.tabs[app.selected].content else {
            panic!("reused view lost its document");
        };
        assert_eq!(document.navigation_position(), hit.start);
    }

    #[test]
    fn late_hit_source_does_not_steal_focus_from_a_newer_navigation() {
        fn class_document(name: &str, source: &str) -> Arc<search::SearchDocument> {
            Arc::new(search::SearchDocument {
                target: SearchTarget::Class(name.into()),
                name: name.into(),
                source: source.into(),
                syntax: "java".into(),
                links: vec![rdx::engine::CodeLink {
                    start: 6,
                    end: 11,
                    label: name.into(),
                }],
                source_hash: Some(format!("{name}-hash")),
                metadata_complete: true,
            })
        }
        fn hit_for(origin: Arc<search::HitOrigin>, source: &str, needle: &str) -> SearchHit {
            let start = source.find(needle).unwrap();
            SearchHit {
                origin,
                start,
                end: start + needle.len(),
                line: 2,
                kind: "method".into(),
                node: String::new(),
                preview: needle.into(),
                preview_match: 0..needle.len(),
            }
        }
        // The engine thread pops a queued open and answers it with the serial
        // the request carried; the test plays that part without a thread.
        fn take_queued_open(app: &App) -> (SearchHit, u64) {
            let request = app.interactive_requests.lock().unwrap().pop();
            match request {
                Some(InteractiveRequest::OpenHit(hit, serial)) => (hit, serial),
                _ => panic!("the open was not queued"),
            }
        }

        let mut app = navigation_test_app();
        let ctx = egui::Context::default();
        let alpha_source = "class Alpha {}\nvoid alpha() {}\n";
        let alpha = class_document("sample.Alpha", alpha_source);
        let unloaded_alpha = Arc::new(search::HitOrigin {
            target: alpha.target.clone(),
            name: alpha.name.clone(),
            syntax: alpha.syntax.clone(),
            source_hash: alpha.source_hash.clone(),
            retained: None,
        });
        let beta_source = "class Beta {}\nvoid beta() {}\n";
        let beta = class_document("sample.Beta", beta_source);

        // Result A has no source attached, so opening it queues a reload.
        app.open_search_hit(hit_for(unloaded_alpha.clone(), alpha_source, "alpha"), &ctx);
        assert_eq!(app.status, "Opening result · sample.Alpha");
        assert!(app.tabs.is_empty());
        let (late_hit, late_serial) = take_queued_open(&app);
        assert_eq!(late_serial, app.navigation_serial);

        // Before A's source is back the user opens result B, which is retained
        // and shows at once.
        app.open_search_hit(
            hit_for(
                search::HitOrigin::retaining(beta.clone()),
                beta_source,
                "beta",
            ),
            &ctx,
        );
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.tabs[app.selected].name, "sample.Beta");
        let status_after_b = app.status.clone();
        assert!(
            status_after_b.ends_with("sample.Beta:2"),
            "{status_after_b}"
        );

        // A's source arrives late: B keeps focus and A does not open.
        app.tx
            .send(Event::HitSource(
                app.generation,
                late_serial,
                late_hit,
                Ok(alpha.clone()),
            ))
            .unwrap();
        app.events(&ctx);
        assert_eq!(app.tabs.len(), 1, "the stale result opened a view");
        assert_eq!(app.tabs[app.selected].name, "sample.Beta");
        assert_eq!(app.status, status_after_b);

        // A fresh open of A is answered under its own serial and opens as usual.
        app.open_search_hit(hit_for(unloaded_alpha.clone(), alpha_source, "alpha"), &ctx);
        let (hit, serial) = take_queued_open(&app);
        assert!(serial > late_serial);
        app.tx
            .send(Event::HitSource(
                app.generation,
                serial,
                hit,
                Ok(alpha.clone()),
            ))
            .unwrap();
        app.events(&ctx);
        assert_eq!(app.tabs.len(), 2);
        assert_eq!(app.tabs[app.selected].name, "sample.Alpha");
        assert!(app.status.ends_with("sample.Alpha:2"), "{}", app.status);

        // Switching tabs is a navigation too: a reload failure that lands after
        // it is dropped rather than shown as an error, and the "Opening result"
        // status it would have resolved is cleared instead of sticking.
        let gamma_source = "class Gamma {}\nvoid gamma() {}\n";
        let gamma = class_document("sample.Gamma", gamma_source);
        let unloaded_gamma = Arc::new(search::HitOrigin {
            target: gamma.target.clone(),
            name: gamma.name.clone(),
            syntax: gamma.syntax.clone(),
            source_hash: gamma.source_hash.clone(),
            retained: None,
        });
        app.open_search_hit(hit_for(unloaded_gamma, gamma_source, "gamma"), &ctx);
        let (hit, serial) = take_queued_open(&app);
        app.select_tab(0);
        assert_eq!(app.tabs[app.selected].name, "sample.Beta");
        assert_eq!(app.status, "Opening result · sample.Gamma");
        app.tx
            .send(Event::HitSource(
                app.generation,
                serial,
                hit,
                Err("source unavailable".into()),
            ))
            .unwrap();
        app.events(&ctx);
        assert_eq!(app.tabs[app.selected].name, "sample.Beta");
        assert!(app.status.is_empty(), "{}", app.status);
        assert!(app.diagnostics.is_empty(), "{:?}", app.diagnostics);
    }

    #[test]
    fn search_worker_setting_sizes_the_scan_and_shows_in_the_status() {
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&fixture).unwrap();
        let mut app = navigation_test_app();
        app.project = Some(Arc::new(project));
        app.engine = Some(engine);
        let ctx = egui::Context::default();
        let query = || SearchQuery {
            text: "doubleValue".into(),
            ..Default::default()
        };
        let finish = |app: &mut App| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while app.engine.is_none() {
                app.events(&ctx);
                assert!(
                    std::time::Instant::now() < deadline,
                    "search did not finish"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        for (requested, shown) in [(3, 3), (1, 1), (0, search::resolve_workers(0))] {
            app.search_workers = requested;
            app.start_search(query(), &ctx);
            assert_eq!(app.status, searching_status(shown), "requested {requested}");
            finish(&mut app);
            assert!(
                app.search.status.starts_with("Search complete:"),
                "requested {requested}: {}",
                app.search.status
            );
            assert!(
                !app.search.status.contains(": 0 matches"),
                "{}",
                app.search.status
            );
        }
        assert_eq!(searching_status(1), "Searching project · 1 worker");
        assert_eq!(searching_status(8), "Searching project · 8 workers");
    }

    #[test]
    fn limited_search_continues_from_where_it_stopped() {
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&fixture).unwrap();
        let query = SearchQuery {
            text: "doubleValue".into(),
            excluded_packages: Vec::new(),
            ..Default::default()
        };
        // Every match in scan order, from an unlimited run.
        let compiled = CompiledQuery::new(query.clone()).unwrap();
        let mut expected = Vec::new();
        let summary = search::run_search(
            &mut engine,
            &mut search::SearchCache::default(),
            0,
            &project.classes,
            None,
            &compiled,
            &AtomicBool::new(false),
            |update| {
                if let search::SearchUpdate::Batch(batch) = update {
                    expected.extend(batch.iter().map(|hit| (hit.origin.name.clone(), hit.start)));
                }
            },
        );
        assert!(!summary.limited && summary.resume.is_none());
        assert!(expected.len() >= 4, "{}", expected.len());
        let mut app = navigation_test_app();
        app.project = Some(Arc::new(project));
        app.engine = Some(engine);
        let ctx = egui::Context::default();
        let finish = |app: &mut App| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while app.engine.is_none() {
                app.events(&ctx);
                assert!(
                    std::time::Instant::now() < deadline,
                    "search did not finish"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        let shown = |app: &App| -> Vec<(String, usize)> {
            app.search
                .results
                .iter()
                .map(|hit| (hit.origin.name.clone(), hit.start))
                .collect()
        };
        let half = expected.len() / 2;
        app.search.query = query.clone();
        app.search.max_results = half;
        app.start_search(query.clone(), &ctx);
        finish(&mut app);
        assert!(
            app.search.status.starts_with("Stopped at "),
            "{}",
            app.search.status
        );
        assert!(app.search.status.contains(" matches (limit)"));
        assert_eq!(shown(&app), expected[..half]);
        assert!(app.search_continuation.is_some());
        // Lowering the limit keeps the results and the resume point.
        app.search.max_results = half - 1;
        app.continue_search(&ctx);
        assert!(app.engine.is_some() && app.search_continuation.is_some());
        assert_eq!(shown(&app).len(), half);
        // Raising it continues from the stop instead of starting over.
        app.search.max_results = expected.len() + 1;
        app.continue_search(&ctx);
        assert!(app.engine.is_none(), "the continuation did not start");
        finish(&mut app);
        assert!(
            app.search.status.starts_with("Search complete:"),
            "{}",
            app.search.status
        );
        assert_eq!(shown(&app), expected);
        assert!(app.search_continuation.is_none());
        // A continuation can stop at the limit again and continue again.
        app.search.max_results = 1;
        app.start_search(query.clone(), &ctx);
        finish(&mut app);
        assert_eq!(shown(&app), expected[..1]);
        app.search.max_results = 2;
        app.continue_search(&ctx);
        finish(&mut app);
        assert_eq!(shown(&app), expected[..2]);
        assert!(app.search_continuation.is_some(), "{}", app.search.status);
        // A changed query drops the resume point.
        app.search.query.text = "other".into();
        app.search.max_results = expected.len();
        app.continue_search(&ctx);
        assert!(app.engine.is_some() && app.search_continuation.is_none());
    }

    #[test]
    fn workers_control_reads_auto_for_zero_and_parses_either_form() {
        assert_eq!(format_workers(0.0), "Auto");
        assert_eq!(format_workers(6.0), "6");
        assert_eq!(parse_workers(" Auto "), Some(0.0));
        assert_eq!(parse_workers("auto"), Some(0.0));
        assert_eq!(parse_workers("4"), Some(4.0));
        assert_eq!(parse_workers("many"), None);
    }

    #[test]
    fn line_start_clamps_to_the_source() {
        assert_eq!(line_start("ab\ncd\nef", 1), 0);
        assert_eq!(line_start("ab\ncd\nef", 2), 3);
        assert_eq!(line_start("ab\ncd\nef", 3), 6);
        assert_eq!(line_start("ab\ncd\nef", 9), 7);
        assert_eq!(line_start("é\nx", 2), 2);
        assert_eq!(line_start("", 3), 0);
    }

    #[test]
    fn search_results_open_exact_match_and_paint_destination_for_each_route() {
        fn has_red_line_marker(output: &egui::FullOutput) -> bool {
            fn contains(shape: &egui::Shape) -> bool {
                match shape {
                    egui::Shape::Rect(rect) => {
                        rect.fill == egui::Color32::from_rgba_unmultiplied(255, 135, 135, 55)
                    }
                    egui::Shape::Vec(shapes) => shapes.iter().any(contains),
                    _ => false,
                }
            }
            output.shapes.iter().any(|shape| contains(&shape.shape))
        }

        let mut app = navigation_test_app();
        let context = egui::Context::default();
        let class_source = "class Target {}\nvoid target() {}\nreturn target;\n";
        let class = Arc::new(search::SearchDocument {
            target: SearchTarget::Class("sample.Target".into()),
            name: "sample.Target".into(),
            source: class_source.into(),
            syntax: "java".into(),
            links: vec![rdx::engine::CodeLink {
                start: 6,
                end: 12,
                label: "sample.Target".into(),
            }],
            source_hash: Some("class-hash".into()),
            metadata_complete: true,
        });
        let resource_source = "<root>target</root>\n";
        let resource = Arc::new(search::SearchDocument {
            target: SearchTarget::Resource(7),
            name: "res/layout/main.xml".into(),
            source: resource_source.into(),
            syntax: "xml".into(),
            links: vec![],
            source_hash: None,
            metadata_complete: true,
        });
        for (document, needle, kind, line, target) in [
            (
                class.clone(),
                "Target",
                "class",
                1,
                Target::Class("sample.Target".into()),
            ),
            (
                class.clone(),
                "target()",
                "method",
                2,
                Target::Class("sample.Target".into()),
            ),
            (
                class.clone(),
                "target;",
                "code",
                3,
                Target::Class("sample.Target".into()),
            ),
            (resource, "target", "resource", 1, Target::File(7)),
        ] {
            let start = document.source.find(needle).unwrap();
            let end = start + needle.len();
            app.open_search_hit(
                SearchHit {
                    origin: search::HitOrigin::retaining(document),
                    start,
                    end,
                    line,
                    kind: kind.into(),
                    node: String::new(),
                    preview: needle.into(),
                    preview_match: 0..needle.len(),
                },
                &context,
            );
            assert!(
                app.status.ends_with(&format!(":{line}")),
                "{kind} line status"
            );
            let tab = &mut app.tabs[app.selected];
            assert_eq!(tab.target, target, "{kind} destination");
            let Content::Text(document) = &mut tab.content else {
                panic!("{kind} did not open a source document");
            };
            assert_eq!(document.navigation_position(), start, "{kind} match");
            let output = context.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    document.show(ui, CodeTheme::Ocean, 14.0);
                });
            });
            assert!(
                has_red_line_marker(&output),
                "{kind} destination line is not painted"
            );
        }
    }
    #[test]
    fn deferred_search_metadata_refreshes_changed_source_and_rejects_stale_requests() {
        let mut tab = Tab {
            manifest_view: None,
            pinned: false,
            bookmarked: false,
            loading_navigation: true,
            source_hash: Some("original".into()),
            target: Target::Class("sample.Hello".into()),
            name: "sample.Hello".into(),
            content: Content::Text(Box::new(CodeDocument::new("return target;".into(), "java"))),
            note: Some("Loading navigation".into()),
        };
        let code = |source: &str, hash: &str| DecompiledCode {
            source: source.into(),
            source_hash: hash.into(),
            definitions: Vec::new(),
            links: vec![rdx::engine::CodeLink {
                start: source.find("target").unwrap_or(7),
                end: source.find("target").unwrap_or(7) + 6,
                label: "sample.Target".into(),
            }],
        };
        assert!(
            tab.attach_search_metadata("original", code("return other;", "original"))
                .is_err()
        );
        assert_eq!(tab.text(), Some("return target;"));
        assert!(tab.loading_navigation, "unannotated source remains hidden");
        if let Content::Text(document) = &mut tab.content {
            document.jump_to_range(7, 13).unwrap();
        }
        tab.attach_search_metadata("original", code("// fresh\nreturn target;", "changed"))
            .unwrap();
        assert_eq!(tab.text(), Some("// fresh\nreturn target;"));
        assert_eq!(tab.source_hash.as_deref(), Some("changed"));
        assert!(!tab.loading_navigation);
        assert!(tab.note.is_none());
        assert!(
            tab.attach_search_metadata("original", code("return target;", "original"))
                .is_err()
        );
        assert_eq!(tab.text(), Some("// fresh\nreturn target;"));
    }
    #[test]
    fn toolbar_fallback_refreshes_current_class_and_shared_engine_for_each_selection() {
        use rdx::alternate_source::FallbackEngine;
        let ctx = egui::Context::default();
        let mut app = navigation_test_app();
        let snapshot = ProjectSnapshot::open(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello.apk"),
        )
        .unwrap();
        app.tx
            .send(Event::Opened(app.generation, Ok(snapshot)))
            .unwrap();
        app.events(&ctx);
        let code = app
            .engine
            .as_mut()
            .unwrap()
            .decompile_shared("sample.Hello")
            .unwrap();
        app.display_code("sample.Hello".into(), code, None).unwrap();
        for selected in [
            FallbackEngine::Androguard,
            FallbackEngine::RadGuard,
            FallbackEngine::None,
        ] {
            let previous = app.alternate_fallback;
            app.alternate_fallback = selected;
            app.apply_fallback_change(previous, &ctx);
            assert!(app.busy, "changed selection must refresh current class");
            assert_eq!(
                app.shared_project
                    .as_ref()
                    .unwrap()
                    .engine()
                    .alternate_source_engine(),
                selected
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while app.busy {
                app.events(&ctx);
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            assert_eq!(
                app.engine.as_ref().unwrap().alternate_source_engine(),
                selected
            );
            assert_eq!(app.source_policies.get("sample.Hello"), Some(&selected));
            assert!(
                app.tabs[app.selected]
                    .text()
                    .unwrap()
                    .contains("return 42;")
            );
            app.apply_fallback_change(selected, &ctx);
            assert!(!app.busy, "unchanged selection keeps the current document");
        }
    }

    #[test]
    fn toolbar_fallback_label_wraps_without_overlap_and_disables_when_busy() {
        use rdx::alternate_source::FallbackEngine;
        for width in [800.0, 1200.0] {
            for selected in FallbackEngine::ALL {
                for busy in [false, true] {
                    let ctx = egui::Context::default();
                    let mut selected = selected;
                    let _ = ctx.run(egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 500.0))),
                        ..Default::default()
                    }, |ctx| {
                        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
                                ui.separator();
                                plain_menu_bar(ui, |ui| {
                                    for name in ["File", "View", "Search", "Tools", "Navigate"] {
                                        ui.menu_button(name, |_| {});
                                    }
                                });
                                ui.separator();
                                for icon in [Icon::Open, Icon::Reload, Icon::Back, Icon::Forward, Icon::Plugin] {
                                    icons::button(ui, icon, "toolbar action", true);
                                }
                                let search = icons::button(ui, Icon::Search, "Code search", true).rect;
                                if ui.available_size_before_wrap().x < crate::preferences_window::toolbar_controls_width(ui) {
                                    ui.end_row();
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.checkbox(&mut false, "Autohide");
                                    let (mcp, _) = ui.allocate_exact_size(egui::vec2(62.0, 28.0), egui::Sense::click());
                                    let dropdown = crate::preferences_window::fallback_selector(ui, "toolbar_fallback_decompiler", &mut selected, busy);
                                    let label = crate::preferences_window::fallback_label(ui).rect;
                                    assert_eq!(dropdown.enabled(), !busy);
                                    assert!(label.right() < dropdown.rect.left());
                                    assert!(dropdown.rect.right() < mcp.left());
                                    assert!(label.left() >= 0.0 && mcp.right() <= width);
                                    assert!(!search.intersects(label), "toolbar overlap at {width}px: search={search:?}, label={label:?}");
                                    if width == 800.0 {
                                        assert!(label.top() >= search.bottom(), "narrow toolbar gets a second row");
                                    } else {
                                        assert!(search.right() < label.left());
                                        assert!(label.top() < 40.0, "wide toolbar stays on one row");
                                    }
                                });
                            });
                        });
                    });
                }
            }
        }
    }

    #[test]
    fn plain_menu_labels_keep_hover_feedback_and_do_not_restyle_toolbar() {
        for visuals in [egui::Visuals::light(), egui::Visuals::dark()] {
            let context = egui::Context::default();
            context.set_visuals(visuals);
            let _ = context.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let original = ui.style().clone();
                    plain_menu_bar(ui, |ui| {
                        let widgets = &ui.visuals().widgets;
                        assert_eq!(widgets.inactive.weak_bg_fill, egui::Color32::TRANSPARENT);
                        assert_eq!(widgets.inactive.bg_stroke, egui::Stroke::NONE);
                        assert_eq!(widgets.hovered.expansion, 0.0);
                        assert_eq!(widgets.hovered.corner_radius, egui::CornerRadius::same(2));
                        assert_eq!(
                            widgets.hovered.weak_bg_fill,
                            original.visuals.widgets.hovered.weak_bg_fill
                        );
                        assert_ne!(widgets.hovered.weak_bg_fill, egui::Color32::TRANSPARENT);
                        assert_eq!(ui.ctx().style().as_ref(), original.as_ref());
                    });
                    assert_eq!(ui.style().as_ref(), original.as_ref());
                });
            });
        }
    }

    #[test]
    fn every_ui_choice_round_trips_to_settings() {
        let context = egui::Context::default();
        for appearance in [
            egui::ThemePreference::System,
            egui::ThemePreference::Light,
            egui::ThemePreference::Dark,
        ] {
            context.set_theme(appearance);
            for theme in CodeTheme::ALL {
                {
                    let settings = snapshot_preferences(
                        &context,
                        theme,
                        19.5,
                        CodeFont::default(),
                        true,
                        SearchPreferences {
                            keep_open: true,
                            ..Default::default()
                        },
                        false,
                    );
                    let encoded = serde_json::to_vec(&settings).unwrap();
                    let mut restored: Settings = serde_json::from_slice(&encoded).unwrap();
                    restored.normalize();
                    assert_eq!(
                        restored, settings,
                        "theme settings must survive normalization"
                    );
                    assert!(settings.word_wrap);
                    assert!(settings.search_keep_open);
                    assert!(!settings.usages_keep_open);
                    assert!(
                        !snapshot_preferences(
                            &context,
                            theme,
                            19.5,
                            CodeFont::default(),
                            false,
                            SearchPreferences::default(),
                            true,
                        )
                        .search_keep_open
                    );
                    assert_eq!(restored_interface_theme(&settings), appearance);
                    assert_eq!(restored_code_theme(&settings), theme);
                    assert_eq!(settings.font_size, 19.5);
                }
            }
        }
    }
    #[test]
    fn resource_navigation_uses_existing_back_forward_history() {
        let ctx = egui::Context::default();
        let (mut app, _, _) = history_fixture();
        let origin = app.current_location().unwrap();
        let source = "<resources><item name=\"title\">Hello</item></resources>".to_owned();
        let target = "resource://7f010000/string/title";
        let code = DecompiledCode {
            source_hash: rdx::engine::source_identity(&source),
            source,
            links: vec![],
            definitions: vec![],
        };
        app.tx
            .send(Event::Navigated(
                0,
                origin.clone(),
                None,
                Ok(NavigationResult {
                    class: target.into(),
                    code: Arc::new(code.into()),
                    position: 0,
                }),
            ))
            .unwrap();
        app.events(&ctx);
        assert_eq!(app.tabs[app.selected].target, Target::Class(target.into()));
        app.go_back(&ctx);
        wait_for_history(&mut app, &ctx);
        assert_eq!(app.current_location().unwrap().target, origin.target);
        app.go_forward(&ctx);
        wait_for_history(&mut app, &ctx);
        assert_eq!(
            app.current_location().unwrap().target,
            Target::Class(target.into())
        );
        assert!(app.diagnostics.is_empty(), "{:?}", app.diagnostics);
    }
    #[test]
    fn analysis_and_graph_navigation_supersede_pending_hits() {
        for graph in [false, true] {
            let mut app = navigation_test_app();
            let ctx = egui::Context::default();
            let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/navigation.dex");
            app.shared_project = Some(ProjectSnapshot::open(&fixture).unwrap());
            app.engine = Some(app.shared_project.as_ref().unwrap().engine().clone());
            let hit = sample_hit("sample.Caller", Some("older"), 0);
            app.open_search_hit(hit.clone(), &ctx);
            let request = app.interactive_requests.lock().unwrap().pop().unwrap();
            let InteractiveRequest::OpenHit(_, serial) = request else {
                panic!("expected queued open")
            };
            if graph {
                app.navigate_graph_method("sample.Target.doubleValue(I)I".into(), &ctx);
            } else {
                app.navigate_analysis_owner("sample.Target".into(), false, &ctx);
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                app.events(&ctx);
                if !app.tabs.is_empty() {
                    break;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert_eq!(app.tabs[app.selected].name, "sample.Target");
            let doc = Arc::new(SearchDocument {
                target: SearchTarget::Class("sample.Caller".into()),
                name: "sample.Caller".into(),
                source: "target".into(),
                syntax: "java".into(),
                links: vec![],
                source_hash: Some("older".into()),
                metadata_complete: true,
            });
            app.tx
                .send(Event::HitSource(app.generation, serial, hit, Ok(doc)))
                .unwrap();
            app.events(&ctx);
            assert_eq!(
                app.tabs[app.selected].name, "sample.Target",
                "late hit stole focus after analysis navigation"
            );
        }
    }

    #[test]
    fn memory_usage_formats_in_gb_and_reads_current_process() {
        assert_eq!(format_memory_usage(0), "usage: 0.00 GB");
        assert_eq!(format_memory_usage(512 * 1024 * 1024), "usage: 0.50 GB");
        assert_eq!(format_memory_usage(1536 * 1024 * 1024), "usage: 1.50 GB");
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert!(process_memory_bytes().is_some_and(|bytes| bytes > 0));
    }

    #[test]
    fn sidebar_filter_and_header_card_do_not_expand_side_panel() {
        let mut filter = String::from("test_query_with_many_characters");
        let title = "com.example.very.long.package.name.app";
        let subtitle = "com.example.very.long.package.name.apk · 32,806 classes";
        let ctx = egui::Context::default();
        let mut run_frame = |events: Vec<egui::Event>| -> egui::Rect {
            let mut panel_rect = egui::Rect::NOTHING;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 800.0),
                )),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                let resp = egui::SidePanel::left("project_test_panel")
                    .default_width(260.0)
                    .width_range(200.0..=440.0)
                    .resizable(true)
                    .show(ctx, |ui| {
                        let panel_left = ui.max_rect().left();
                        let panel_w = ui.max_rect().width();
                        let cr = egui::Rect::from_min_size(
                            egui::pos2(panel_left, ui.cursor().top()),
                            egui::vec2(panel_w, 44.0),
                        );
                        ui.allocate_exact_size(egui::vec2(0.0, 44.0), egui::Sense::hover());
                        let inner_rect = cr.shrink2(egui::vec2(9.0, 6.0));
                        ui.scope_builder(egui::UiBuilder::new().max_rect(inner_rect), |ui| {
                            ui.set_clip_rect(inner_rect);
                            ui.add(egui::Label::new(title).truncate());
                            ui.add(egui::Label::new(subtitle).truncate());
                        });
                        let sr = egui::Rect::from_min_size(
                            egui::pos2(panel_left, ui.cursor().top()),
                            egui::vec2(panel_w, 28.0),
                        );
                        ui.allocate_exact_size(egui::vec2(0.0, 28.0), egui::Sense::hover());
                        let edit_rect = egui::Rect::from_min_max(
                            egui::pos2(sr.left() + 26.0, sr.top() + 5.0),
                            egui::pos2(
                                (sr.right() - 26.0).max(sr.left() + 40.0),
                                sr.bottom() - 4.0,
                            ),
                        );
                        ui.scope_builder(egui::UiBuilder::new().max_rect(edit_rect), |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut filter)
                                    .frame(false)
                                    .margin(egui::Margin::ZERO)
                                    .desired_width(edit_rect.width()),
                            );
                        });
                        egui::ScrollArea::both()
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.label("Classes");
                            });
                    });
                panel_rect = resp.response.rect;
                egui::CentralPanel::default().show(ctx, |_| {});
            });
            panel_rect
        };

        let mut widths = Vec::new();
        for _ in 0..12 {
            widths.push(run_frame(Vec::new()).width());
        }
        assert!(
            widths
                .iter()
                .all(|&w| (w - widths[0]).abs() < 0.5 && w <= 262.0),
            "sidebar width drifted across frames: {widths:?}"
        );

        // Simulate dragging the resize handle left from ~260px down to 210px, then right to 330px.
        let edge_x = widths[0];
        let _ = run_frame(vec![egui::Event::PointerMoved(egui::pos2(edge_x, 200.0))]);
        let _ = run_frame(vec![egui::Event::PointerButton {
            pos: egui::pos2(edge_x, 200.0),
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        }]);
        let _ = run_frame(vec![egui::Event::PointerMoved(egui::pos2(210.0, 200.0))]);
        let shrunk = run_frame(vec![egui::Event::PointerButton {
            pos: egui::pos2(210.0, 200.0),
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }])
        .width();
        assert!(
            shrunk <= 220.0,
            "expected sidebar to shrink smoothly when dragged left, got {shrunk}"
        );

        // Now click inside the search box, type text, and verify width stays locked at `shrunk`.
        let _ = run_frame(vec![
            egui::Event::PointerMoved(egui::pos2(60.0, 62.0)),
            egui::Event::PointerButton {
                pos: egui::pos2(60.0, 62.0),
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: egui::pos2(60.0, 62.0),
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::Text("extra_chars".into()),
        ]);
        for _ in 0..5 {
            let w = run_frame(Vec::new()).width();
            assert!(
                (w - shrunk).abs() < 1.0,
                "sidebar width changed after focusing/typing in filter: expected ~{shrunk}, got {w}"
            );
        }

        // Finally drag right from `shrunk` up to 330px and verify it grows cleanly.
        let _ = run_frame(vec![egui::Event::PointerMoved(egui::pos2(shrunk, 200.0))]);
        let _ = run_frame(vec![egui::Event::PointerButton {
            pos: egui::pos2(shrunk, 200.0),
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        }]);
        let _ = run_frame(vec![egui::Event::PointerMoved(egui::pos2(330.0, 200.0))]);
        let grown = run_frame(vec![egui::Event::PointerButton {
            pos: egui::pos2(330.0, 200.0),
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }])
        .width();
        assert!(
            (320.0..=340.0).contains(&grown),
            "expected sidebar to grow smoothly when dragged right, got {grown}"
        );
    }

    #[test]
    fn welcome_state_renders_cleanly_for_empty_and_loaded_projects() {
        let project = Project {
            classes: vec!["demo.MainActivity".into(), "demo.Helper".into()],
            resources: vec![
                "AndroidManifest.xml".into(),
                "res/layout/main.xml".into(),
                "assets/config.json".into(),
            ],
        };
        for dark in [true, false] {
            for width in [420.0_f32, 960.0] {
                for loaded in [false, true] {
                    let ctx = egui::Context::default();
                    ctx.set_visuals(if dark {
                        egui::Visuals::dark()
                    } else {
                        egui::Visuals::light()
                    });
                    let input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(width, 720.0),
                        )),
                        ..Default::default()
                    };
                    let output = ctx.run(input, |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            let _ = render_welcome_state(
                                ui,
                                None,
                                loaded.then_some("demo.app"),
                                loaded.then_some(std::path::Path::new("/tmp/demo.apk")),
                                loaded.then_some(&project),
                                false,
                                false,
                                loaded,
                            );
                        });
                    });
                    assert!(
                        !output.shapes.is_empty(),
                        "expected painted welcome state for dark={dark}, width={width}, loaded={loaded}"
                    );
                    let card_rect = output
                        .shapes
                        .iter()
                        .filter_map(|clipped| match &clipped.shape {
                            egui::Shape::Vec(v) if v.len() == 3 => {
                                Some(v[1].visual_bounding_rect())
                            }
                            _ => None,
                        })
                        .find(|r| r.width() >= 260.0 && r.width() <= 580.0)
                        .expect("expected welcome card rect");
                    assert!(
                        (200.0..=520.0).contains(&card_rect.height()),
                        "welcome card height out of bounds: {card_rect:?} (width={width}, loaded={loaded})"
                    );
                    // Verify action tiles never overlap each other.
                    let tile_rects: Vec<egui::Rect> = output
                        .shapes
                        .iter()
                        .filter_map(|clipped| match &clipped.shape {
                            egui::Shape::Rect(r)
                                if (r.rect.height() - 56.0).abs() < 0.5
                                    && r.fill != egui::Color32::TRANSPARENT =>
                            {
                                Some(r.rect)
                            }
                            _ => None,
                        })
                        .collect();
                    assert_eq!(tile_rects.len(), 4, "expected 4 welcome action tiles");
                    for i in 0..tile_rects.len() {
                        for j in (i + 1)..tile_rects.len() {
                            assert!(
                                !tile_rects[i].intersects(tile_rects[j]),
                                "welcome action tiles overlap: {:?} vs {:?}",
                                tile_rects[i],
                                tile_rects[j]
                            );
                        }
                    }
                }
            }
        }
    }
}
