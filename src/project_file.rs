//! Persistent `.rdxproj` project folders for saving and reopening RDX sessions
//! without re-decompiling cached classes.
use crate::{
    engine::{NativeEngine, source_identity},
    plugin_analysis::SavedPluginAnalysis,
    search::SearchTarget,
    search_index::{PreparedEntry, SharedIndex, SnapshotStats},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

pub const PROJECT_EXTENSION: &str = "rdxproj";
pub const PROJECT_MANIFEST_FILE: &str = "project.json";
pub const PROJECT_FORMAT_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SavedTab {
    Class {
        name: String,
        #[serde(default)]
        pinned: bool,
        #[serde(default)]
        bookmarked: bool,
    },
    File {
        path: String,
        #[serde(default)]
        pinned: bool,
        #[serde(default)]
        bookmarked: bool,
    },
    ManifestSummary {
        path: String,
        #[serde(default)]
        pinned: bool,
        #[serde(default)]
        bookmarked: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProjectManifest {
    pub format_version: u32,
    pub rdx_version: String,
    pub apk_sha256: String,
    pub apk_display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded_apk: Option<String>,
    #[serde(default)]
    pub open_tabs: Vec<SavedTab>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tab: Option<usize>,
    #[serde(default)]
    pub plugin_analyses: Vec<SavedPluginAnalysis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_plugin_analysis: Option<String>,
    #[serde(default)]
    pub cached_classes: usize,
    #[serde(default)]
    pub total_classes: usize,
}

#[derive(Clone, Debug)]
pub struct SaveProjectOptions {
    pub copy_apk: bool,
    pub pre_decompile_all: bool,
}

impl Default for SaveProjectOptions {
    fn default() -> Self {
        Self {
            copy_apk: true,
            pre_decompile_all: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SaveProjectSummary {
    pub dir: PathBuf,
    pub snapshot: SnapshotStats,
    pub copied_apk: bool,
    pub pre_decompiled: usize,
    pub pre_decompile_errors: usize,
}

#[derive(Clone, Debug)]
pub struct LoadedProject {
    pub dir: PathBuf,
    pub manifest: ProjectManifest,
    pub resolved_apk: PathBuf,
    pub version_mismatch: bool,
}

/// If `path` is a `.rdxproj` folder (containing `project.json`) or the `project.json`
/// file inside it, returns the project directory path.
pub fn resolve_project_dir(path: &Path) -> Option<PathBuf> {
    if path.is_dir() && path.join(PROJECT_MANIFEST_FILE).is_file() {
        return Some(path.to_path_buf());
    }
    if path.is_file() && path.file_name() == Some(OsStr::new(PROJECT_MANIFEST_FILE)) {
        return path.parent().map(Path::to_path_buf);
    }
    None
}

pub fn is_project_path(path: &Path) -> bool {
    resolve_project_dir(path).is_some()
}

/// Ensure a user-chosen save destination ends in `.rdxproj` unless it is already an
/// existing project directory.
pub fn normalize_project_dir(path: &Path) -> PathBuf {
    if path.join(PROJECT_MANIFEST_FILE).is_file() {
        return path.to_path_buf();
    }
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case(PROJECT_EXTENSION))
    {
        return path.to_path_buf();
    }
    let mut os = path.as_os_str().to_os_string();
    os.push(".");
    os.push(PROJECT_EXTENSION);
    PathBuf::from(os)
}

pub fn embedded_apk_filename(source_apk: &Path) -> String {
    let ext = source_apk
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .filter(|e| matches!(e.as_str(), "apk" | "xapk" | "apks" | "dex"))
        .unwrap_or_else(|| "apk".into());
    format!("app.{ext}")
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        fs::File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn is_plain_filename(name: &str) -> bool {
    let mut components = Path::new(name).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

/// Read and validate `project.json` and locate the underlying APK/DEX WITHOUT hashing
/// the APK yet (fast enough for the UI thread; hash is verified in the background opener).
pub fn read_project_manifest(path: &Path, apk_override: Option<&Path>) -> Result<LoadedProject> {
    let dir = resolve_project_dir(path)
        .ok_or_else(|| anyhow!("Not a valid RDX project directory: {}", path.display()))?;
    let manifest_path = dir.join(PROJECT_MANIFEST_FILE);
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("Cannot read {}", manifest_path.display()))?;
    let manifest: ProjectManifest = serde_json::from_str(&raw)
        .with_context(|| format!("Invalid project manifest {}", manifest_path.display()))?;
    ensure!(
        manifest.format_version == PROJECT_FORMAT_VERSION,
        "Unsupported RDX project format version {} (expected {})",
        manifest.format_version,
        PROJECT_FORMAT_VERSION
    );

    let resolved_apk = if let Some(override_path) = apk_override {
        ensure!(
            override_path.is_file(),
            "Selected APK/DEX does not exist: {}",
            override_path.display()
        );
        override_path.to_path_buf()
    } else if let Some(embedded) = manifest.embedded_apk.as_deref() {
        ensure!(
            is_plain_filename(embedded),
            "Invalid embedded APK filename in project.json"
        );
        let candidate = dir.join(embedded);
        if candidate.is_file() {
            candidate
        } else if let Some(external) = manifest.apk_path.as_deref().map(PathBuf::from)
            && external.is_file()
        {
            external
        } else {
            bail!(
                "APK_MISSING: Project APK '{}' not found inside {} or at its original path",
                manifest.apk_display_name,
                dir.display()
            );
        }
    } else if let Some(external) = manifest.apk_path.as_deref().map(PathBuf::from)
        && external.is_file()
    {
        external
    } else {
        bail!(
            "APK_MISSING: Referenced APK '{}' was moved or deleted ({})",
            manifest.apk_display_name,
            manifest.apk_path.as_deref().unwrap_or("no path recorded")
        );
    };

    let version_mismatch = manifest.rdx_version != env!("CARGO_PKG_VERSION");
    Ok(LoadedProject {
        dir,
        manifest,
        resolved_apk,
        version_mismatch,
    })
}

/// Read and validate `project.json` and locate + hash-verify the underlying APK/DEX.
pub fn load_project(path: &Path) -> Result<LoadedProject> {
    load_project_with_apk_override(path, None)
}

pub fn load_project_with_apk_override(
    path: &Path,
    apk_override: Option<&Path>,
) -> Result<LoadedProject> {
    let loaded = read_project_manifest(path, apk_override)?;
    let actual_hash = sha256_file(&loaded.resolved_apk)?;
    ensure!(
        actual_hash.eq_ignore_ascii_case(&loaded.manifest.apk_sha256),
        "APK SHA-256 mismatch for {}: expected {}, got {}",
        loaded.resolved_apk.display(),
        loaded.manifest.apk_sha256,
        actual_hash
    );
    Ok(loaded)
}

/// Populate `engine.search_index()` in parallel for every top-level class that does not
/// yet have a complete cached entry. Uses the pure-Rust native decompiler directly (never
/// invoking external fallback subprocesses) and flushes prepared entries in batches.
pub fn pre_decompile_all(
    engine: &NativeEngine,
    classes: &[String],
    cancel: &AtomicBool,
    on_progress: impl Fn(usize, usize) + Send + Sync,
) -> Result<(usize, usize)> {
    let total = classes.len();
    if total == 0 {
        on_progress(0, 0);
        return Ok((0, 0));
    }
    let index = engine.search_index();
    let _interactive = index.begin_interactive();
    let missing = index.filter_missing_complete_classes(classes);
    let already_cached = total.saturating_sub(missing.len());
    on_progress(already_cached, total);
    if missing.is_empty() {
        return Ok((0, 0));
    }

    let cursor = AtomicUsize::new(0);
    let done = AtomicUsize::new(already_cached);
    let rendered = AtomicUsize::new(0);
    let errors = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(1, 16)
        .min(missing.len());
    const BATCH_SIZE: usize = 64;

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let mut worker_engine = engine.native_source_view();
            let index = &index;
            let missing = &missing;
            let cursor = &cursor;
            let done = &done;
            let rendered = &rendered;
            let errors = &errors;
            let on_progress = &on_progress;
            scope.spawn(move || {
                let mut batch: Vec<(SearchTarget, PreparedEntry)> = Vec::with_capacity(BATCH_SIZE);
                let cancelled = || cancel.load(Ordering::Relaxed);
                loop {
                    if cancelled() {
                        break;
                    }
                    let idx = cursor.fetch_add(1, Ordering::Relaxed);
                    if idx >= missing.len() {
                        break;
                    }
                    let class = &missing[idx];
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        worker_engine.decompile_search_until(class, &cancelled)
                    }));
                    match outcome {
                        Ok(Ok(code)) => {
                            let hash = source_identity(&code.source);
                            if let Some(prepared) = PreparedEntry::prepare_complete_class(
                                class,
                                &code.source,
                                &hash,
                                &code.links,
                                &code.definitions,
                                cancelled,
                            ) {
                                batch.push((SearchTarget::Class(class.clone()), prepared));
                                rendered.fetch_add(1, Ordering::Relaxed);
                                if batch.len() >= BATCH_SIZE {
                                    index.insert_prepared_batch(std::mem::take(&mut batch));
                                }
                            } else if cancelled() {
                                break;
                            }
                        }
                        Ok(Err(_)) if cancelled() => break,
                        Ok(Err(_)) | Err(_) => {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    let completed = done.fetch_add(1, Ordering::Relaxed) + 1;
                    if completed == total || completed.is_multiple_of(64) {
                        on_progress(completed, total);
                    }
                }
                if !cancelled() && !batch.is_empty() {
                    index.insert_prepared_batch(batch);
                }
            });
        }
    });

    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
    on_progress(total, total);
    Ok((
        rendered.load(Ordering::Relaxed),
        errors.load(Ordering::Relaxed),
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn save_project(
    dir: &Path,
    options: &SaveProjectOptions,
    manifest: &mut ProjectManifest,
    index: &SharedIndex,
    source_apk: &Path,
    engine_for_predecompile: Option<(&NativeEngine, &[String])>,
    cancel: &AtomicBool,
    on_progress: impl Fn(usize, usize) + Send + Sync,
) -> Result<SaveProjectSummary> {
    let mut pre_decompiled = 0;
    let mut pre_decompile_errors = 0;
    if options.pre_decompile_all
        && let Some((engine, classes)) = engine_for_predecompile
    {
        let (done, errs) = pre_decompile_all(engine, classes, cancel, on_progress)?;
        pre_decompiled = done;
        pre_decompile_errors = errs;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");

    ensure!(
        !dir.is_file(),
        "Cannot save RDX project over an existing regular file: {}",
        dir.display()
    );
    fs::create_dir_all(dir)
        .with_context(|| format!("Cannot create project directory {}", dir.display()))?;

    let mut copied_apk = false;
    if options.copy_apk {
        let embedded_name = embedded_apk_filename(source_apk);
        let dst_apk = dir.join(&embedded_name);
        let already_same = dst_apk.is_file()
            && (fs::canonicalize(&dst_apk).ok() == fs::canonicalize(source_apk).ok()
                || (fs::metadata(&dst_apk).ok().map(|m| m.len())
                    == fs::metadata(source_apk).ok().map(|m| m.len())
                    && sha256_file(&dst_apk)
                        .ok()
                        .is_some_and(|h| h.eq_ignore_ascii_case(&manifest.apk_sha256))));
        if !already_same {
            let tmp_apk = dir.join(format!("{embedded_name}.tmp"));
            fs::copy(source_apk, &tmp_apk).with_context(|| {
                format!(
                    "Cannot copy {} into {}",
                    source_apk.display(),
                    tmp_apk.display()
                )
            })?;
            fs::rename(&tmp_apk, &dst_apk)
                .with_context(|| format!("Cannot finalize {}", dst_apk.display()))?;
            copied_apk = true;
        }
        manifest.embedded_apk = Some(embedded_name);
    } else {
        manifest.embedded_apk = None;
    }

    if let Ok(canonical) = fs::canonicalize(source_apk) {
        manifest.apk_path = Some(canonical.to_string_lossy().into_owned());
    } else {
        manifest.apk_path = Some(source_apk.to_string_lossy().into_owned());
    }

    let snapshot = index.save_snapshot(dir)?;
    manifest.format_version = PROJECT_FORMAT_VERSION;
    manifest.rdx_version = env!("CARGO_PKG_VERSION").to_owned();
    manifest.cached_classes = snapshot.payloads;

    let manifest_tmp = dir.join(format!("{PROJECT_MANIFEST_FILE}.tmp"));
    let manifest_final = dir.join(PROJECT_MANIFEST_FILE);
    let json = serde_json::to_vec_pretty(manifest).context("Cannot serialize project.json")?;
    fs::write(&manifest_tmp, json)
        .with_context(|| format!("Cannot write {}", manifest_tmp.display()))?;
    fs::rename(&manifest_tmp, &manifest_final)
        .with_context(|| format!("Cannot finalize {}", manifest_final.display()))?;

    Ok(SaveProjectSummary {
        dir: dir.to_path_buf(),
        snapshot,
        copied_apk,
        pre_decompiled,
        pre_decompile_errors,
    })
}
