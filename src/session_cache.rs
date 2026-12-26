//! Centralized per-process temporary session manager with OS-backed lock ownership,
//! deterministic normal-shutdown cleanup, and lock-verified abandoned-session recovery.
//!
//! Layout under `<system-temp>/rdx-sessions/` (or per-UID fallback on shared Unix `/tmp`):
//! - `.cleanup.lock` — short-lived reader-writer coordination lock:
//!   - Session creation holds a **shared** lock while creating `<uuid>/`, locking
//!     `<uuid>/session.lock`, and writing `<uuid>/session.json`.
//!   - Recovery triage holds a non-blocking **exclusive** lock only while enumerating
//!     top-level entries, probing `session.lock` non-blockingly, and atomically renaming
//!     abandoned sessions into `.trash/`.
//! - `.trash/` — private deletion staging directory where each staged directory
//!   `<uuid>-<nonce>` is guarded by a sibling exclusive lock `.trash/<uuid>-<nonce>.lock`
//!   (a sibling file rather than a child file so Windows permits deleting the directory
//!   while the deleter still holds the guard lock).
//! - `<session-uuid>/` — RFC 4122 UUID v4 session directory owned by one RDX process:
//!   - `session.lock` — exclusive OS file lock held for the lifetime of the process
//!     with `O_CLOEXEC` / non-inheritable handle semantics so child processes never
//!     inherit ownership.
//!   - `session.json` — diagnostic metadata only (never trusted as authoritative paths).
//!   - `search/`, `invokes/`, `usage/`, `alternate/`, `source-search/`, `split-apk/`
//!     — lazily created disposable cache subdirectories.

use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, Metadata, OpenOptions, TryLockError},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Default periodic abandoned-session recovery interval (30 minutes).
pub const DEFAULT_CLEANUP_INTERVAL: Duration = Duration::from_secs(30 * 60);

const CLEANUP_LOCK_NAME: &str = ".cleanup.lock";
const TRASH_DIR_NAME: &str = ".trash";
pub(crate) const BG_PERMITS_DIR_NAME: &str = ".bg-index-permits";
const SESSION_LOCK_NAME: &str = "session.lock";
const SESSION_META_NAME: &str = "session.json";
const SESSION_META_TMP_NAME: &str = "session.json.tmp";
const MAX_SESSION_META_BYTES: u64 = 64 * 1024;
const MAX_DELETE_DEPTH: usize = 256;
const STARTUP_LOCK_RETRIES: usize = 3;
const STARTUP_LOCK_BACKOFF: Duration = Duration::from_millis(15);

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

static SHUTDOWN_SIGNAL: AtomicI32 = AtomicI32::new(0);
static PROCESS_MODE: OnceLock<SessionMode> = OnceLock::new();
static PROCESS_SESSION: OnceLock<Arc<SessionManager>> = OnceLock::new();

/// Execution mode recorded in `session.json` for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMode {
    Gui,
    Mcp,
    Cli,
    Library,
}

impl SessionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gui => "gui",
            Self::Mcp => "mcp",
            Self::Cli => "cli",
            Self::Library => "library",
        }
    }
}

/// Disposable temporary cache categories housed inside a session directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheCategory {
    Search,
    Invokes,
    Usage,
    Alternate,
    SourceSearch,
    SplitApk,
}

impl CacheCategory {
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::Invokes => "invokes",
            Self::Usage => "usage",
            Self::Alternate => "alternate",
            Self::SourceSearch => "source-search",
            Self::SplitApk => "split-apk",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionMetadata {
    schema_version: u32,
    session_id: String,
    app: String,
    version: String,
    mode: String,
    pid: u32,
    created_unix_ms: u128,
}

const STAGING_MARKER_KIND: &str = "trash_staging";

#[derive(Debug, Serialize, Deserialize)]
struct StagingMetadata {
    schema_version: u32,
    app: String,
    kind: String,
    session_id: String,
    staging_nonce: String,
    staged_unix_ms: u128,
}

/// Summary of one abandoned-session recovery pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub removed_sessions: usize,
    pub recovered_interrupted: usize,
    pub active_skipped: usize,
    pub skipped_uncertain: usize,
    pub failures: usize,
    pub reclaimed_bytes: u64,
    pub skipped_busy: bool,
    pub cancelled: bool,
    pub duration: Duration,
}

impl CleanupReport {
    /// Emit a single concise diagnostic line to stderr only when cleanup acted or hit an issue.
    /// Never writes to stdout so MCP stdio protocol framing stays clean.
    pub fn log_if_notable(&self, trigger: &str) {
        if self.removed_sessions == 0
            && self.recovered_interrupted == 0
            && self.failures == 0
            && self.skipped_uncertain == 0
        {
            return;
        }
        eprintln!(
            "rdx session cleanup ({trigger}): removed={} interrupted_recovered={} active_skipped={} uncertain_skipped={} failures={} reclaimed_bytes={} duration_ms={}",
            self.removed_sessions,
            self.recovered_interrupted,
            self.active_skipped,
            self.skipped_uncertain,
            self.failures,
            self.reclaimed_bytes,
            self.duration.as_millis()
        );
    }
}

// A concurrent fork can briefly hold a copy of the descriptor until exec.
// Closing only our copy can leave flock held past the end of this scope.
// Wrap successfully acquired locks only, and release at the same boundaries.
struct HeldLock(File);

impl Drop for HeldLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

struct ActiveSession {
    id: String,
    dir: PathBuf,
    lock_file: HeldLock,
}

enum SessionState {
    Uninitialized,
    Active(ActiveSession),
    ShuttingDown,
}

/// Centralized temporary-session manager scoped to a single managed root directory.
pub struct SessionManager {
    root: PathBuf,
    mode: SessionMode,
    state: Mutex<SessionState>,
    cleanup_running: AtomicBool,
}

impl SessionManager {
    /// Construct a lazy session manager rooted at `root`.
    /// Does not touch the filesystem until a cache is allocated or recovery runs.
    pub fn new_in(root: PathBuf, mode: SessionMode) -> Arc<Self> {
        Arc::new(Self {
            root,
            mode,
            state: Mutex::new(SessionState::Uninitialized),
            cleanup_running: AtomicBool::new(false),
        })
    }

    /// Managed sessions root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Current session identifier if lazily initialized and still active.
    pub fn session_id(&self) -> Option<String> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &*state {
            SessionState::Active(active) => Some(active.id.clone()),
            _ => None,
        }
    }

    /// Current session directory path if lazily initialized and still active.
    pub fn session_dir(&self) -> Option<PathBuf> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &*state {
            SessionState::Active(active) => Some(active.dir.clone()),
            _ => None,
        }
    }

    /// Eagerly initialize the session directory and acquire its exclusive OS lock if not yet active.
    ///
    /// Lock ordering invariant: whenever both `.cleanup.lock` and `self.state` are held,
    /// `.cleanup.lock` is ALWAYS acquired before `self.state` to prevent AB/BA deadlocks
    /// with concurrent startup/periodic recovery on the same `SessionManager`.
    pub fn ensure_initialized(&self) -> io::Result<PathBuf> {
        // Fast path: already active or shutting down (no OS lock needed).
        {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match &*state {
                SessionState::Active(active) => return Ok(active.dir.clone()),
                SessionState::ShuttingDown => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "RDX session is shutting down",
                    ));
                }
                SessionState::Uninitialized => {}
            }
        }

        // Slow path: acquire shared `.cleanup.lock` BEFORE locking `self.state`.
        ensure_private_dir(&self.root)?;
        let cleanup_lock_path = self.root.join(CLEANUP_LOCK_NAME);
        let cleanup_lock = open_lock_file_create(&cleanup_lock_path)?;
        cleanup_lock.lock_shared()?;
        let cleanup_lock = HeldLock(cleanup_lock);

        let result = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match &*state {
                SessionState::Active(active) => Ok(active.dir.clone()),
                SessionState::ShuttingDown => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "RDX session is shutting down",
                )),
                SessionState::Uninitialized => {
                    let active = self.create_session_under_cleanup_lock()?;
                    let dir = active.dir.clone();
                    *state = SessionState::Active(active);
                    Ok(dir)
                }
            }
        };

        drop(cleanup_lock);
        result
    }

    /// Return (creating lazily if needed) the category subdirectory inside this session.
    pub fn category_dir(&self, category: CacheCategory) -> io::Result<PathBuf> {
        let session_dir = self.ensure_initialized()?;
        let cat_dir = session_dir.join(category.dir_name());
        ensure_private_dir(&cat_dir)?;
        Ok(cat_dir)
    }

    /// Allocate a new private subdirectory under `<session>/<category>/<unique>`.
    pub fn allocate_dir(&self, category: CacheCategory) -> io::Result<PathBuf> {
        let cat_dir = self.category_dir(category)?;
        for _ in 0..16 {
            let nonce = random_hex_16()?;
            let path = cat_dir.join(nonce);
            match create_private_dir_new(&path) {
                Ok(()) => return Ok(path),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique session cache directory",
        ))
    }

    /// Allocate a new private file under `<session>/<category>/<prefix><nonce><suffix>`.
    pub fn allocate_file(
        &self,
        category: CacheCategory,
        prefix: &str,
        suffix: &str,
    ) -> io::Result<(File, PathBuf)> {
        let cat_dir = self.category_dir(category)?;
        for _ in 0..16 {
            let nonce = random_hex_16()?;
            let path = cat_dir.join(format!("{prefix}{nonce}{suffix}"));
            match open_private_file_new(&path) {
                Ok(file) => return Ok((file, path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique session temporary file",
        ))
    }

    /// Deterministically remove this session's temporary resources on normal shutdown.
    /// Idempotent and safe to call multiple times.
    pub fn shutdown(&self) {
        let taken = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match std::mem::replace(&mut *state, SessionState::ShuttingDown) {
                SessionState::Active(active) => Some(active),
                SessionState::Uninitialized | SessionState::ShuttingDown => None,
            }
        };
        let Some(ActiveSession { id, dir, lock_file }) = taken else {
            return;
        };

        // Apply the same ownership, metadata, and top-level structure safeguards as
        // abandoned-session recovery before deleting anything during normal shutdown.
        // If metadata is malformed or any unrecognized file/directory/symlink is present,
        // preserve the entire session directory intact and only release the OS lock.
        let dir_ok = fs::symlink_metadata(&dir).is_ok_and(|meta| is_safe_owned_dir(&meta));
        let meta_path = dir.join(SESSION_META_NAME);
        let meta_ok = fs::symlink_metadata(&meta_path)
            .is_ok_and(|meta| is_safe_owned_file(&meta) && meta.len() <= MAX_SESSION_META_BYTES)
            && validate_session_metadata(&meta_path, &id);
        if !dir_ok || !meta_ok || !validate_session_structure(&dir, true) {
            drop(lock_file);
            return;
        }

        // Remove only recognized disposable cache subdirectories while still holding
        // `session.lock` AND keeping `session.json` + `session.lock` on disk until every
        // cache directory is removed. If a temporary error (e.g. permission failure or
        // locked Windows handle) prevents removing a cache subdirectory, preserve both
        // ownership markers so subsequent startup/periodic recovery can still reclaim it.
        let cancel = AtomicBool::new(false);
        let mut all_caches_removed = true;
        match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let Ok(entry) = entry else {
                        all_caches_removed = false;
                        continue;
                    };
                    let file_name = entry.file_name();
                    let Some(name) = file_name.to_str() else {
                        all_caches_removed = false;
                        continue;
                    };
                    if name == SESSION_LOCK_NAME || name == SESSION_META_NAME {
                        continue;
                    }
                    if !is_recognized_category(name) {
                        // Never delete an unrecognized entry (e.g. created concurrently).
                        all_caches_removed = false;
                        continue;
                    }
                    let path = entry.path();
                    match fs::symlink_metadata(&path) {
                        Ok(meta) if is_safe_owned_dir(&meta) => {
                            match safe_remove_dir_all(&dir, &path, &cancel) {
                                Ok((_, true)) => {}
                                Ok((_, false)) | Err(_) => all_caches_removed = false,
                            }
                        }
                        Ok(_) => all_caches_removed = false,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => all_caches_removed = false,
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return,
            Err(_) => all_caches_removed = false,
        }

        if !all_caches_removed {
            // Preserve `session.json` and `session.lock` on disk, releasing only the OS lock
            // handle so future recovery passes recognize and reclaim the leftover session.
            drop(lock_file);
            return;
        }

        // All disposable caches are gone; remove `session.json` before releasing `session.lock`.
        match fs::remove_file(&meta_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                // Keep `session.lock` intact so recovery can finish cleanup later.
                drop(lock_file);
                return;
            }
        }

        // Release `session.lock` before removing the lock file and empty session directory
        // (required on Windows, where open handles prevent unlinking/removing parent dirs).
        drop(lock_file);
        let lock_path = dir.join(SESSION_LOCK_NAME);
        if fs::remove_file(&lock_path).is_ok() || !lock_path.exists() {
            let _ = fs::remove_dir(&dir);
        }
    }

    /// Non-blockingly inspect the managed session root and remove abandoned sessions.
    /// Active sessions holding `session.lock` are NEVER modified or deleted.
    pub fn recover_abandoned(&self, cancel: &AtomicBool) -> CleanupReport {
        self.recover_abandoned_with_retries(cancel, 1)
    }

    /// Startup recovery helper: retries acquiring the short-lived `.cleanup.lock` a few times
    /// if another RDX instance is mid-initialization, while never blocking on any session lock.
    pub fn recover_abandoned_startup(&self, cancel: &AtomicBool) -> CleanupReport {
        self.recover_abandoned_with_retries(cancel, STARTUP_LOCK_RETRIES)
    }

    fn recover_abandoned_with_retries(
        &self,
        cancel: &AtomicBool,
        lock_attempts: usize,
    ) -> CleanupReport {
        let started = Instant::now();
        let mut report = CleanupReport::default();

        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            report.duration = started.elapsed();
            return report;
        }

        if self
            .cleanup_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            report.skipped_busy = true;
            report.duration = started.elapsed();
            return report;
        }
        struct RunningReset<'a>(&'a AtomicBool);
        impl Drop for RunningReset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _running = RunningReset(&self.cleanup_running);

        // If the managed sessions root does not exist yet, there is nothing to clean.
        match fs::symlink_metadata(&self.root) {
            Ok(meta) => {
                if !is_safe_owned_dir(&meta) {
                    report.skipped_uncertain += 1;
                    report.duration = started.elapsed();
                    return report;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                report.duration = started.elapsed();
                return report;
            }
            Err(_) => {
                report.failures += 1;
                report.duration = started.elapsed();
                return report;
            }
        }

        // Acquire the short-lived exclusive `.cleanup.lock` non-blockingly.
        let cleanup_lock = match try_acquire_cleanup_lock(&self.root, lock_attempts, cancel) {
            CleanupLockAttempt::Acquired(file) => file,
            CleanupLockAttempt::Busy => {
                report.skipped_busy = true;
                report.duration = started.elapsed();
                return report;
            }
            CleanupLockAttempt::Cancelled => {
                report.cancelled = true;
                report.duration = started.elapsed();
                return report;
            }
            CleanupLockAttempt::Error => {
                report.failures += 1;
                report.duration = started.elapsed();
                return report;
            }
        };

        let self_session_id = self.session_id();
        let trash_dir = self.root.join(TRASH_DIR_NAME);
        let mut staged: Vec<StagedDeletion> = Vec::new();

        // Phase A (under exclusive `.cleanup.lock`): fast triage & atomic rename into `.trash/`.
        match fs::read_dir(&self.root) {
            Ok(entries) => {
                for entry in entries {
                    if cancel.load(Ordering::Relaxed) {
                        report.cancelled = true;
                        break;
                    }
                    let Ok(entry) = entry else {
                        report.failures += 1;
                        continue;
                    };
                    let file_name = entry.file_name();
                    let Some(name) = file_name.to_str() else {
                        report.skipped_uncertain += 1;
                        continue;
                    };
                    if name == CLEANUP_LOCK_NAME
                        || name == TRASH_DIR_NAME
                        || name == BG_PERMITS_DIR_NAME
                    {
                        continue;
                    }
                    if !is_valid_session_id(name) {
                        report.skipped_uncertain += 1;
                        continue;
                    }
                    if self_session_id.as_deref() == Some(name) {
                        continue;
                    }
                    let path = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&path) else {
                        report.skipped_uncertain += 1;
                        continue;
                    };
                    if !is_safe_owned_dir(&meta) {
                        report.skipped_uncertain += 1;
                        continue;
                    }

                    match self.triage_session_dir(&path, name, &trash_dir) {
                        TriageOutcome::Active => report.active_skipped += 1,
                        TriageOutcome::Uncertain => report.skipped_uncertain += 1,
                        TriageOutcome::Failed => report.failures += 1,
                        TriageOutcome::Staged(item) => staged.push(item),
                    }
                }
            }
            Err(_) => {
                report.failures += 1;
            }
        }

        // Also claim any abandoned leftovers inside `.trash/` from previously interrupted cleanups.
        if !cancel.load(Ordering::Relaxed)
            && let Ok(meta) = fs::symlink_metadata(&trash_dir)
        {
            if is_safe_owned_dir(&meta) {
                collect_interrupted_trash(&trash_dir, cancel, &mut staged, &mut report);
            } else {
                report.skipped_uncertain += 1;
            }
        }

        // Release `.cleanup.lock` BEFORE performing potentially expensive recursive deletions.
        drop(cleanup_lock);

        // Phase B (outside `.cleanup.lock`): safely remove each staged directory under its sibling lock.
        for item in staged {
            if cancel.load(Ordering::Relaxed) {
                report.cancelled = true;
                break;
            }
            match safe_remove_dir_all(&trash_dir, &item.dir, cancel) {
                Ok((bytes, true)) => {
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                    if item.from_abandoned_session {
                        report.removed_sessions += 1;
                    } else {
                        report.recovered_interrupted += 1;
                    }
                    drop(item.guard_lock);
                    let _ = fs::remove_file(&item.guard_lock_path);
                }
                Ok((bytes, false)) => {
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                    if cancel.load(Ordering::Relaxed) {
                        report.cancelled = true;
                    } else {
                        report.failures += 1;
                    }
                    drop(item.guard_lock);
                }
                Err(_) => {
                    report.failures += 1;
                    drop(item.guard_lock);
                }
            }
        }

        report.duration = started.elapsed();
        report
    }

    fn triage_session_dir(
        &self,
        session_dir: &Path,
        session_id: &str,
        trash_dir: &Path,
    ) -> TriageOutcome {
        let lock_path = session_dir.join(SESSION_LOCK_NAME);
        let lock_meta = match fs::symlink_metadata(&lock_path) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return TriageOutcome::Uncertain,
        };

        let held_lock = match lock_meta {
            Some(meta) => {
                if !is_safe_owned_file(&meta) {
                    return TriageOutcome::Uncertain;
                }
                let Ok(file) = open_lock_file_existing(&lock_path) else {
                    return TriageOutcome::Uncertain;
                };
                match file.try_lock() {
                    Ok(()) => Some(HeldLock(file)),
                    Err(TryLockError::WouldBlock) => return TriageOutcome::Active,
                    Err(TryLockError::Error(_)) => return TriageOutcome::Uncertain,
                }
            }
            None => {
                // Exclusive `.cleanup.lock` guarantees no live process is mid-initialization.
                // Only treat a lockless UUID directory as an abandoned partial init if it is
                // completely empty; any non-empty lockless directory is preserved conservatively.
                let Ok(mut iter) = fs::read_dir(session_dir) else {
                    return TriageOutcome::Uncertain;
                };
                if iter.next().is_some() {
                    return TriageOutcome::Uncertain;
                }
                None
            }
        };

        // Validate session identity metadata and recognized cache structure before deletion.
        // Preserve any directory with malformed/mismatched metadata or unrecognized entries.
        let meta_path = session_dir.join(SESSION_META_NAME);
        let has_valid_metadata = match fs::symlink_metadata(&meta_path) {
            Ok(meta) => {
                if !is_safe_owned_file(&meta) || meta.len() > MAX_SESSION_META_BYTES {
                    return TriageOutcome::Uncertain;
                }
                if !validate_session_metadata(&meta_path, session_id) {
                    return TriageOutcome::Uncertain;
                }
                true
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(_) => return TriageOutcome::Uncertain,
        };

        if !validate_session_structure(session_dir, has_valid_metadata) {
            return TriageOutcome::Uncertain;
        }

        if ensure_private_dir(trash_dir).is_err() {
            return TriageOutcome::Failed;
        }

        let Ok(nonce) = random_hex_8() else {
            return TriageOutcome::Failed;
        };
        let staged_name = format!("{session_id}-{nonce}");
        let staged_dir = trash_dir.join(&staged_name);
        let guard_lock_path = trash_dir.join(format!("{staged_name}.lock"));
        let Ok(mut guard_lock) = open_private_file_new(&guard_lock_path) else {
            return TriageOutcome::Failed;
        };
        if guard_lock.try_lock().is_err() {
            drop(guard_lock);
            let _ = fs::remove_file(&guard_lock_path);
            return TriageOutcome::Failed;
        }
        // Persist verifiable staging ownership metadata inside the sibling lock file
        // BEFORE atomically renaming the abandoned session into `.trash/`.
        if write_staging_marker(&mut guard_lock, session_id, &nonce).is_err() {
            drop(guard_lock);
            let _ = fs::remove_file(&guard_lock_path);
            return TriageOutcome::Failed;
        }

        // Drop `session.lock` before renaming the directory so Windows permits `MoveFileExW`.
        // This is race-free because we hold the exclusive `.cleanup.lock` across the rename.
        drop(held_lock);

        if fs::rename(session_dir, &staged_dir).is_err() {
            drop(guard_lock);
            let _ = fs::remove_file(&guard_lock_path);
            return TriageOutcome::Failed;
        }

        TriageOutcome::Staged(StagedDeletion {
            dir: staged_dir,
            guard_lock_path,
            guard_lock: HeldLock(guard_lock),
            from_abandoned_session: true,
        })
    }

    /// Must be called while the caller holds the shared `.cleanup.lock` and `self.state`.
    fn create_session_under_cleanup_lock(&self) -> io::Result<ActiveSession> {
        for _ in 0..16 {
            let id = generate_session_id()?;
            let dir = self.root.join(&id);
            match create_private_dir_new(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }

            let init_result = (|| -> io::Result<ActiveSession> {
                let lock_path = dir.join(SESSION_LOCK_NAME);
                let lock_file = open_private_file_new(&lock_path)?;
                lock_file.try_lock().map_err(|err| match err {
                    TryLockError::WouldBlock => {
                        io::Error::new(io::ErrorKind::WouldBlock, "session lock busy")
                    }
                    TryLockError::Error(e) => e,
                })?;

                let created_unix_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                let metadata = SessionMetadata {
                    schema_version: 1,
                    session_id: id.clone(),
                    app: "rdx".into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                    mode: self.mode.as_str().into(),
                    pid: std::process::id(),
                    created_unix_ms,
                };
                // Write `session.json` atomically via `.tmp` + rename so a crash mid-write
                // never leaves a truncated `session.json`.
                let meta_tmp_path = dir.join(SESSION_META_TMP_NAME);
                let mut meta_file = open_private_file_new(&meta_tmp_path)?;
                let bytes = serde_json::to_vec_pretty(&metadata)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                meta_file.write_all(&bytes)?;
                meta_file.write_all(b"\n")?;
                drop(meta_file);
                fs::rename(&meta_tmp_path, dir.join(SESSION_META_NAME))?;

                Ok(ActiveSession {
                    id,
                    dir: dir.clone(),
                    lock_file: HeldLock(lock_file),
                })
            })();

            match init_result {
                Ok(active) => return Ok(active),
                Err(err) => {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(err);
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique session directory",
        ))
    }

    /// Start an interruptible background thread that runs abandoned-session recovery
    /// (optionally immediately on startup, and then every `interval`).
    pub fn start_background_cleanup(
        self: &Arc<Self>,
        interval: Duration,
        run_immediately: bool,
    ) -> io::Result<PeriodicCleanup> {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let cancel = Arc::new(AtomicBool::new(false));
        let completed_runs = Arc::new(AtomicUsize::new(0));

        let manager = Arc::clone(self);
        let stop_worker = Arc::clone(&stop);
        let cancel_worker = Arc::clone(&cancel);
        let runs_worker = Arc::clone(&completed_runs);

        let handle = thread::Builder::new()
            .name("rdx-session-cleanup".into())
            .spawn(move || {
                if run_immediately && !cancel_worker.load(Ordering::Relaxed) {
                    let report = manager.recover_abandoned_startup(&cancel_worker);
                    report.log_if_notable("startup");
                    runs_worker.fetch_add(1, Ordering::Release);
                }
                let (lock, cvar) = &*stop_worker;
                loop {
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard || cancel_worker.load(Ordering::Relaxed) {
                        break;
                    }
                    let (guard, _timeout) = cvar
                        .wait_timeout_while(guard, interval, |stopped| !*stopped)
                        .unwrap_or_else(|e| e.into_inner());
                    if *guard || cancel_worker.load(Ordering::Relaxed) {
                        break;
                    }
                    drop(guard);

                    let report = manager.recover_abandoned(&cancel_worker);
                    report.log_if_notable("periodic");
                    runs_worker.fetch_add(1, Ordering::Release);
                }
            })?;

        Ok(PeriodicCleanup {
            stop,
            cancel,
            completed_runs,
            handle: Some(handle),
        })
    }
}

struct StagedDeletion {
    dir: PathBuf,
    guard_lock_path: PathBuf,
    guard_lock: HeldLock,
    from_abandoned_session: bool,
}

enum TriageOutcome {
    Active,
    Uncertain,
    Failed,
    Staged(StagedDeletion),
}

enum CleanupLockAttempt {
    Acquired(HeldLock),
    Busy,
    Cancelled,
    Error,
}

fn try_acquire_cleanup_lock(
    root: &Path,
    attempts: usize,
    cancel: &AtomicBool,
) -> CleanupLockAttempt {
    let lock_path = root.join(CLEANUP_LOCK_NAME);
    let Ok(file) = open_lock_file_create(&lock_path) else {
        return CleanupLockAttempt::Error;
    };
    let tries = attempts.max(1);
    for attempt in 0..tries {
        if cancel.load(Ordering::Relaxed) {
            return CleanupLockAttempt::Cancelled;
        }
        match file.try_lock() {
            Ok(()) => return CleanupLockAttempt::Acquired(HeldLock(file)),
            Err(TryLockError::WouldBlock) => {
                if attempt + 1 < tries {
                    thread::sleep(STARTUP_LOCK_BACKOFF);
                }
            }
            Err(TryLockError::Error(_)) => return CleanupLockAttempt::Error,
        }
    }
    CleanupLockAttempt::Busy
}

fn collect_interrupted_trash(
    trash_dir: &Path,
    cancel: &AtomicBool,
    staged: &mut Vec<StagedDeletion>,
    report: &mut CleanupReport,
) {
    let Ok(entries) = fs::read_dir(trash_dir) else {
        report.failures += 1;
        return;
    };
    let mut lock_files = Vec::new();
    for entry in entries.flatten() {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            return;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            report.skipped_uncertain += 1;
            continue;
        };
        if let Some(stem) = name.strip_suffix(".lock") {
            if parse_trash_entry_name(stem).is_some() {
                lock_files.push((entry.path(), stem.to_owned()));
            } else {
                report.skipped_uncertain += 1;
            }
            continue;
        }
        let Some((uuid, nonce)) = parse_trash_entry_name(name) else {
            report.skipped_uncertain += 1;
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            report.skipped_uncertain += 1;
            continue;
        };
        if !is_safe_owned_dir(&meta) {
            report.skipped_uncertain += 1;
            continue;
        }
        // NEVER manufacture a missing sibling marker/lock file for an existing `.trash/`
        // directory: require an existing, owned, non-symlink sibling `.lock` file whose
        // contents prove RDX previously staged this exact `(uuid, nonce)`.
        let guard_lock_path = trash_dir.join(format!("{name}.lock"));
        let Ok(mut guard_lock) = open_lock_file_existing(&guard_lock_path) else {
            report.skipped_uncertain += 1;
            continue;
        };
        match guard_lock.try_lock() {
            Ok(()) => {
                if validate_staging_marker(&mut guard_lock, uuid, nonce) {
                    staged.push(StagedDeletion {
                        dir: path,
                        guard_lock_path,
                        guard_lock: HeldLock(guard_lock),
                        from_abandoned_session: false,
                    });
                } else {
                    report.skipped_uncertain += 1;
                }
            }
            Err(TryLockError::WouldBlock) => {
                // Another cleanup worker is actively removing this staged directory.
            }
            Err(TryLockError::Error(_)) => report.skipped_uncertain += 1,
        }
    }

    // Remove legitimate orphaned `.trash/<uuid>-<nonce>.lock` staging markers whose
    // staged directory is absent (interrupted before rename or after directory deletion).
    // Preserve malformed, mismatched, or actively locked marker files.
    for (lock_path, stem) in lock_files {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            return;
        }
        let Some((uuid, nonce)) = parse_trash_entry_name(&stem) else {
            continue;
        };
        match fs::symlink_metadata(trash_dir.join(&stem)) {
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                report.skipped_uncertain += 1;
                continue;
            }
        }
        let Ok(mut file) = open_lock_file_existing(&lock_path) else {
            report.skipped_uncertain += 1;
            continue;
        };
        match file.try_lock() {
            Ok(()) => {
                if validate_staging_marker(&mut file, uuid, nonce) {
                    drop(file);
                    let _ = fs::remove_file(&lock_path);
                } else {
                    report.skipped_uncertain += 1;
                }
            }
            Err(TryLockError::WouldBlock) => {
                // Active worker holding this staging marker.
            }
            Err(TryLockError::Error(_)) => report.skipped_uncertain += 1,
        }
    }
}

/// Handle to the interruptible background cleanup worker.
pub struct PeriodicCleanup {
    stop: Arc<(Mutex<bool>, Condvar)>,
    cancel: Arc<AtomicBool>,
    completed_runs: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl PeriodicCleanup {
    /// Number of completed recovery passes observed on this background worker.
    pub fn completed_runs(&self) -> usize {
        self.completed_runs.load(Ordering::Acquire)
    }

    /// Stop the background worker promptly without waiting for the periodic interval.
    pub fn stop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        {
            let (lock, cvar) = &*self.stop;
            let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PeriodicCleanup {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Process-scoped guard installed at entry in `main()`.
/// Coordinates graceful shutdown: stops periodic cleanup, flushes/removes search
/// caches, and cleanly removes this process's session directory.
pub struct SessionGuard {
    manager: Arc<SessionManager>,
    periodic: Option<PeriodicCleanup>,
}

impl SessionGuard {
    /// Configure the process session mode, optionally install signal handlers and
    /// start background startup + 30-minute periodic abandoned-session recovery.
    pub fn start(mode: SessionMode, enable_background_cleanup: bool) -> Self {
        let _ = PROCESS_MODE.set(mode);
        // Only intercept signals when a loop can act on shutdown_requested().
        // CLI export opts in once its cancellable job is running.
        if matches!(mode, SessionMode::Gui | SessionMode::Mcp) {
            install_signal_handlers();
        }
        let manager = process_session();
        let periodic = if enable_background_cleanup {
            manager
                .start_background_cleanup(DEFAULT_CLEANUP_INTERVAL, true)
                .ok()
        } else {
            None
        };
        Self { manager, periodic }
    }

    /// Explicit idempotent shutdown (also invoked automatically on `Drop`).
    pub fn shutdown(&mut self) {
        if let Some(mut periodic) = self.periodic.take() {
            periodic.stop();
        }
        crate::search_index::shutdown_owned_directories();
        self.manager.shutdown();
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Return the shared process-level session manager (lazily initialized on first call).
pub fn process_session() -> Arc<SessionManager> {
    PROCESS_SESSION
        .get_or_init(|| {
            let mode = PROCESS_MODE.get().copied().unwrap_or(SessionMode::Library);
            SessionManager::new_in(default_sessions_root(), mode)
        })
        .clone()
}

/// Compute the default managed sessions root under the system temporary directory.
/// On shared Unix `/tmp`, falls back to `rdx-sessions-u<euid>` if `rdx-sessions` is
/// owned by another user or is a symlink.
pub fn default_sessions_root() -> PathBuf {
    let base = std::env::temp_dir();
    let primary = base.join("rdx-sessions");
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::symlink_metadata(&primary)
            && !is_safe_owned_dir(&meta)
        {
            return base.join(format!("rdx-sessions-u{}", current_euid()));
        }
    }
    primary
}

/// True if a graceful termination signal (`SIGTERM` or `SIGINT`) has been received.
pub fn shutdown_requested() -> bool {
    SHUTDOWN_SIGNAL.load(Ordering::Relaxed) != 0
}

#[cfg(unix)]
extern "C" fn handle_termination_signal(sig: libc::c_int) {
    // Async-signal-safe: lock-free atomic store only.
    SHUTDOWN_SIGNAL.store(sig, Ordering::Relaxed);
}

/// Install async-signal-safe graceful termination handlers (`SIGTERM`/`SIGINT` on Unix).
/// Uses `SA_RESETHAND` without `SA_RESTART` so the first signal requests clean unwind
/// and interrupts blocking reads, while a second signal uses the OS default action.
pub fn install_signal_handlers() {
    #[cfg(unix)]
    {
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handle_termination_signal as *const () as usize;
            action.sa_flags = libc::SA_RESETHAND;
            libc::sigemptyset(&mut action.sa_mask);
            let _ = libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        });
    }
}

/// Validate RFC 4122 UUID v4 lowercase session directory names (`xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`).
pub fn is_valid_session_id(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            }
            14 => {
                if b != b'4' {
                    return false;
                }
            }
            19 => {
                if !matches!(b, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

fn is_recognized_category(name: &str) -> bool {
    matches!(
        name,
        "search" | "invokes" | "usage" | "alternate" | "source-search" | "split-apk"
    )
}

fn validate_session_metadata(meta_path: &Path, expected_session_id: &str) -> bool {
    use std::io::Read;
    let Ok(file) = open_readonly_nofollow(meta_path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_SESSION_META_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_SESSION_META_BYTES
    {
        return false;
    }
    let Ok(meta) = serde_json::from_slice::<SessionMetadata>(&bytes) else {
        return false;
    };
    meta.schema_version == 1
        && meta.app == "rdx"
        && meta.session_id == expected_session_id
        && !meta.version.is_empty()
        && matches!(meta.mode.as_str(), "gui" | "mcp" | "cli" | "library")
}

fn validate_session_structure(session_dir: &Path, has_valid_metadata: bool) -> bool {
    let Ok(entries) = fs::read_dir(session_dir) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            return false;
        };
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            return false;
        };
        if name == SESSION_LOCK_NAME {
            if !is_safe_owned_file(&meta) {
                return false;
            }
        } else if name == SESSION_META_NAME {
            if !has_valid_metadata || !is_safe_owned_file(&meta) {
                return false;
            }
        } else if name == SESSION_META_TMP_NAME {
            // Only valid when a session crashed before atomically renaming `session.json.tmp`.
            if has_valid_metadata || !is_safe_owned_file(&meta) {
                return false;
            }
        } else if is_recognized_category(name) {
            if !has_valid_metadata || !is_safe_owned_dir(&meta) {
                return false;
            }
        } else {
            // Unrecognized file, directory, or symlink inside session root -> preserve conservatively.
            return false;
        }
    }
    true
}

fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if !is_safe_owned_file(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to read symlink or foreign-owned metadata file",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    ensure_cloexec(&file)?;
    Ok(file)
}

fn parse_trash_entry_name(name: &str) -> Option<(&str, &str)> {
    let (uuid, nonce) = name.rsplit_once('-')?;
    (is_valid_session_id(uuid)
        && nonce.len() == 16
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .then_some((uuid, nonce))
}

fn write_staging_marker(file: &mut File, session_id: &str, staging_nonce: &str) -> io::Result<()> {
    let staged_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let marker = StagingMetadata {
        schema_version: 1,
        app: "rdx".into(),
        kind: STAGING_MARKER_KIND.into(),
        session_id: session_id.to_owned(),
        staging_nonce: staging_nonce.to_owned(),
        staged_unix_ms,
    };
    let bytes = serde_json::to_vec(&marker).map_err(|e| io::Error::other(e.to_string()))?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.flush()
}

fn validate_staging_marker(
    file: &mut File,
    expected_session_id: &str,
    expected_nonce: &str,
) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !is_owned_by_current_user(&meta) || !meta.is_file() || meta.len() > MAX_SESSION_META_BYTES {
        return false;
    }
    if file.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    let mut bytes = Vec::new();
    if file
        .take(MAX_SESSION_META_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_SESSION_META_BYTES
    {
        return false;
    }
    let Ok(marker) = serde_json::from_slice::<StagingMetadata>(&bytes) else {
        return false;
    };
    marker.schema_version == 1
        && marker.app == "rdx"
        && marker.kind == STAGING_MARKER_KIND
        && marker.session_id == expected_session_id
        && marker.staging_nonce == expected_nonce
}

fn generate_session_id() -> io::Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

fn random_hex_16() -> io::Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(format!("{:032x}", u128::from_le_bytes(b)))
}

fn random_hex_8() -> io::Result<String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(format!("{:016x}", u64::from_le_bytes(b)))
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` is always safe and has no failure modes.
    unsafe { libc::geteuid() }
}

fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn is_owned_by_current_user(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.uid() == current_euid()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn is_safe_owned_dir(meta: &Metadata) -> bool {
    !is_symlink_or_reparse(meta) && meta.is_dir() && is_owned_by_current_user(meta)
}

fn is_safe_owned_file(meta: &Metadata) -> bool {
    !is_symlink_or_reparse(meta) && meta.is_file() && is_owned_by_current_user(meta)
}

fn create_private_dir_new(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

pub(crate) fn ensure_private_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !is_safe_owned_dir(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("unsafe or foreign-owned directory: {}", path.display()),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => match create_private_dir_new(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(path)?;
                if !is_safe_owned_dir(&meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("unsafe or foreign-owned directory: {}", path.display()),
                    ));
                }
                Ok(())
            }
            Err(e) => Err(e),
        },
        Err(err) => Err(err),
    }
}

fn open_private_file_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    ensure_cloexec(&file)?;
    Ok(file)
}

fn open_lock_file_existing(path: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if !is_safe_owned_file(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to open symlink or foreign-owned lock file",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    ensure_cloexec(&file)?;
    Ok(file)
}

pub(crate) fn open_lock_file_create(path: &Path) -> io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !is_safe_owned_file(&meta)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to open symlink or foreign-owned lock file",
        ));
    }
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    ensure_cloexec(&file)?;
    let meta = file.metadata()?;
    if !is_owned_by_current_user(&meta) || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "lock file ownership check failed",
        ));
    }
    Ok(file)
}

fn ensure_cloexec(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();
        // SAFETY: setting FD_CLOEXEC on a valid file descriptor owned by `file`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        if (flags & libc::FD_CLOEXEC) == 0 {
            let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            if rc == -1 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

fn remove_link_or_file(path: &Path, meta: &Metadata) -> io::Result<()> {
    #[cfg(windows)]
    {
        if is_symlink_or_reparse(meta) && meta.is_dir() {
            return fs::remove_dir(path);
        }
    }
    let _ = meta;
    fs::remove_file(path)
}

/// Iteratively remove `target` (verified to be contained inside `boundary`) without
/// ever following symlinks or Windows reparse points/junctions.
/// Returns `(reclaimed_bytes, completed_without_errors_or_cancel)`.
fn safe_remove_dir_all(
    boundary: &Path,
    target: &Path,
    cancel: &AtomicBool,
) -> io::Result<(u64, bool)> {
    if !target.starts_with(boundary) || target == boundary {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target escapes managed deletion boundary",
        ));
    }
    let root_meta = fs::symlink_metadata(target)?;
    if !is_safe_owned_dir(&root_meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to recursively delete symlink or foreign directory",
        ));
    }

    let mut reclaimed = 0u64;
    let mut all_ok = true;
    let mut to_visit: Vec<(PathBuf, usize)> = vec![(target.to_path_buf(), 0)];
    let mut dirs_post_order: Vec<PathBuf> = Vec::new();

    while let Some((dir, depth)) = to_visit.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Ok((reclaimed, false));
        }
        if depth > MAX_DELETE_DEPTH {
            all_ok = false;
            continue;
        }
        dirs_post_order.push(dir.clone());
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                all_ok = false;
                continue;
            }
        };
        for entry in entries {
            if cancel.load(Ordering::Relaxed) {
                return Ok((reclaimed, false));
            }
            let Ok(entry) = entry else {
                all_ok = false;
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                all_ok = false;
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                // Remove only the symlink/junction itself; NEVER descend into its target.
                if remove_link_or_file(&path, &meta).is_err() {
                    all_ok = false;
                }
            } else if meta.is_dir() {
                if !is_owned_by_current_user(&meta) {
                    all_ok = false;
                    continue;
                }
                to_visit.push((path, depth + 1));
            } else {
                let len = meta.len();
                match fs::remove_file(&path) {
                    Ok(()) => reclaimed = reclaimed.saturating_add(len),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => all_ok = false,
                }
            }
        }
    }

    for dir in dirs_post_order.into_iter().rev() {
        if cancel.load(Ordering::Relaxed) {
            return Ok((reclaimed, false));
        }
        match fs::remove_dir(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => all_ok = false,
        }
    }

    Ok((reclaimed, all_ok))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_abandoned_session(root: &Path, payload_bytes: usize) -> PathBuf {
        let mgr = SessionManager::new_in(root.to_path_buf(), SessionMode::Gui);
        let search_dir = mgr.allocate_dir(CacheCategory::Search).unwrap();
        fs::write(search_dir.join("sources.pack"), vec![b'A'; payload_bytes]).unwrap();
        let inv_dir = mgr.allocate_dir(CacheCategory::Invokes).unwrap();
        fs::write(inv_dir.join("shard.bin"), vec![b'B'; 64]).unwrap();
        let dir = mgr.session_dir().unwrap();
        // Simulate forced termination: drop `SessionManager` WITHOUT calling `shutdown()`.
        // OS releases `session.lock` while leaving the directory and payload intact.
        drop(mgr);
        assert!(dir.exists());
        dir
    }

    #[test]
    #[cfg(unix)]
    fn cleanup_respects_owner_lifetime_even_with_a_pre_exec_descriptor_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let owner = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let dir = owner.ensure_initialized().unwrap();
        // A dup shares the original lock just like a fork before CLOEXEC.
        let inherited = {
            let state = owner.state.lock().unwrap();
            let SessionState::Active(session) = &*state else {
                panic!("expected active session");
            };
            session.lock_file.0.try_clone().unwrap()
        };
        let cleaner = SessionManager::new_in(root, SessionMode::Mcp);
        let cancel = AtomicBool::new(false);
        assert_eq!(cleaner.recover_abandoned(&cancel).active_skipped, 1);
        assert!(dir.is_dir());
        drop(owner);
        assert_eq!(cleaner.recover_abandoned(&cancel).removed_sessions, 1);
        assert!(!dir.exists());
        drop(inherited);
    }

    #[test]
    fn normal_lifecycle_populates_all_categories_and_cleans_deterministically() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let mgr = SessionManager::new_in(root.clone(), SessionMode::Gui);

        // Lazy initialization: root does not exist until first allocation.
        assert!(mgr.session_id().is_none());
        assert!(!root.exists());

        let search = mgr.allocate_dir(CacheCategory::Search).unwrap();
        let invokes = mgr.allocate_dir(CacheCategory::Invokes).unwrap();
        let usage = mgr.allocate_dir(CacheCategory::Usage).unwrap();
        let alternate = mgr.allocate_dir(CacheCategory::Alternate).unwrap();
        let source_search = mgr.allocate_dir(CacheCategory::SourceSearch).unwrap();
        let (mut split_file, split_path) = mgr
            .allocate_file(CacheCategory::SplitApk, "rdx-split-", ".apk")
            .unwrap();
        split_file.write_all(b"split-bytes").unwrap();
        drop(split_file);

        let session_id = mgr.session_id().unwrap();
        let session_dir = mgr.session_dir().unwrap();
        assert!(is_valid_session_id(&session_id));
        assert_eq!(session_dir, root.join(&session_id));
        assert!(session_dir.join(SESSION_LOCK_NAME).is_file());
        assert!(session_dir.join(SESSION_META_NAME).is_file());
        for dir in [&search, &invokes, &usage, &alternate, &source_search] {
            assert!(dir.starts_with(&session_dir));
            assert!(dir.is_dir());
        }
        assert!(split_path.starts_with(&session_dir));
        assert!(split_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&session_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(session_dir.join(SESSION_LOCK_NAME))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        let meta: SessionMetadata =
            serde_json::from_slice(&fs::read(session_dir.join(SESSION_META_NAME)).unwrap())
                .unwrap();
        assert_eq!(meta.schema_version, 1);
        assert_eq!(meta.session_id, session_id);
        assert_eq!(meta.app, "rdx");
        assert_eq!(meta.mode, "gui");

        // Normal shutdown removes the entire session directory and is idempotent.
        mgr.shutdown();
        assert!(!session_dir.exists());
        mgr.shutdown();
        assert!(mgr.allocate_dir(CacheCategory::Search).is_err());
    }

    #[test]
    fn idle_active_session_preserved_regardless_of_old_timestamps() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let active = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let search_dir = active.allocate_dir(CacheCategory::Search).unwrap();
        let payload = search_dir.join("sources.pack");
        fs::write(&payload, b"active-cached-index-data").unwrap();
        let active_dir = active.session_dir().unwrap();

        // Backdate timestamps to year 2020 on Unix; no payload file handles are open.
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let old = [
                libc::timeval {
                    tv_sec: 1_577_836_800,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: 1_577_836_800,
                    tv_usec: 0,
                },
            ];
            for path in [
                &payload,
                &search_dir,
                &active_dir.join(SESSION_LOCK_NAME),
                &active_dir.join(SESSION_META_NAME),
                &active_dir,
            ] {
                let c = CString::new(path.as_os_str().as_bytes()).unwrap();
                unsafe {
                    assert_eq!(libc::utimes(c.as_ptr(), old.as_ptr()), 0);
                }
            }
        }

        // Another manager runs startup & repeated recovery sweeps against the same root.
        let cleaner = SessionManager::new_in(root.clone(), SessionMode::Mcp);
        let cancel = AtomicBool::new(false);
        for _ in 0..3 {
            let report = cleaner.recover_abandoned_startup(&cancel);
            assert_eq!(report.removed_sessions, 0);
            assert_eq!(report.active_skipped, 1);
            assert_eq!(report.failures, 0);
        }

        assert!(active_dir.exists());
        assert_eq!(fs::read(&payload).unwrap(), b"active-cached-index-data");
        active.shutdown();
    }

    #[test]
    fn periodic_cleanup_removes_abandoned_preserves_active_and_stops_immediately() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");

        let active = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let active_search = active.allocate_dir(CacheCategory::Search).unwrap();
        let active_file = active_search.join("sources.pack");
        fs::write(&active_file, b"keep-me").unwrap();

        // Start periodic cleanup with a short injectable interval.
        let mut periodic = active
            .start_background_cleanup(Duration::from_millis(25), false)
            .unwrap();

        // Drop an abandoned session while the periodic worker is already running.
        let abandoned = create_abandoned_session(&root, 4096);
        assert!(abandoned.exists());

        let deadline = Instant::now() + Duration::from_secs(5);
        while abandoned.exists() || periodic.completed_runs() == 0 {
            assert!(
                Instant::now() < deadline,
                "periodic cleanup did not remove abandoned session within 5s"
            );
            thread::sleep(Duration::from_millis(15));
        }

        assert!(!abandoned.exists());
        assert_eq!(fs::read(&active_file).unwrap(), b"keep-me");
        periodic.stop();

        // Verify stopping a 30-minute periodic worker does NOT wait for the interval.
        let mut long_worker = active
            .start_background_cleanup(DEFAULT_CLEANUP_INTERVAL, false)
            .unwrap();
        let stop_started = Instant::now();
        long_worker.stop();
        assert!(
            stop_started.elapsed() < Duration::from_secs(1),
            "stop waited unexpectedly: {:?}",
            stop_started.elapsed()
        );
        active.shutdown();
    }

    #[test]
    fn concurrent_recovery_across_threads_is_safe_and_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");

        let active = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let active_dir = active.allocate_dir(CacheCategory::Search).unwrap();
        fs::write(active_dir.join("live.bin"), b"live").unwrap();

        let abandoned: Vec<PathBuf> = (0..10)
            .map(|_| create_abandoned_session(&root, 1024))
            .collect();

        let reports: Vec<CleanupReport> = thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let root = root.clone();
                    scope.spawn(move || {
                        let cleaner = SessionManager::new_in(root, SessionMode::Mcp);
                        cleaner.recover_abandoned_startup(&AtomicBool::new(false))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let total_removed: usize = reports.iter().map(|r| r.removed_sessions).sum();
        let total_failures: usize = reports.iter().map(|r| r.failures).sum();
        assert_eq!(total_failures, 0, "reports: {reports:?}");
        assert!(total_removed <= abandoned.len());
        // If some threads skipped_busy, one final sweep finishes any remaining items idempotently.
        let final_report = active.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(final_report.failures, 0);
        assert_eq!(
            total_removed + final_report.removed_sessions,
            abandoned.len()
        );

        for dir in &abandoned {
            assert!(!dir.exists());
        }
        assert_eq!(fs::read(active_dir.join("live.bin")).unwrap(), b"live");

        // Idempotent second pass does nothing.
        let again = active.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(again.removed_sessions, 0);
        assert_eq!(again.failures, 0);
        active.shutdown();
    }

    #[test]
    fn initialization_races_never_delete_mid_init_session_and_recover_empty_partial_init() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        ensure_private_dir(&root).unwrap();

        // 1. Simulate a session mid-init holding shared `.cleanup.lock` after `mkdir(<uuid>)`
        //    and BEFORE creating `session.lock`. Cleanup MUST skip busy and preserve it.
        let shared_lock = open_lock_file_create(&root.join(CLEANUP_LOCK_NAME)).unwrap();
        shared_lock.lock_shared().unwrap();
        let shared_lock = HeldLock(shared_lock);
        let mid_init_id = generate_session_id().unwrap();
        let mid_init_dir = root.join(&mid_init_id);
        create_private_dir_new(&mid_init_dir).unwrap();

        let cleaner = SessionManager::new_in(root.clone(), SessionMode::Mcp);
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert!(report.skipped_busy);
        assert!(mid_init_dir.exists());
        drop(shared_lock);

        // 2. Once the shared lock is dropped WITHOUT creating `session.lock` (crashed mid-init),
        //    an empty UUID directory IS safely recovered.
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report.removed_sessions, 1);
        assert!(!mid_init_dir.exists());

        // 3. A NON-EMPTY UUID directory without `session.lock` is conservatively preserved!
        let lockless_nonempty = root.join(generate_session_id().unwrap());
        create_private_dir_new(&lockless_nonempty).unwrap();
        fs::write(lockless_nonempty.join("unknown.dat"), b"keep").unwrap();
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report.removed_sessions, 0);
        assert_eq!(report.skipped_uncertain, 1);
        assert!(lockless_nonempty.join("unknown.dat").is_file());

        // 4. Stress test: concurrent session creation vs concurrent cleanup sweeps.
        let stop = Arc::new(AtomicBool::new(false));
        thread::scope(|scope| {
            let stop_c = Arc::clone(&stop);
            let root_c = root.clone();
            let sweepers: Vec<_> = (0..4)
                .map(|_| {
                    let stop_c = Arc::clone(&stop_c);
                    let root_c = root_c.clone();
                    scope.spawn(move || {
                        let cleaner = SessionManager::new_in(root_c, SessionMode::Mcp);
                        while !stop_c.load(Ordering::Relaxed) {
                            let _ = cleaner.recover_abandoned(&AtomicBool::new(false));
                            thread::yield_now();
                        }
                    })
                })
                .collect();

            let creators: Vec<_> = (0..6)
                .map(|i| {
                    let root = root.clone();
                    scope.spawn(move || {
                        let mut live = Vec::new();
                        for j in 0..5 {
                            let mgr = SessionManager::new_in(root.clone(), SessionMode::Gui);
                            let d = mgr.allocate_dir(CacheCategory::Search).unwrap();
                            let f = d.join(format!("c-{i}-{j}.pack"));
                            fs::write(&f, b"intact").unwrap();
                            live.push((mgr, f));
                        }
                        for (mgr, f) in live {
                            assert_eq!(fs::read(&f).unwrap(), b"intact");
                            mgr.shutdown();
                        }
                    })
                })
                .collect();

            for c in creators {
                c.join().unwrap();
            }
            stop.store(true, Ordering::Relaxed);
            for s in sweepers {
                s.join().unwrap();
            }
        });
    }

    #[test]
    fn interrupted_cleanup_leftovers_recovered_while_active_trash_lock_preserved() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let trash = root.join(TRASH_DIR_NAME);
        ensure_private_dir(&root).unwrap();
        ensure_private_dir(&trash).unwrap();

        // 1. Valid unlocked leftover from a previously interrupted cleanup (even with
        //    `session.json` already deleted mid-cleanup).
        let leftover_id = generate_session_id().unwrap();
        let leftover_nonce = random_hex_8().unwrap();
        let leftover_name = format!("{leftover_id}-{leftover_nonce}");
        let leftover_dir = trash.join(&leftover_name);
        create_private_dir_new(&leftover_dir).unwrap();
        fs::write(leftover_dir.join("partial.pack"), vec![b'X'; 512]).unwrap();
        let mut leftover_lock =
            open_private_file_new(&trash.join(format!("{leftover_name}.lock"))).unwrap();
        write_staging_marker(&mut leftover_lock, &leftover_id, &leftover_nonce).unwrap();
        drop(leftover_lock);

        // 2. Actively-deleting trash entry whose valid sibling `.lock` is currently held.
        let busy_id = generate_session_id().unwrap();
        let busy_nonce = random_hex_8().unwrap();
        let busy_name = format!("{busy_id}-{busy_nonce}");
        let busy_dir = trash.join(&busy_name);
        create_private_dir_new(&busy_dir).unwrap();
        fs::write(busy_dir.join("in-progress.pack"), b"busy").unwrap();
        let mut busy_lock =
            open_private_file_new(&trash.join(format!("{busy_name}.lock"))).unwrap();
        busy_lock.try_lock().unwrap();
        write_staging_marker(&mut busy_lock, &busy_id, &busy_nonce).unwrap();
        let busy_lock = HeldLock(busy_lock);

        // 3. Legitimate orphaned staging `.lock` marker whose staged directory is already gone.
        let orphan_id = generate_session_id().unwrap();
        let orphan_nonce = random_hex_8().unwrap();
        let orphan_lock_path = trash.join(format!("{orphan_id}-{orphan_nonce}.lock"));
        let mut orphan_lock = open_private_file_new(&orphan_lock_path).unwrap();
        write_staging_marker(&mut orphan_lock, &orphan_id, &orphan_nonce).unwrap();
        drop(orphan_lock);

        let cleaner = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report.recovered_interrupted, 1);
        assert!(report.reclaimed_bytes >= 512);
        assert_eq!(report.failures, 0);
        assert!(!leftover_dir.exists());
        assert!(!trash.join(format!("{leftover_name}.lock")).exists());
        assert!(!orphan_lock_path.exists());
        assert!(busy_dir.join("in-progress.pack").is_file());

        // Release busy lock and verify subsequent sweep cleans it cleanly.
        drop(busy_lock);
        let report2 = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report2.recovered_interrupted, 1);
        assert!(!busy_dir.exists());
        assert!(!trash.join(format!("{busy_name}.lock")).exists());
    }

    #[test]
    fn filesystem_safety_preserves_symlinks_legacy_dirs_malformed_metadata_and_handles_permission_errors()
     {
        let tmp = tempfile::tempdir().unwrap();
        let external = tmp.path().join("external-user-data");
        fs::create_dir(&external).unwrap();
        let external_file = external.join("precious.apk");
        fs::write(&external_file, b"do-not-delete").unwrap();

        let root = tmp.path().join("rdx-sessions");
        ensure_private_dir(&root).unwrap();

        // Unrelated directory and legacy `rdx-search-*` directory inside root.
        let unrelated = root.join("not-a-session");
        fs::create_dir(&unrelated).unwrap();
        fs::write(unrelated.join("keep.txt"), b"keep").unwrap();
        let legacy = root.join("rdx-search-12345-99999");
        fs::create_dir(&legacy).unwrap();
        fs::write(legacy.join("sources.pack"), b"legacy").unwrap();

        // Abandoned session with malformed `session.json` -> MUST be preserved as uncertain.
        let malformed_session = create_abandoned_session(&root, 128);
        fs::write(
            malformed_session.join(SESSION_META_NAME),
            format!("{{\"not_valid_or_path\": \"{}\"}}", external.display()),
        )
        .unwrap();

        // Valid abandoned session used to verify internal symlinks inside a recognized
        // cache category are unlinked without touching external targets.
        let valid_symlink_session = create_abandoned_session(&root, 128);

        #[cfg(unix)]
        let (top_symlink, symlink_lock_session, perm_session, perm_sub) = {
            use std::os::unix::fs::{PermissionsExt, symlink};

            // Top-level symlink named like a valid UUID -> MUST NOT follow or delete target.
            let top_symlink = root.join(generate_session_id().unwrap());
            symlink(&external, &top_symlink).unwrap();

            // Internal symlinks placed inside a recognized cache category (`search/`):
            // the session is cleaned, symlinks are unlinked, external targets MUST survive.
            symlink(
                &external,
                valid_symlink_session.join("search").join("escape-dir"),
            )
            .unwrap();
            symlink(
                &external_file,
                valid_symlink_session.join("search").join("escape-file"),
            )
            .unwrap();

            // Session whose `session.lock` is a symlink -> MUST skip as uncertain.
            let symlink_lock_session = root.join(generate_session_id().unwrap());
            create_private_dir_new(&symlink_lock_session).unwrap();
            symlink(&external_file, symlink_lock_session.join(SESSION_LOCK_NAME)).unwrap();

            // Abandoned session with an unwritable subdirectory inside `search/` to simulate
            // permission failure during cleanup.
            let perm_session = create_abandoned_session(&root, 64);
            let perm_sub = perm_session.join("search").join("locked-sub");
            fs::create_dir(&perm_sub).unwrap();
            fs::write(perm_sub.join("stuck.bin"), b"stuck").unwrap();
            fs::set_permissions(&perm_sub, fs::Permissions::from_mode(0o500)).unwrap();

            (top_symlink, symlink_lock_session, perm_session, perm_sub)
        };

        let cleaner = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));

        // External data, unrelated dirs, legacy dirs, and malformed-metadata sessions MUST survive.
        assert_eq!(fs::read(&external_file).unwrap(), b"do-not-delete");
        assert!(unrelated.join("keep.txt").is_file());
        assert!(legacy.join("sources.pack").is_file());
        assert!(malformed_session.exists());
        assert!(!valid_symlink_session.exists());
        assert!(report.removed_sessions >= 1);
        assert!(report.skipped_uncertain >= 3);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(fs::symlink_metadata(&top_symlink).is_ok());
            assert!(symlink_lock_session.exists());
            assert!(report.failures >= 1 || !perm_session.exists());
            // Restore permissions inside `.trash/` or `perm_session` so tempdir cleanup succeeds.
            if perm_sub.exists() {
                let _ = fs::set_permissions(&perm_sub, fs::Permissions::from_mode(0o700));
            }
            if let Ok(entries) = fs::read_dir(root.join(TRASH_DIR_NAME)) {
                for entry in entries.flatten() {
                    let stuck = entry.path().join("search").join("locked-sub");
                    if stuck.exists() {
                        let _ = fs::set_permissions(&stuck, fs::Permissions::from_mode(0o700));
                    }
                }
            }
        }
    }

    #[test]
    fn concurrent_startup_initialization_and_cleanup_never_deadlocks() {
        // Reproduces the AB/BA lock-ordering race between `ensure_initialized` /
        // `allocate_dir` and `recover_abandoned_startup` running simultaneously on the
        // SAME `SessionManager` instance. Watchdog covers BOTH threads before any join.
        for iter in 0..80 {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("rdx-sessions");
            let abandoned = create_abandoned_session(&root, 256);
            assert!(abandoned.exists());

            let mgr = SessionManager::new_in(root.clone(), SessionMode::Gui);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let (done_tx, done_rx) = std::sync::mpsc::channel();

            let mgr_clean = Arc::clone(&mgr);
            let bar_clean = Arc::clone(&barrier);
            let tx_clean = done_tx.clone();
            let t_clean = thread::spawn(move || {
                bar_clean.wait();
                let report = mgr_clean.recover_abandoned_startup(&AtomicBool::new(false));
                let _ = tx_clean.send(("clean", report.failures));
            });

            let mgr_init = Arc::clone(&mgr);
            let bar_init = Arc::clone(&barrier);
            let tx_init = done_tx;
            let t_init = thread::spawn(move || {
                bar_init.wait();
                let dir = mgr_init.allocate_dir(CacheCategory::Search).unwrap();
                fs::write(dir.join("ok.pack"), b"ok").unwrap();
                let _ = tx_init.send(("init", 0));
            });

            let deadline = Instant::now() + Duration::from_secs(5);
            let mut init_done = false;
            let mut clean_done = false;
            let mut clean_failures = 0usize;

            while !(init_done && clean_done) {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match done_rx.recv_timeout(remaining) {
                    Ok(("init", _)) => init_done = true,
                    Ok(("clean", failures)) => {
                        clean_done = true;
                        clean_failures = failures;
                    }
                    Ok((other, _)) => panic!("unexpected worker signal: {other}"),
                    Err(_) => {
                        let hung = match (init_done, clean_done) {
                            (false, false) => "init and clean",
                            (false, true) => "init",
                            (true, false) => "clean",
                            (true, true) => unreachable!(),
                        };
                        panic!(
                            "startup deadlock/timeout at iteration {iter}: {hung} did not complete within 5s"
                        );
                    }
                }
            }

            // Both workers have signaled completion; joining cannot block indefinitely.
            t_init.join().unwrap();
            t_clean.join().unwrap();
            assert_eq!(clean_failures, 0);

            let active_dir = mgr.session_dir().unwrap();
            assert!(active_dir.exists());
            mgr.shutdown();
            assert!(!active_dir.exists());
        }
    }

    #[test]
    fn malformed_metadata_and_unrecognized_entries_are_preserved() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        ensure_private_dir(&root).unwrap();

        // 1. Invalid JSON in `session.json` + unrecognized file.
        let invalid_json = create_abandoned_session(&root, 64);
        fs::write(invalid_json.join(SESSION_META_NAME), b"{not-json").unwrap();
        fs::write(invalid_json.join("unrecognized.txt"), b"preserve-me").unwrap();

        // 2. Wrong `app` in `session.json`.
        let wrong_app = create_abandoned_session(&root, 64);
        let wrong_app_id = wrong_app.file_name().unwrap().to_str().unwrap().to_owned();
        let bad_meta = SessionMetadata {
            schema_version: 1,
            session_id: wrong_app_id,
            app: "other-tool".into(),
            version: "1.0.0".into(),
            mode: "gui".into(),
            pid: 99999,
            created_unix_ms: 1,
        };
        fs::write(
            wrong_app.join(SESSION_META_NAME),
            serde_json::to_vec(&bad_meta).unwrap(),
        )
        .unwrap();

        // 3. Mismatched `session_id` in `session.json`.
        let mismatched_id = create_abandoned_session(&root, 64);
        let bad_id_meta = SessionMetadata {
            schema_version: 1,
            session_id: generate_session_id().unwrap(),
            app: "rdx".into(),
            version: "1.1.12".into(),
            mode: "gui".into(),
            pid: 99999,
            created_unix_ms: 1,
        };
        fs::write(
            mismatched_id.join(SESSION_META_NAME),
            serde_json::to_vec(&bad_id_meta).unwrap(),
        )
        .unwrap();

        // 4. Valid `session.json`, but contains an unrecognized file at session top level.
        let extra_file = create_abandoned_session(&root, 64);
        fs::write(extra_file.join("user-notes.txt"), b"keep-notes").unwrap();

        // 5. Valid `session.json`, but contains an unrecognized subdirectory at session top level.
        let extra_dir = create_abandoned_session(&root, 64);
        fs::create_dir(extra_dir.join("unexpected-subdir")).unwrap();
        fs::write(extra_dir.join("unexpected-subdir").join("a.bin"), b"keep").unwrap();

        // 6. Control: one valid abandoned session MUST still be removed.
        let valid_abandoned = create_abandoned_session(&root, 128);

        let cleaner = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report.removed_sessions, 1);
        assert_eq!(report.skipped_uncertain, 5);
        assert_eq!(report.failures, 0);

        assert!(!valid_abandoned.exists());
        assert_eq!(
            fs::read(invalid_json.join("unrecognized.txt")).unwrap(),
            b"preserve-me"
        );
        assert!(wrong_app.exists());
        assert!(mismatched_id.exists());
        assert_eq!(
            fs::read(extra_file.join("user-notes.txt")).unwrap(),
            b"keep-notes"
        );
        assert!(extra_dir.join("unexpected-subdir").join("a.bin").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn failed_shutdown_preserves_markers_for_subsequent_recovery() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let mgr = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let search_dir = mgr.allocate_dir(CacheCategory::Search).unwrap();
        let payload = search_dir.join("sources.pack");
        fs::write(&payload, vec![b'P'; 512]).unwrap();
        let session_dir = mgr.session_dir().unwrap();

        // Simulate a temporary filesystem permission failure during normal shutdown.
        fs::set_permissions(&search_dir, fs::Permissions::from_mode(0o500)).unwrap();
        mgr.shutdown();

        // Because cache deletion failed, ownership markers (`session.lock` and `session.json`)
        // MUST remain intact so subsequent recovery can still recognize and clean the session.
        assert!(session_dir.exists());
        assert!(payload.is_file());
        assert!(session_dir.join(SESSION_LOCK_NAME).is_file());
        assert!(session_dir.join(SESSION_META_NAME).is_file());

        // Restore permissions and verify subsequent recovery removes the leftover completely.
        fs::set_permissions(&search_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let cleaner = SessionManager::new_in(root.clone(), SessionMode::Mcp);
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report.removed_sessions, 1);
        assert_eq!(report.skipped_uncertain, 0);
        assert_eq!(report.failures, 0);
        assert!(report.reclaimed_bytes >= 512);
        assert!(!session_dir.exists());
    }

    #[test]
    fn normal_shutdown_preserves_unrecognized_entries_malformed_metadata_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let external = tmp.path().join("external");
        fs::create_dir(&external).unwrap();
        let external_file = external.join("precious.txt");
        fs::write(&external_file, b"untouched").unwrap();

        // 1. Unknown top-level file (`unrecognized.txt`) -> preserved, markers kept, OS lock released.
        {
            let mgr = SessionManager::new_in(root.clone(), SessionMode::Gui);
            let search = mgr.allocate_dir(CacheCategory::Search).unwrap();
            fs::write(search.join("sources.pack"), b"cache").unwrap();
            let dir = mgr.session_dir().unwrap();
            let extra = dir.join("unrecognized.txt");
            fs::write(&extra, b"do-not-delete").unwrap();

            mgr.shutdown();

            assert_eq!(fs::read(&extra).unwrap(), b"do-not-delete");
            assert!(dir.join(SESSION_LOCK_NAME).is_file());
            assert!(dir.join(SESSION_META_NAME).is_file());
            assert!(search.join("sources.pack").is_file());
            // OS ownership lock MUST be released when shutdown finishes.
            let lock = open_lock_file_existing(&dir.join(SESSION_LOCK_NAME)).unwrap();
            lock.try_lock()
                .expect("OS lock should be released after shutdown");
        }

        // 2. Unknown top-level directory containing files -> preserved untouched.
        {
            let mgr = SessionManager::new_in(root.clone(), SessionMode::Mcp);
            let dir = mgr.ensure_initialized().unwrap();
            let custom_dir = dir.join("user-folder");
            fs::create_dir(&custom_dir).unwrap();
            fs::write(custom_dir.join("keep.dat"), b"keep-data").unwrap();

            mgr.shutdown();

            assert_eq!(fs::read(custom_dir.join("keep.dat")).unwrap(), b"keep-data");
            assert!(dir.join(SESSION_LOCK_NAME).is_file());
            assert!(dir.join(SESSION_META_NAME).is_file());
            let lock = open_lock_file_existing(&dir.join(SESSION_LOCK_NAME)).unwrap();
            lock.try_lock()
                .expect("OS lock should be released after shutdown");
        }

        // 3. Malformed `session.json` -> preserved untouched, OS lock released.
        {
            let mgr = SessionManager::new_in(root.clone(), SessionMode::Cli);
            let search = mgr.allocate_dir(CacheCategory::Search).unwrap();
            fs::write(search.join("sources.pack"), b"cache").unwrap();
            let dir = mgr.session_dir().unwrap();
            fs::write(dir.join(SESSION_META_NAME), b"{corrupted").unwrap();

            mgr.shutdown();

            assert!(dir.exists());
            assert!(search.join("sources.pack").is_file());
            assert!(dir.join(SESSION_LOCK_NAME).is_file());
            let lock = open_lock_file_existing(&dir.join(SESSION_LOCK_NAME)).unwrap();
            lock.try_lock()
                .expect("OS lock should be released after shutdown");
        }

        // 4. Unexpected top-level symlink -> preserved untouched, external target untouched.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let mgr = SessionManager::new_in(root.clone(), SessionMode::Gui);
            let dir = mgr.ensure_initialized().unwrap();
            let link = dir.join("unexpected-link");
            symlink(&external, &link).unwrap();

            mgr.shutdown();

            assert!(fs::symlink_metadata(&link).is_ok());
            assert_eq!(fs::read(&external_file).unwrap(), b"untouched");
            assert!(dir.join(SESSION_LOCK_NAME).is_file());
            let lock = open_lock_file_existing(&dir.join(SESSION_LOCK_NAME)).unwrap();
            lock.try_lock()
                .expect("OS lock should be released after shutdown");
        }

        // 5. Valid session containing ALL 6 recognized cache categories -> cleanly removed.
        {
            let mgr = SessionManager::new_in(root.clone(), SessionMode::Gui);
            for cat in [
                CacheCategory::Search,
                CacheCategory::Invokes,
                CacheCategory::Usage,
                CacheCategory::Alternate,
                CacheCategory::SourceSearch,
            ] {
                let d = mgr.allocate_dir(cat).unwrap();
                fs::write(d.join("data.bin"), b"ok").unwrap();
            }
            let (mut split, _) = mgr
                .allocate_file(CacheCategory::SplitApk, "rdx-split-", ".apk")
                .unwrap();
            split.write_all(b"apk").unwrap();
            drop(split);
            let dir = mgr.session_dir().unwrap();

            mgr.shutdown();

            assert!(!dir.exists());
        }

        // Subsequent recovery must ALSO preserve all uncertain sessions left from cases 1-4.
        let cleaner = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report.removed_sessions, 0);
        assert!(report.skipped_uncertain >= 3);
        assert_eq!(fs::read(&external_file).unwrap(), b"untouched");
    }

    #[test]
    fn trash_staging_marker_verification_and_transition_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let trash = root.join(TRASH_DIR_NAME);
        ensure_private_dir(&root).unwrap();
        ensure_private_dir(&trash).unwrap();

        // 1. Correctly named `.trash/<uuid>-<nonce>` WITHOUT a sibling marker -> MUST NOT
        //    create a `.lock` file and MUST preserve directory & unrecognized file untouched.
        let no_marker_name = format!(
            "{}-{}",
            generate_session_id().unwrap(),
            random_hex_8().unwrap()
        );
        let no_marker_dir = trash.join(&no_marker_name);
        create_private_dir_new(&no_marker_dir).unwrap();
        fs::write(no_marker_dir.join("unrecognized.txt"), b"keep-no-marker").unwrap();

        // 2. Malformed staging marker (invalid JSON) -> preserve directory and marker.
        let bad_json_name = format!(
            "{}-{}",
            generate_session_id().unwrap(),
            random_hex_8().unwrap()
        );
        let bad_json_dir = trash.join(&bad_json_name);
        create_private_dir_new(&bad_json_dir).unwrap();
        fs::write(bad_json_dir.join("keep.bin"), b"keep-bad-json").unwrap();
        let bad_json_lock = trash.join(format!("{bad_json_name}.lock"));
        fs::write(&bad_json_lock, b"{not-valid-json").unwrap();

        // 3. Empty (0-byte) staging marker -> preserve directory and marker.
        let empty_marker_name = format!(
            "{}-{}",
            generate_session_id().unwrap(),
            random_hex_8().unwrap()
        );
        let empty_marker_dir = trash.join(&empty_marker_name);
        create_private_dir_new(&empty_marker_dir).unwrap();
        fs::write(empty_marker_dir.join("keep.bin"), b"keep-empty").unwrap();
        let empty_marker_lock = trash.join(format!("{empty_marker_name}.lock"));
        fs::write(&empty_marker_lock, b"").unwrap();

        // 4. Mismatched `session_id` / `staging_nonce` in staging marker -> preserve both.
        let mismatch_id = generate_session_id().unwrap();
        let mismatch_nonce = random_hex_8().unwrap();
        let mismatch_name = format!("{mismatch_id}-{mismatch_nonce}");
        let mismatch_dir = trash.join(&mismatch_name);
        create_private_dir_new(&mismatch_dir).unwrap();
        fs::write(mismatch_dir.join("keep.bin"), b"keep-mismatch").unwrap();
        let mismatch_lock_path = trash.join(format!("{mismatch_name}.lock"));
        let mut mismatch_lock = open_private_file_new(&mismatch_lock_path).unwrap();
        write_staging_marker(
            &mut mismatch_lock,
            &generate_session_id().unwrap(),
            &mismatch_nonce,
        )
        .unwrap();
        drop(mismatch_lock);

        // 5. Malformed orphaned `.lock` (no directory) -> preserved conservatively.
        let bad_orphan_lock = trash.join(format!(
            "{}-{}.lock",
            generate_session_id().unwrap(),
            random_hex_8().unwrap()
        ));
        fs::write(&bad_orphan_lock, b"unrelated-lock-content").unwrap();

        // 6. Interruption between staging-marker creation and rename:
        //    valid orphaned staging marker in `.trash/` + original abandoned session still in root.
        let pre_rename_session = create_abandoned_session(&root, 256);
        let pre_rename_id = pre_rename_session
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let pre_rename_nonce = random_hex_8().unwrap();
        let pre_rename_marker = trash.join(format!("{pre_rename_id}-{pre_rename_nonce}.lock"));
        let mut f = open_private_file_new(&pre_rename_marker).unwrap();
        write_staging_marker(&mut f, &pre_rename_id, &pre_rename_nonce).unwrap();
        drop(f);

        // 7. Interruption between directory deletion and marker removal:
        //    valid orphaned staging marker whose directory is already gone.
        let post_delete_id = generate_session_id().unwrap();
        let post_delete_nonce = random_hex_8().unwrap();
        let post_delete_marker = trash.join(format!("{post_delete_id}-{post_delete_nonce}.lock"));
        let mut f = open_private_file_new(&post_delete_marker).unwrap();
        write_staging_marker(&mut f, &post_delete_id, &post_delete_nonce).unwrap();
        drop(f);

        // 8. Valid interrupted cleanup with partially deleted contents (no `session.json` left).
        let partial_id = generate_session_id().unwrap();
        let partial_nonce = random_hex_8().unwrap();
        let partial_name = format!("{partial_id}-{partial_nonce}");
        let partial_dir = trash.join(&partial_name);
        create_private_dir_new(&partial_dir).unwrap();
        fs::create_dir(partial_dir.join("search")).unwrap();
        fs::write(
            partial_dir.join("search").join("leftover.pack"),
            vec![b'L'; 300],
        )
        .unwrap();
        let partial_lock_path = trash.join(format!("{partial_name}.lock"));
        let mut f = open_private_file_new(&partial_lock_path).unwrap();
        write_staging_marker(&mut f, &partial_id, &partial_nonce).unwrap();
        drop(f);

        let cleaner = SessionManager::new_in(root.clone(), SessionMode::Gui);
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report.removed_sessions, 1);
        assert_eq!(report.recovered_interrupted, 1);
        assert_eq!(report.skipped_uncertain, 5);
        assert_eq!(report.failures, 0);

        // Legitimate transitions recovered cleanly.
        assert!(!pre_rename_session.exists());
        assert!(!pre_rename_marker.exists());
        assert!(!post_delete_marker.exists());
        assert!(!partial_dir.exists());
        assert!(!partial_lock_path.exists());

        // Every missing/malformed/mismatched entry survived untouched, and no `.lock` was manufactured.
        assert_eq!(
            fs::read(no_marker_dir.join("unrecognized.txt")).unwrap(),
            b"keep-no-marker"
        );
        assert!(!trash.join(format!("{no_marker_name}.lock")).exists());
        assert_eq!(
            fs::read(bad_json_dir.join("keep.bin")).unwrap(),
            b"keep-bad-json"
        );
        assert!(bad_json_lock.is_file());
        assert_eq!(
            fs::read(empty_marker_dir.join("keep.bin")).unwrap(),
            b"keep-empty"
        );
        assert!(empty_marker_lock.is_file());
        assert_eq!(
            fs::read(mismatch_dir.join("keep.bin")).unwrap(),
            b"keep-mismatch"
        );
        assert!(mismatch_lock_path.is_file());
        assert_eq!(
            fs::read(&bad_orphan_lock).unwrap(),
            b"unrelated-lock-content"
        );

        // 9. Concurrent recovery of the SAME valid staged directory across 6 threads.
        let conc_id = generate_session_id().unwrap();
        let conc_nonce = random_hex_8().unwrap();
        let conc_name = format!("{conc_id}-{conc_nonce}");
        let conc_dir = trash.join(&conc_name);
        create_private_dir_new(&conc_dir).unwrap();
        fs::write(conc_dir.join("shared.pack"), vec![b'C'; 256]).unwrap();
        let conc_lock_path = trash.join(format!("{conc_name}.lock"));
        let mut f = open_private_file_new(&conc_lock_path).unwrap();
        write_staging_marker(&mut f, &conc_id, &conc_nonce).unwrap();
        drop(f);

        let barrier = Arc::new(std::sync::Barrier::new(6));
        let reports: Vec<CleanupReport> = thread::scope(|scope| {
            let handles: Vec<_> = (0..6)
                .map(|_| {
                    let root = root.clone();
                    let barrier = Arc::clone(&barrier);
                    scope.spawn(move || {
                        let c = SessionManager::new_in(root, SessionMode::Mcp);
                        barrier.wait();
                        c.recover_abandoned_startup(&AtomicBool::new(false))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let recovered: usize = reports.iter().map(|r| r.recovered_interrupted).sum();
        let failures: usize = reports.iter().map(|r| r.failures).sum();
        assert_eq!(failures, 0, "concurrent trash reports: {reports:?}");
        assert_eq!(recovered, 1);
        assert!(!conc_dir.exists());
        assert!(!conc_lock_path.exists());
    }

    #[test]
    fn search_cache_survives_startup_and_periodic_cleanup_without_recompilation() {
        use crate::{
            engine::{DecompilerEngine, NativeEngine},
            search::{CompiledQuery, SearchCache, SearchQuery, SearchUpdate, run_search},
        };

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let active = SessionManager::new_in(root.clone(), SessionMode::Gui);

        let apk = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::default();
        let project = engine.open(&apk).unwrap();
        let shared_index = engine.search_index();
        shared_index.set_session_for_test(Arc::clone(&active));

        let compiled = CompiledQuery::new(SearchQuery {
            text: "doubleValue".into(),
            case_sensitive: true,
            code: true,
            comments: true,
            ..Default::default()
        })
        .unwrap();

        let mut cache = SearchCache::default();
        let cancel = AtomicBool::new(false);
        let mut hits_before = Vec::new();
        let summary_before = run_search(
            &mut engine,
            &mut cache,
            1,
            &project.classes,
            None,
            &compiled,
            &cancel,
            |u| {
                if let SearchUpdate::Batch(batch) = u {
                    hits_before.extend(batch.into_iter().map(|h| (h.node, h.line, h.preview)));
                }
            },
        );
        assert!(!hits_before.is_empty());
        let renders_after_first = shared_index.renders();
        assert!(renders_after_first > 0);
        let backing_dir = shared_index.backing_directory_for_test().unwrap();
        assert!(backing_dir.starts_with(active.session_dir().unwrap()));
        assert!(backing_dir.join("sources.pack").is_file());

        // Populate abandoned sessions and run BOTH startup recovery AND periodic cleanup.
        let abandoned1 = create_abandoned_session(&root, 2048);
        let abandoned2 = create_abandoned_session(&root, 2048);
        let startup_report = active.recover_abandoned_startup(&cancel);
        assert_eq!(startup_report.removed_sessions, 2);
        assert!(!abandoned1.exists());
        assert!(!abandoned2.exists());

        let abandoned3 = create_abandoned_session(&root, 1024);
        let mut periodic = active
            .start_background_cleanup(Duration::from_millis(20), false)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while abandoned3.exists() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        periodic.stop();

        // Active search cache MUST remain intact on disk and in SharedIndex.
        assert!(backing_dir.join("sources.pack").is_file());
        assert!(shared_index.has_complete_class("sample.Caller"));
        assert!(shared_index.load_class_code("sample.Caller").is_some());

        // Repeat search with a fresh SearchCache (forcing reads from SharedIndex disk store):
        // results MUST be identical and `renders()` MUST NOT increase!
        let mut fresh_cache = SearchCache::default();
        let mut hits_after = Vec::new();
        let summary_after = run_search(
            &mut engine,
            &mut fresh_cache,
            1,
            &project.classes,
            None,
            &compiled,
            &cancel,
            |u| {
                if let SearchUpdate::Batch(batch) = u {
                    hits_after.extend(batch.into_iter().map(|h| (h.node, h.line, h.preview)));
                }
            },
        );
        assert_eq!(hits_after, hits_before);
        assert_eq!(summary_after.hits, summary_before.hits);
        assert_eq!(
            shared_index.renders(),
            renders_after_first,
            "cleanup caused unnecessary re-decompilation!"
        );

        drop(engine);
        drop(shared_index);
        active.shutdown();
    }

    #[test]
    fn saved_project_snapshots_and_user_exports_survive_all_cleanup_paths() {
        use crate::{
            project_file::{
                PROJECT_FORMAT_VERSION, PROJECT_MANIFEST_FILE, ProjectManifest, SaveProjectOptions,
                load_project, normalize_project_dir, save_project,
            },
            project_snapshot::ProjectSnapshot,
        };

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rdx-sessions");
        let active = SessionManager::new_in(root.clone(), SessionMode::Gui);

        let apk = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let snapshot = ProjectSnapshot::open(&apk).unwrap();
        let classes = snapshot.project().classes.clone();
        let engine = snapshot.engine().clone();
        engine
            .search_index()
            .set_session_for_test(Arc::clone(&active));

        // 1. Save a `.rdxproj` project snapshot next to the sessions root.
        let project_dir = normalize_project_dir(&tmp.path().join("saved_demo"));
        let mut manifest = ProjectManifest {
            format_version: PROJECT_FORMAT_VERSION,
            rdx_version: env!("CARGO_PKG_VERSION").into(),
            apk_sha256: snapshot.apk_sha256().into(),
            apk_display_name: "navigation.apk".into(),
            apk_path: None,
            embedded_apk: None,
            open_tabs: vec![],
            active_tab: None,
            plugin_analyses: vec![],
            active_plugin_analysis: None,
            cached_classes: 0,
            total_classes: classes.len(),
        };
        let cancel = AtomicBool::new(false);
        save_project(
            &project_dir,
            &SaveProjectOptions {
                copy_apk: true,
                pre_decompile_all: true,
            },
            &mut manifest,
            &engine.search_index(),
            &apk,
            Some((&engine, &classes)),
            &cancel,
            |_, _| {},
        )
        .unwrap();

        // 2. Create a user-selected export directory next to the sessions root.
        let export_dir = tmp.path().join("user_export");
        let export_res =
            crate::mcp::export_directory(&apk, &export_dir, "sample", false, |_| {}).unwrap();
        assert_eq!(export_res["status"], "complete");

        // 3. Populate abandoned sessions and run startup + periodic cleanup + active shutdown.
        let abandoned = create_abandoned_session(&root, 1024);
        let report = active.recover_abandoned_startup(&cancel);
        assert_eq!(report.removed_sessions, 1);
        assert!(!abandoned.exists());

        let mut periodic = active
            .start_background_cleanup(Duration::from_millis(20), false)
            .unwrap();
        let abandoned2 = create_abandoned_session(&root, 1024);
        let deadline = Instant::now() + Duration::from_secs(5);
        while abandoned2.exists() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        periodic.stop();
        drop(engine);
        active.shutdown();

        // 4. Both the saved `.rdxproj` project and the user export directory MUST be intact.
        assert!(project_dir.join(PROJECT_MANIFEST_FILE).is_file());
        let reopened = load_project(&project_dir).unwrap();
        assert_eq!(reopened.manifest.total_classes, classes.len());
        assert!(export_dir.join("manifest.jsonl").is_file());
        assert!(export_dir.join("completion.json").is_file());
    }
}
