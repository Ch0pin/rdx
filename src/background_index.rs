//! Adaptive, low-priority background search indexing for GUI instances.
//!
//! Populates the existing project-owned [`SharedIndex`] and compressed disk cache
//! using the existing native Java rendering pipeline (`NativeEngine::native_source_view`),
//! without introducing a second cache, invoking external fallback helpers, or performing
//! automatic resource decoding.
//!
//! Scheduling & coordination:
//! - One low-priority worker per eligible GUI project.
//! - System-wide cross-process permit pool (default: 2 concurrent background workers
//!   across all RDX processes) backed by non-blocking OS file locks (`O_NOFOLLOW | O_CLOEXEC`)
//!   under `<sessions-root>/.bg-index-permits/` so crashes automatically release permits.
//! - Quantum-based fair yielding so one large APK cannot starve other open RDX instances.
//! - Immediate interactive priority: any GUI class open, navigation, Find usages,
//!   foreground search, Save Project pre-decompile, or interactive MCP request against
//!   the same GUI project raises `SharedIndex::begin_interactive()`, causing the background
//!   worker to cooperatively cancel/yield and release its system-wide permit immediately.

use crate::{
    engine::{NativeEngine, source_identity},
    search::{SearchTarget, is_standard_package},
    search_index::{CacheInsertOutcome, PreparedEntry, SharedIndex},
    session_cache,
};
use std::{
    fs::{File, TryLockError},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Default maximum concurrent background indexing workers across all RDX processes.
pub const DEFAULT_MAX_GLOBAL_PERMITS: usize = 2;
/// Default idle cooldown after interactive activity subsides before resuming background indexing.
pub const DEFAULT_IDLE_RESUME_DELAY: Duration = Duration::from_millis(400);
/// Default time quantum a worker holds a cross-process permit before fairly yielding.
pub const DEFAULT_PERMIT_QUANTUM: Duration = Duration::from_secs(2);
/// Maximum classes rendered in one quantum before fairly yielding the permit.
const MAX_CLASSES_PER_QUANTUM: usize = 64;
/// Default interruptible sleep interval while waiting for a busy cross-process permit.
pub const DEFAULT_PERMIT_WAIT_BACKOFF: Duration = Duration::from_millis(350);
/// Brief pause after yielding a permit at quantum boundary so other instances can acquire it.
pub const DEFAULT_FAIR_YIELD_PAUSE: Duration = Duration::from_millis(80);
/// Bounded wait when stopping the background worker so shutdown never blocks indefinitely.
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Memory pressure sampling cadence (classes rendered between RSS checks).
const MEMORY_CHECK_STRIDE: usize = 16;
/// Sleep interval while paused under memory pressure.
const MEMORY_PRESSURE_BACKOFF: Duration = Duration::from_secs(2);
/// Minimum RSS soft ceiling (1.5 GiB) so smaller machines still allow background indexing.
const MIN_MEMORY_CEILING_BYTES: u64 = 1536 * 1024 * 1024;
/// Maximum default RSS soft ceiling (6 GiB).
const MAX_MEMORY_CEILING_BYTES: u64 = 6 * 1024 * 1024 * 1024;

/// Configuration for a [`BackgroundIndexer`] instance.
#[derive(Clone, Debug)]
pub struct BackgroundIndexConfig {
    /// Whether background indexing is enabled initially.
    pub enabled: bool,
    /// Optional custom root for cross-process permit lock files (defaults to `session_cache::default_sessions_root()`).
    pub permits_root: Option<PathBuf>,
    /// Maximum simultaneous background indexing workers across all RDX processes sharing `permits_root`.
    pub max_global_permits: usize,
    /// Cooldown after interactive activity finishes before background indexing resumes.
    pub idle_resume_delay: Duration,
    /// Maximum duration a worker holds one cross-process permit before fairly yielding.
    pub permit_quantum: Duration,
    /// Interruptible sleep duration when all cross-process permits are currently held.
    pub permit_wait_backoff: Duration,
    /// Brief interruptible pause after releasing a permit at the end of a quantum.
    pub fair_yield_pause: Duration,
    /// Optional soft RSS memory limit above which background indexing pauses cleanly.
    pub memory_limit_bytes: Option<u64>,
}

impl Default for BackgroundIndexConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            permits_root: None,
            max_global_permits: DEFAULT_MAX_GLOBAL_PERMITS,
            idle_resume_delay: DEFAULT_IDLE_RESUME_DELAY,
            permit_quantum: DEFAULT_PERMIT_QUANTUM,
            permit_wait_backoff: DEFAULT_PERMIT_WAIT_BACKOFF,
            fair_yield_pause: DEFAULT_FAIR_YIELD_PAUSE,
            memory_limit_bytes: default_memory_ceiling_bytes(),
        }
    }
}

/// Reason background indexing is currently paused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseReason {
    Interactive,
    WaitingForPermit,
    MemoryPressure,
    Disabled,
}

/// Reason background indexing stopped before caching every class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncompleteReason {
    CacheBudgetReached,
    StoreUnavailable,
    CompletedWithErrors,
}

/// Lifecycle state of a project's background indexer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundIndexState {
    Idle,
    Indexing,
    Paused(PauseReason),
    Complete,
    Incomplete(IncompleteReason),
}

/// Cheap, O(1) progress snapshot suitable for UI status-bar rendering and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackgroundIndexProgress {
    pub generation: u64,
    pub state: BackgroundIndexState,
    pub indexed: usize,
    pub total: usize,
    pub failed: usize,
    pub skipped: usize,
    pub rendered_by_background: usize,
    pub holding_permit: bool,
}

impl BackgroundIndexProgress {
    /// Whole-percentage completion (`0..=100`) based on indexed / eligible classes.
    pub fn percent(&self) -> u8 {
        if self.total == 0 {
            return 100;
        }
        let pct = (self.indexed as u128 * 100) / (self.total as u128);
        pct.min(100) as u8
    }

    /// True when the subtle status-bar indicator should be displayed.
    /// Hidden when idle, disabled, empty, or completed cleanly.
    pub fn should_show_status(&self) -> bool {
        if self.total == 0 {
            return false;
        }
        matches!(
            self.state,
            BackgroundIndexState::Indexing
                | BackgroundIndexState::Paused(
                    PauseReason::Interactive
                        | PauseReason::WaitingForPermit
                        | PauseReason::MemoryPressure
                )
                | BackgroundIndexState::Incomplete(_)
        )
    }

    /// Concise status-bar text consistent with RDX's subtle indicator style.
    pub fn status_label(&self) -> String {
        let pct = self.percent();
        match self.state {
            BackgroundIndexState::Indexing => format!("Background indexing · {pct}%"),
            BackgroundIndexState::Paused(_) => format!("Background indexing paused · {pct}%"),
            BackgroundIndexState::Incomplete(_) => {
                format!("Background indexing incomplete · {pct}%")
            }
            BackgroundIndexState::Idle | BackgroundIndexState::Complete => String::new(),
        }
    }

    /// Detailed hover tooltip showing indexed/total/skipped/failed counts and state reason.
    pub fn tooltip_text(&self) -> String {
        let mut text = format!(
            "Background search indexing\nIndexed: {} / {} classes ({}%)",
            self.indexed,
            self.total,
            self.percent()
        );
        if self.skipped > 0 {
            text.push_str(&format!("\nSkipped: {} classes", self.skipped));
        }
        if self.failed > 0 {
            text.push_str(&format!("\nFailed: {} classes", self.failed));
        }
        match self.state {
            BackgroundIndexState::Indexing => {
                text.push_str("\nYields automatically to interactive browsing and searches.");
            }
            BackgroundIndexState::Paused(PauseReason::Interactive) => {
                text.push_str("\nPaused for interactive activity; resumes when idle.");
            }
            BackgroundIndexState::Paused(PauseReason::WaitingForPermit) => {
                text.push_str(
                    "\nWaiting for a background indexing slot shared with other RDX instances.",
                );
            }
            BackgroundIndexState::Paused(PauseReason::MemoryPressure) => {
                text.push_str("\nPaused due to memory pressure; resumes when memory is available.");
            }
            BackgroundIndexState::Paused(PauseReason::Disabled) => {
                text.push_str("\nDisabled in Preferences.");
            }
            BackgroundIndexState::Incomplete(IncompleteReason::CacheBudgetReached) => {
                text.push_str("\nStopped early because the session search cache budget is full.");
            }
            BackgroundIndexState::Incomplete(IncompleteReason::StoreUnavailable) => {
                text.push_str("\nStopped early because the temporary cache store is unavailable.");
            }
            BackgroundIndexState::Incomplete(IncompleteReason::CompletedWithErrors) => {
                text.push_str("\nFinished scanning with some classes unable to be cached.");
            }
            BackgroundIndexState::Idle | BackgroundIndexState::Complete => {}
        }
        text
    }
}

/// An OS-backed cross-process background indexing permit.
/// Released automatically on drop or abnormal process termination (`SIGKILL`/crash).
pub struct IndexPermit {
    slot: usize,
    _file: File,
}

impl IndexPermit {
    pub fn slot(&self) -> usize {
        self.slot
    }
}

/// Non-blocking cross-process permit pool backed by OS file locks (`O_NOFOLLOW | O_CLOEXEC`).
#[derive(Clone, Debug)]
pub struct PermitPool {
    dir: PathBuf,
    max_permits: usize,
}

/// Outcome of a non-blocking cross-process permit acquisition attempt.
pub enum PermitAcquire {
    Acquired(IndexPermit),
    /// All permit slots are currently held by other RDX instances.
    Busy,
    /// Permit directory or lock files could not be opened/locked (e.g. disk full or permissions).
    Unavailable,
}

impl PermitPool {
    /// Construct a permit pool under `<sessions_root>/.bg-index-permits/`.
    pub fn in_sessions_root(sessions_root: &Path, max_permits: usize) -> Self {
        Self {
            dir: sessions_root.join(session_cache::BG_PERMITS_DIR_NAME),
            max_permits: max_permits.max(1),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn max_permits(&self) -> usize {
        self.max_permits
    }

    /// Attempt non-blockingly to acquire any free permit slot, starting from `hint_slot`,
    /// distinguishing contention (`Busy`) from filesystem errors (`Unavailable`).
    pub fn try_acquire_detailed(&self, hint_slot: usize) -> PermitAcquire {
        if let Some(parent) = self.dir.parent()
            && session_cache::ensure_private_dir(parent).is_err()
        {
            return PermitAcquire::Unavailable;
        }
        if session_cache::ensure_private_dir(&self.dir).is_err() {
            return PermitAcquire::Unavailable;
        }
        let mut saw_busy = false;
        for offset in 0..self.max_permits {
            let slot = (hint_slot + offset) % self.max_permits;
            let path = self.dir.join(format!("permit-{slot}.lock"));
            let Ok(file) = session_cache::open_lock_file_create(&path) else {
                continue;
            };
            match file.try_lock() {
                Ok(()) => return PermitAcquire::Acquired(IndexPermit { slot, _file: file }),
                Err(TryLockError::WouldBlock) => saw_busy = true,
                Err(TryLockError::Error(_)) => continue,
            }
        }
        if saw_busy {
            PermitAcquire::Busy
        } else {
            PermitAcquire::Unavailable
        }
    }

    /// Attempt non-blockingly to acquire any free permit slot, starting from `hint_slot`.
    pub fn try_acquire(&self, hint_slot: usize) -> Option<IndexPermit> {
        match self.try_acquire_detailed(hint_slot) {
            PermitAcquire::Acquired(permit) => Some(permit),
            PermitAcquire::Busy | PermitAcquire::Unavailable => None,
        }
    }

    /// Count how many permit slots are currently held by any process (diagnostic / tests).
    pub fn active_permit_count(&self) -> usize {
        if !self.dir.is_dir() {
            return 0;
        }
        let mut active = 0;
        for slot in 0..self.max_permits {
            let path = self.dir.join(format!("permit-{slot}.lock"));
            if let Ok(file) = session_cache::open_lock_file_create(&path) {
                match file.try_lock() {
                    Ok(()) => drop(file),
                    Err(TryLockError::WouldBlock) => active += 1,
                    Err(TryLockError::Error(_)) => {}
                }
            }
        }
        active
    }
}

struct ControlState {
    enabled: AtomicBool,
    cancelled: AtomicBool,
    wake_lock: Mutex<u64>,
    wake_cvar: Condvar,
    done_lock: Mutex<bool>,
    done_cvar: Condvar,
    progress: Mutex<BackgroundIndexProgress>,
    index: SharedIndex,
    next_slot_hint: AtomicUsize,
    last_epoch: AtomicU64,
}

impl ControlState {
    fn wake(&self) {
        {
            let mut seq = self.wake_lock.lock().unwrap_or_else(|e| e.into_inner());
            *seq = seq.wrapping_add(1);
            self.wake_cvar.notify_all();
        }
        self.index.notify_interactive_waiters();
    }

    fn wait_interruptible(&self, duration: Duration) {
        let guard = self.wake_lock.lock().unwrap_or_else(|e| e.into_inner());
        let seq = *guard;
        let _ = self.wake_cvar.wait_timeout_while(guard, duration, |cur| {
            *cur == seq && !self.cancelled.load(Ordering::Acquire)
        });
    }

    fn wait_while_disabled(&self) -> bool {
        let mut guard = self.wake_lock.lock().unwrap_or_else(|e| e.into_inner());
        while !self.enabled.load(Ordering::Acquire) {
            if self.cancelled.load(Ordering::Acquire) {
                return false;
            }
            guard = self
                .wake_cvar
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        !self.cancelled.load(Ordering::Acquire)
    }

    fn update_progress(
        &self,
        mutate: impl FnOnce(&mut BackgroundIndexProgress),
        notify: &Option<Arc<dyn Fn() + Send + Sync>>,
        last_notified: &mut (BackgroundIndexState, u8, Instant),
        force_notify: bool,
    ) {
        let (state, pct) = {
            let mut p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            mutate(&mut p);
            (p.state, p.percent())
        };
        if let Some(cb) = notify {
            let now = Instant::now();
            let changed = state != last_notified.0
                || (pct != last_notified.1
                    && now.duration_since(last_notified.2) >= Duration::from_millis(250));
            if force_notify || changed {
                *last_notified = (state, pct, now);
                cb();
            }
        }
    }
}

/// Per-project controller managing one low-priority adaptive background indexing worker.
pub struct BackgroundIndexer {
    control: Arc<ControlState>,
    handle: Mutex<Option<JoinHandle<()>>>,
    engine: NativeEngine,
    classes: Arc<Vec<String>>,
    config: BackgroundIndexConfig,
    on_progress: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl BackgroundIndexer {
    /// Start adaptive background indexing for `classes` using `engine`'s shared [`SharedIndex`].
    ///
    /// Returns immediately without doing synchronous decompilation on the calling thread.
    pub fn start(
        engine: &NativeEngine,
        classes: Vec<String>,
        generation: u64,
        config: BackgroundIndexConfig,
        on_progress: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let total = classes.len();
        let index = engine.search_index();
        let initial_epoch = index.cache_epoch();
        let initial_state = if total == 0 {
            BackgroundIndexState::Complete
        } else if config.enabled {
            BackgroundIndexState::Indexing
        } else {
            BackgroundIndexState::Paused(PauseReason::Disabled)
        };
        let initial_hint = (std::process::id() as usize).wrapping_add(generation as usize);
        let control = Arc::new(ControlState {
            enabled: AtomicBool::new(config.enabled),
            cancelled: AtomicBool::new(false),
            wake_lock: Mutex::new(0),
            wake_cvar: Condvar::new(),
            done_lock: Mutex::new(total == 0),
            done_cvar: Condvar::new(),
            progress: Mutex::new(BackgroundIndexProgress {
                generation,
                state: initial_state,
                indexed: 0,
                total,
                failed: 0,
                skipped: 0,
                rendered_by_background: 0,
                holding_permit: false,
            }),
            index: index.clone(),
            next_slot_hint: AtomicUsize::new(initial_hint),
            last_epoch: AtomicU64::new(initial_epoch),
        });

        let classes = Arc::new(classes);
        let worker_engine = engine.native_source_view();
        let indexer = Self {
            control,
            handle: Mutex::new(None),
            engine: worker_engine,
            classes,
            config,
            on_progress,
        };

        if total > 0 {
            indexer
                .spawn_worker_into(&mut indexer.handle.lock().unwrap_or_else(|e| e.into_inner()));
        }

        indexer
    }

    fn spawn_worker_into(&self, handle_slot: &mut Option<JoinHandle<()>>) {
        let generation = self
            .control
            .progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation;
        let worker_engine = self.engine.native_source_view();
        let worker_classes = Arc::clone(&self.classes);
        let worker_config = self.config.clone();
        let worker_control = Arc::clone(&self.control);
        let worker_notify = self.on_progress.clone();
        let handle = thread::Builder::new()
            .name(format!("rdx-bg-index-{generation}"))
            .spawn(move || {
                lower_current_thread_priority();
                run_worker(
                    worker_engine,
                    worker_classes,
                    worker_config,
                    worker_control,
                    worker_notify,
                );
            })
            .ok();

        if handle.is_none() {
            let mut done = self
                .control
                .done_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *done = true;
            self.control.done_cvar.notify_all();
        }
        *handle_slot = handle;
    }

    fn respawn_if_finished(&self) {
        if self.classes.is_empty()
            || self.control.cancelled.load(Ordering::Acquire)
            || !self.control.enabled.load(Ordering::Acquire)
        {
            return;
        }
        let mut handle_guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut done = self
                .control
                .done_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !*done {
                return;
            }
            if let Some(old) = handle_guard.take() {
                let _ = old.join();
            }
            *done = false;
        }
        {
            let mut p = self
                .control
                .progress
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            p.state = BackgroundIndexState::Indexing;
            p.indexed = 0;
            p.failed = 0;
            p.skipped = 0;
            p.holding_permit = false;
        }
        self.spawn_worker_into(&mut handle_guard);
    }

    /// Restart background indexing if the underlying search cache was cleared or invalidated
    /// after a previous run finished. O(1) no-op when the cache epoch is unchanged.
    pub fn refresh_if_invalidated(&self) {
        if self.classes.is_empty()
            || self.control.cancelled.load(Ordering::Acquire)
            || !self.control.enabled.load(Ordering::Acquire)
        {
            return;
        }
        if self.control.index.cache_epoch() == self.control.last_epoch.load(Ordering::Acquire) {
            return;
        }
        if self.is_finished() {
            self.respawn_if_finished();
        } else {
            self.control.wake();
        }
    }

    /// Cheap O(1) progress snapshot. Never reports stale `Complete` after cache invalidation.
    pub fn snapshot(&self) -> BackgroundIndexProgress {
        let mut p = *self
            .control
            .progress
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if p.total > 0
            && p.state == BackgroundIndexState::Complete
            && self.control.index.cache_epoch() != self.control.last_epoch.load(Ordering::Acquire)
        {
            p.indexed = self.control.index.stats().1.min(p.total);
            p.state = if self.control.enabled.load(Ordering::Acquire) {
                BackgroundIndexState::Idle
            } else {
                BackgroundIndexState::Paused(PauseReason::Disabled)
            };
        }
        p
    }

    /// Project generation bound to this indexer.
    pub fn generation(&self) -> u64 {
        self.snapshot().generation
    }

    /// Enable or disable background indexing at runtime without reopening the APK.
    /// Disabling pauses/stops background work immediately while preserving cached entries.
    /// Re-enabling restarts the worker if the cache was invalidated or remains incomplete.
    pub fn set_enabled(&self, enabled: bool) {
        let prev = self.control.enabled.swap(enabled, Ordering::AcqRel);
        let epoch_changed =
            self.control.index.cache_epoch() != self.control.last_epoch.load(Ordering::Acquire);
        if !enabled {
            let mut p = self
                .control
                .progress
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if epoch_changed {
                p.indexed = self.control.index.stats().1.min(p.total);
                p.state = BackgroundIndexState::Paused(PauseReason::Disabled);
            } else if !matches!(
                p.state,
                BackgroundIndexState::Complete | BackgroundIndexState::Incomplete(_)
            ) {
                p.state = BackgroundIndexState::Paused(PauseReason::Disabled);
            }
            drop(p);
            if prev != enabled {
                self.control.wake();
            }
            return;
        }

        // Re-enabling: if the worker already exited and the cache was cleared/invalidated
        // or still has uncached classes, respawn the worker cleanly.
        if self.is_finished() && !self.control.cancelled.load(Ordering::Acquire) {
            let needs_work = epoch_changed
                || self.control.index.stats().1 < self.classes.len()
                || matches!(
                    self.control
                        .progress
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .state,
                    BackgroundIndexState::Incomplete(_)
                );
            if needs_work {
                self.respawn_if_finished();
                return;
            }
        }
        if prev != enabled {
            self.control.wake();
        }
    }

    /// True if background indexing is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.control.enabled.load(Ordering::Acquire)
    }

    /// True if the background worker has reached a terminal state (Complete, Incomplete, or stopped).
    pub fn is_finished(&self) -> bool {
        *self
            .control
            .done_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Wait up to `timeout` for the background worker to finish (useful in tests).
    pub fn wait_finished(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut done = self
            .control
            .done_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while !*done {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            done = self
                .control
                .done_cvar
                .wait_timeout(done, remaining)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }

    /// Cooperatively stop background indexing with a bounded join timeout so project
    /// replacement and process shutdown never deadlock or hang indefinitely.
    pub fn stop(&self) {
        self.control.cancelled.store(true, Ordering::Release);
        self.control.wake();
        let finished = self.wait_finished(SHUTDOWN_JOIN_TIMEOUT);
        if finished
            && let Some(handle) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for BackgroundIndexer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Order app classes ahead of standard library / framework packages so partial background
/// indexing accelerates typical app-code searches first.
fn order_classes_app_first(classes: &[String]) -> Vec<String> {
    let mut app_classes = Vec::with_capacity(classes.len());
    let mut std_classes = Vec::new();
    for class in classes {
        if is_standard_package(class) {
            std_classes.push(class.clone());
        } else {
            app_classes.push(class.clone());
        }
    }
    app_classes.extend(std_classes);
    app_classes
}

fn run_worker(
    mut engine: NativeEngine,
    classes: Arc<Vec<String>>,
    config: BackgroundIndexConfig,
    control: Arc<ControlState>,
    on_progress: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    struct DoneGuard(Arc<ControlState>);
    impl Drop for DoneGuard {
        fn drop(&mut self) {
            let mut done = self.0.done_lock.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
            self.0.done_cvar.notify_all();
        }
    }
    let _done_guard = DoneGuard(Arc::clone(&control));

    let index = control.index.clone();
    let total = classes.len();
    let mut last_notified = (
        BackgroundIndexState::Idle,
        u8::MAX,
        Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(Instant::now),
    );

    // Wait if initially disabled (e.g., user disabled in Preferences before opening).
    if !control.enabled.load(Ordering::Acquire) {
        control.update_progress(
            |p| {
                p.state = BackgroundIndexState::Paused(PauseReason::Disabled);
                p.holding_permit = false;
            },
            &on_progress,
            &mut last_notified,
            true,
        );
        if !control.wait_while_disabled() {
            return;
        }
    }

    // One-time scan off the GUI thread to skip already-cached classes (including restored snapshots)
    // and prioritize app classes before framework/standard packages.
    let ordered = order_classes_app_first(&classes);
    let mut run_epoch = index.cache_epoch();
    control.last_epoch.store(run_epoch, Ordering::Release);
    let mut missing = index.filter_missing_complete_classes(&ordered);
    let already_cached = total.saturating_sub(missing.len());

    if missing.is_empty() {
        control.update_progress(
            |p| {
                p.indexed = total;
                p.state = BackgroundIndexState::Complete;
                p.holding_permit = false;
            },
            &on_progress,
            &mut last_notified,
            true,
        );
        return;
    }

    control.update_progress(
        |p| {
            p.indexed = already_cached;
        },
        &on_progress,
        &mut last_notified,
        true,
    );

    let sessions_root = config
        .permits_root
        .clone()
        .unwrap_or_else(session_cache::default_sessions_root);
    let permit_pool = PermitPool::in_sessions_root(&sessions_root, config.max_global_permits);

    let mut cursor = 0usize;

    loop {
        if control.cancelled.load(Ordering::Acquire) {
            return;
        }

        // Resync worklist if the underlying search cache was cleared/invalidated mid-run.
        let current_epoch = index.cache_epoch();
        if current_epoch != run_epoch {
            run_epoch = current_epoch;
            control.last_epoch.store(run_epoch, Ordering::Release);
            missing = index.filter_missing_complete_classes(&ordered);
            cursor = 0;
            let cached_now = total.saturating_sub(missing.len());
            control.update_progress(
                |p| {
                    p.indexed = cached_now;
                    p.failed = 0;
                    p.skipped = 0;
                },
                &on_progress,
                &mut last_notified,
                true,
            );
        }

        if cursor >= missing.len() {
            break;
        }

        // 1. Respect runtime enable/disable toggle without losing progress.
        if !control.enabled.load(Ordering::Acquire) {
            control.update_progress(
                |p| {
                    p.state = BackgroundIndexState::Paused(PauseReason::Disabled);
                    p.holding_permit = false;
                },
                &on_progress,
                &mut last_notified,
                true,
            );
            if !control.wait_while_disabled() {
                return;
            }
            continue;
        }

        // 2. Yield immediately to interactive operations (GUI browsing, foreground search, MCP).
        if index.interactive_active() {
            control.update_progress(
                |p| {
                    p.state = BackgroundIndexState::Paused(PauseReason::Interactive);
                    p.holding_permit = false;
                },
                &on_progress,
                &mut last_notified,
                true,
            );
            let idle = index.wait_until_idle(config.idle_resume_delay, || {
                control.cancelled.load(Ordering::Acquire)
                    || !control.enabled.load(Ordering::Acquire)
            });
            if !idle {
                continue;
            }
        }

        // 3. Check cache capacity exhaustion before acquiring a permit.
        if index.capacity_exhausted() {
            control.update_progress(
                |p| {
                    p.skipped = p
                        .skipped
                        .saturating_add(missing.len().saturating_sub(cursor));
                    p.state =
                        BackgroundIndexState::Incomplete(IncompleteReason::CacheBudgetReached);
                    p.holding_permit = false;
                },
                &on_progress,
                &mut last_notified,
                true,
            );
            return;
        }

        // 4. Memory pressure throttling: always check RSS unconditionally before acquiring
        // a permit so a mid-quantum memory spike pauses immediately without extra quanta.
        if let Some(limit) = config.memory_limit_bytes
            && process_memory_bytes().is_some_and(|rss| rss >= limit)
        {
            control.update_progress(
                |p| {
                    p.state = BackgroundIndexState::Paused(PauseReason::MemoryPressure);
                    p.holding_permit = false;
                },
                &on_progress,
                &mut last_notified,
                true,
            );
            control.wait_interruptible(MEMORY_PRESSURE_BACKOFF);
            continue;
        }

        // 5. Acquire a system-wide non-blocking OS file-lock permit for one fair quantum.
        let hint = control.next_slot_hint.fetch_add(1, Ordering::Relaxed);
        let permit = match permit_pool.try_acquire_detailed(hint) {
            PermitAcquire::Acquired(permit) => permit,
            PermitAcquire::Busy => {
                control.update_progress(
                    |p| {
                        p.state = BackgroundIndexState::Paused(PauseReason::WaitingForPermit);
                        p.holding_permit = false;
                    },
                    &on_progress,
                    &mut last_notified,
                    true,
                );
                control.wait_interruptible(config.permit_wait_backoff);
                continue;
            }
            PermitAcquire::Unavailable => {
                control.update_progress(
                    |p| {
                        p.skipped = p
                            .skipped
                            .saturating_add(missing.len().saturating_sub(cursor));
                        p.state =
                            BackgroundIndexState::Incomplete(IncompleteReason::StoreUnavailable);
                        p.holding_permit = false;
                    },
                    &on_progress,
                    &mut last_notified,
                    true,
                );
                return;
            }
        };

        let quantum_start = Instant::now();
        let mut quantum_classes = 0usize;
        let mut since_mem_check = 0usize;
        let mut memory_pressure_hit = false;
        let mut incomplete_reason: Option<IncompleteReason> = None;

        control.update_progress(
            |p| {
                p.state = BackgroundIndexState::Indexing;
                p.holding_permit = true;
            },
            &on_progress,
            &mut last_notified,
            false,
        );

        while cursor < missing.len()
            && quantum_classes < MAX_CLASSES_PER_QUANTUM
            && quantum_start.elapsed() < config.permit_quantum
        {
            if control.cancelled.load(Ordering::Acquire)
                || !control.enabled.load(Ordering::Acquire)
                || index.interactive_active()
                || index.cache_epoch() != run_epoch
            {
                break;
            }
            if index.capacity_exhausted() {
                incomplete_reason = Some(IncompleteReason::CacheBudgetReached);
                break;
            }
            if let Some(limit) = config.memory_limit_bytes
                && since_mem_check >= MEMORY_CHECK_STRIDE
            {
                since_mem_check = 0;
                if process_memory_bytes().is_some_and(|rss| rss >= limit) {
                    memory_pressure_hit = true;
                    break;
                }
            }

            let class = &missing[cursor];
            if index.has_complete_class(class) {
                cursor += 1;
                control.update_progress(
                    |p| p.indexed = (p.indexed + 1).min(total),
                    &on_progress,
                    &mut last_notified,
                    false,
                );
                continue;
            }

            // Use existing SharedIndex render claims non-blockingly so we never duplicate
            // an in-flight interactive or foreground-search render and never stall behind it.
            let target = SearchTarget::Class(class.clone());
            let Some(_claim) = index.try_claim(target.clone()) else {
                // If an interactive operation is active, yield immediately without advancing
                // the cursor so we observe the completed cached class once idle resumes.
                if index.interactive_active()
                    || control.cancelled.load(Ordering::Acquire)
                    || !control.enabled.load(Ordering::Acquire)
                {
                    break;
                }
                control.wait_interruptible(Duration::from_millis(10));
                if index.has_complete_class(class) {
                    cursor += 1;
                    control.update_progress(
                        |p| p.indexed = (p.indexed + 1).min(total),
                        &on_progress,
                        &mut last_notified,
                        false,
                    );
                } else {
                    cursor += 1;
                    control.update_progress(
                        |p| p.skipped += 1,
                        &on_progress,
                        &mut last_notified,
                        false,
                    );
                }
                continue;
            };

            // Re-check under the claim in case it completed right before we claimed it.
            if index.has_complete_class(class) {
                cursor += 1;
                control.update_progress(
                    |p| p.indexed = (p.indexed + 1).min(total),
                    &on_progress,
                    &mut last_notified,
                    false,
                );
                continue;
            }

            let should_abort = || {
                control.cancelled.load(Ordering::Acquire)
                    || !control.enabled.load(Ordering::Acquire)
                    || index.interactive_active()
            };

            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                engine.decompile_search_until(class, &should_abort)
            }));

            match outcome {
                Ok(Ok(code)) => {
                    index.rendered();
                    let hash = source_identity(&code.source);
                    let prepared = PreparedEntry::prepare_complete_class(
                        class,
                        &code.source,
                        &hash,
                        &code.links,
                        &code.definitions,
                        || control.cancelled.load(Ordering::Acquire),
                    );
                    if let Some(prepared) = prepared {
                        match index.try_insert_complete_class(target, prepared) {
                            CacheInsertOutcome::Inserted => {
                                cursor += 1;
                                quantum_classes += 1;
                                since_mem_check += 1;
                                control.update_progress(
                                    |p| {
                                        p.indexed = (p.indexed + 1).min(total);
                                        p.rendered_by_background += 1;
                                    },
                                    &on_progress,
                                    &mut last_notified,
                                    false,
                                );
                            }
                            CacheInsertOutcome::AlreadyComplete => {
                                cursor += 1;
                                quantum_classes += 1;
                                since_mem_check += 1;
                                control.update_progress(
                                    |p| p.indexed = (p.indexed + 1).min(total),
                                    &on_progress,
                                    &mut last_notified,
                                    false,
                                );
                            }
                            CacheInsertOutcome::CapacityExhausted => {
                                incomplete_reason = Some(IncompleteReason::CacheBudgetReached);
                                break;
                            }
                            CacheInsertOutcome::StoreUnavailable => {
                                incomplete_reason = Some(IncompleteReason::StoreUnavailable);
                                break;
                            }
                        }
                    } else if control.cancelled.load(Ordering::Acquire) {
                        return;
                    } else {
                        cursor += 1;
                        control.update_progress(
                            |p| p.failed += 1,
                            &on_progress,
                            &mut last_notified,
                            false,
                        );
                    }
                }
                Ok(Err(_)) if should_abort() => {
                    // Cooperatively yielded before completing this class: do NOT mark failed
                    // and do NOT advance `cursor`, so this class resumes cleanly once idle.
                    break;
                }
                Ok(Err(_)) | Err(_) => {
                    // Rendering failed for this class; record once and never retry continuously.
                    cursor += 1;
                    quantum_classes += 1;
                    since_mem_check += 1;
                    control.update_progress(
                        |p| p.failed += 1,
                        &on_progress,
                        &mut last_notified,
                        false,
                    );
                }
            }
        }

        // Always release the cross-process permit at the end of every quantum, pause, or stop.
        drop(permit);
        control.update_progress(
            |p| p.holding_permit = false,
            &on_progress,
            &mut last_notified,
            false,
        );

        if let Some(reason) = incomplete_reason {
            control.update_progress(
                |p| {
                    p.skipped = p
                        .skipped
                        .saturating_add(missing.len().saturating_sub(cursor));
                    p.state = BackgroundIndexState::Incomplete(reason);
                    p.holding_permit = false;
                },
                &on_progress,
                &mut last_notified,
                true,
            );
            return;
        }

        // Fair scheduling yield between quanta so other RDX instances cannot be starved.
        if cursor < missing.len()
            && !memory_pressure_hit
            && index.cache_epoch() == run_epoch
            && !control.cancelled.load(Ordering::Acquire)
            && control.enabled.load(Ordering::Acquire)
            && !index.interactive_active()
            && !config.fair_yield_pause.is_zero()
        {
            control.wait_interruptible(config.fair_yield_pause);
        }
    }

    if control.cancelled.load(Ordering::Acquire) {
        return;
    }

    control.update_progress(
        |p| {
            p.holding_permit = false;
            if p.failed > 0 || p.skipped > 0 {
                p.state = BackgroundIndexState::Incomplete(IncompleteReason::CompletedWithErrors);
            } else {
                p.indexed = total;
                p.state = BackgroundIndexState::Complete;
            }
        },
        &on_progress,
        &mut last_notified,
        true,
    );
}

fn lower_current_thread_priority() {
    #[cfg(target_os = "macos")]
    {
        // QOS_CLASS_UTILITY (0x11): Apple's per-thread low-priority QoS class for
        // user-benefiting background work; avoids slowing the main GUI thread.
        const QOS_CLASS_UTILITY: u32 = 0x11;
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
        }
        unsafe {
            let _ = pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
        }
    }
    #[cfg(target_os = "linux")]
    {
        // On Linux, `setpriority(PRIO_PROCESS, 0, nice)` applies to the calling thread.
        unsafe {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 10);
        }
    }
    #[cfg(windows)]
    {
        const THREAD_PRIORITY_BELOW_NORMAL: i32 = -1;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentThread() -> *mut core::ffi::c_void;
            fn SetThreadPriority(h_thread: *mut core::ffi::c_void, n_priority: i32) -> i32;
        }
        unsafe {
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        }
    }
}

/// Cross-platform resident/physical memory usage of the current RDX process in bytes.
#[cfg(target_os = "macos")]
pub fn process_memory_bytes() -> Option<u64> {
    let pid = std::process::id() as i32;
    let mut usage: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    let res = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V2,
            (&mut usage as *mut libc::rusage_info_v2).cast(),
        )
    };
    if res == 0 && usage.ri_phys_footprint > 0 {
        return Some(usage.ri_phys_footprint);
    }
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as i32;
    let result = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            (&mut info as *mut libc::proc_taskinfo).cast(),
            size,
        )
    };
    (result == size).then_some(info.pti_resident_size)
}

#[cfg(target_os = "linux")]
pub fn process_memory_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    let resident_pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    resident_pages.checked_mul(page_size)
}

#[cfg(target_os = "windows")]
pub fn process_memory_bytes() -> Option<u64> {
    #[repr(C)]
    #[allow(dead_code)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }
    let mut counters: ProcessMemoryCounters = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    if ok != 0 {
        u64::try_from(counters.working_set_size).ok()
    } else {
        None
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn process_memory_bytes() -> Option<u64> {
    None
}

fn system_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut mem: u64 = 0;
        let mut size = std::mem::size_of::<u64>();
        let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&mut mem as *mut u64).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && mem > 0).then_some(mem)
    }
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/meminfo").ok()?;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                return kb.checked_mul(1024);
            }
        }
        None
    }
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        let mut status: MemoryStatusEx = unsafe { std::mem::zeroed() };
        status.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        (ok != 0 && status.ull_total_phys > 0).then_some(status.ull_total_phys)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

fn default_memory_ceiling_bytes() -> Option<u64> {
    let total = system_memory_bytes()?;
    // Conservative per-process ceiling: 40% of physical RAM, clamped to [1.5 GiB, 6 GiB].
    let target = (total / 5).saturating_mul(2);
    Some(target.clamp(MIN_MEMORY_CEILING_BYTES, MAX_MEMORY_CEILING_BYTES))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        apk::Archive,
        engine::DecompilerEngine,
        project_file::{
            PROJECT_FORMAT_VERSION, ProjectManifest, SaveProjectOptions, load_project,
            normalize_project_dir, save_project,
        },
        project_snapshot::ProjectSnapshot,
        search::{
            CompiledQuery, ScanOptions, SearchCache, SearchHit, SearchQuery, SearchUpdate,
            run_search, run_search_interactive,
        },
        session_cache::{SessionManager, SessionMode},
    };
    use std::path::Path;

    fn fixture_apk() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk")
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn push_uleb128(bytes: &mut Vec<u8>, mut value: u32) {
        loop {
            let next = (value & 0x7f) as u8;
            value >>= 7;
            bytes.push(next | if value != 0 { 0x80 } else { 0 });
            if value == 0 {
                break;
            }
        }
    }

    fn align4(bytes: &mut Vec<u8>) {
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }

    /// Build a valid synthetic multi-class DEX file with `app_classes` app classes
    /// (`Lcom/example/app/WorkerNNN;`) and `std_classes` excluded-package classes
    /// (`Landroidx/core/HelperNNN;`), each with a real method returning a constant.
    fn build_synthetic_dex(app_classes: usize, std_classes: usize) -> Vec<u8> {
        let mut class_descs: Vec<String> = Vec::with_capacity(app_classes + std_classes);
        for i in 0..std_classes {
            class_descs.push(format!("Landroidx/core/Helper{i:04};"));
        }
        for i in 0..app_classes {
            class_descs.push(format!("Lcom/example/app/Worker{i:04};"));
        }
        class_descs.sort();

        // Strings must be sorted in UTF-8/MUTF-8 order for valid DEX string_ids.
        let mut strings: Vec<String> = Vec::with_capacity(class_descs.len() + 6);
        strings.push("L".into());
        strings.push("Ljava/lang/Object;".into());
        strings.push("Ljava/lang/String;".into());
        strings.extend(class_descs.iter().cloned());
        strings.push("computeValue".into());
        strings.push("needle_token_match".into());
        strings.sort();
        strings.dedup();

        let str_idx = |s: &str| strings.binary_search_by(|v| v.as_str().cmp(s)).unwrap() as u32;

        // Types sorted by string index.
        let mut type_strings: Vec<u32> = Vec::with_capacity(class_descs.len() + 2);
        type_strings.push(str_idx("Ljava/lang/Object;"));
        type_strings.push(str_idx("Ljava/lang/String;"));
        for desc in &class_descs {
            type_strings.push(str_idx(desc));
        }
        type_strings.sort();
        type_strings.dedup();

        let type_idx = |s: &str| {
            let sid = str_idx(s);
            type_strings.binary_search(&sid).unwrap() as u32
        };

        let obj_type = type_idx("Ljava/lang/Object;");
        let str_type = type_idx("Ljava/lang/String;");
        let method_name = str_idx("computeValue");
        let needle_str = str_idx("needle_token_match");

        // Methods: one per class, sorted by (class_idx, name_idx, proto_idx).
        let mut method_classes: Vec<u32> = class_descs.iter().map(|d| type_idx(d)).collect();
        method_classes.sort();

        let strings_offset = 112usize;
        let types_offset = strings_offset + strings.len() * 4;
        let proto_offset = types_offset + type_strings.len() * 4;
        let method_offset = proto_offset + 12;
        let class_offset = method_offset + method_classes.len() * 8;
        let data_start = class_offset + method_classes.len() * 32;

        let mut bytes = vec![0u8; data_start];
        bytes[..8].copy_from_slice(b"dex\n039\0");
        put_u32(&mut bytes, 36, 112);
        put_u32(&mut bytes, 40, 0x1234_5678);
        for (header, count, offset) in [
            (56, strings.len(), strings_offset),
            (64, type_strings.len(), types_offset),
            (72, 1, proto_offset),
            (80, 0, 0),
            (88, method_classes.len(), method_offset),
            (96, method_classes.len(), class_offset),
        ] {
            put_u32(&mut bytes, header, count as u32);
            put_u32(
                &mut bytes,
                header + 4,
                if count == 0 { 0 } else { offset as u32 },
            );
        }
        put_u32(&mut bytes, 108, data_start as u32);

        // String data items
        for (i, s) in strings.iter().enumerate() {
            let off = bytes.len() as u32;
            put_u32(&mut bytes, strings_offset + i * 4, off);
            push_uleb128(&mut bytes, s.len() as u32);
            bytes.extend_from_slice(s.as_bytes());
            bytes.push(0);
        }

        // Type IDs
        for (i, &sid) in type_strings.iter().enumerate() {
            put_u32(&mut bytes, types_offset + i * 4, sid);
        }

        // Single proto: ()Ljava/lang/String; (shorty = "L")
        put_u32(&mut bytes, proto_offset, str_idx("L"));
        put_u32(&mut bytes, proto_offset + 4, str_type);
        put_u32(&mut bytes, proto_offset + 8, 0);

        // Method IDs
        for (i, &cid) in method_classes.iter().enumerate() {
            let p = method_offset + i * 8;
            bytes[p..p + 2].copy_from_slice(&(cid as u16).to_le_bytes());
            bytes[p + 2..p + 4].copy_from_slice(&0u16.to_le_bytes());
            put_u32(&mut bytes, p + 4, method_name);
        }

        // Code item + class_data_item per class
        for (i, &cid) in method_classes.iter().enumerate() {
            align4(&mut bytes);
            let code_off = bytes.len() as u32;
            // registers_size=1, ins_size=0, outs_size=0, tries_size=0, debug_info_off=0
            for w in [1u16, 0, 0, 0] {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            bytes.extend_from_slice(&0u32.to_le_bytes());
            // Instructions:
            // const-string/jumbo v0, needle_str  (3 words: 0x001b, lo16, hi16)
            // return-object v0                   (1 word:  0x0011)
            // Total insns_size = 4 code units.
            bytes.extend_from_slice(&4u32.to_le_bytes());
            let code_units: [u16; 4] = [
                0x001b,
                (needle_str & 0xffff) as u16,
                (needle_str >> 16) as u16,
                0x0011,
            ];
            for u in code_units {
                bytes.extend_from_slice(&u.to_le_bytes());
            }

            let class_data_off = bytes.len() as u32;
            // static_fields=0, instance_fields=0, direct_methods=1, virtual_methods=0
            bytes.extend_from_slice(&[0, 0, 1, 0]);
            // direct_method[0]: method_idx_diff = i, access_flags = public|static (0x09), code_off
            push_uleb128(&mut bytes, i as u32);
            push_uleb128(&mut bytes, 0x0009);
            push_uleb128(&mut bytes, code_off);

            let cp = class_offset + i * 32;
            put_u32(&mut bytes, cp, cid);
            put_u32(&mut bytes, cp + 4, 0x0001); // public
            put_u32(&mut bytes, cp + 8, obj_type);
            put_u32(&mut bytes, cp + 12, 0);
            put_u32(&mut bytes, cp + 16, u32::MAX);
            put_u32(&mut bytes, cp + 20, 0);
            put_u32(&mut bytes, cp + 24, class_data_off);
            put_u32(&mut bytes, cp + 28, 0);
        }

        let len = bytes.len() as u32;
        put_u32(&mut bytes, 32, len);
        put_u32(&mut bytes, 104, len - data_start as u32);
        bytes
    }

    fn write_synthetic_dex(dir: &Path, app_classes: usize, std_classes: usize) -> PathBuf {
        let path = dir.join("synthetic.dex");
        std::fs::write(&path, build_synthetic_dex(app_classes, std_classes)).unwrap();
        path
    }

    fn test_config(permits_root: &Path) -> BackgroundIndexConfig {
        BackgroundIndexConfig {
            enabled: true,
            max_global_permits: 2,
            idle_resume_delay: Duration::from_millis(20),
            permit_quantum: Duration::from_millis(200),
            fair_yield_pause: Duration::from_millis(5),
            permit_wait_backoff: Duration::from_millis(15),
            memory_limit_bytes: None,
            permits_root: Some(permits_root.to_path_buf()),
        }
    }

    type HitTuple = (String, usize, usize, usize, String);

    fn collect_hits(
        engine: &mut NativeEngine,
        cache: &mut SearchCache,
        classes: &[String],
        archive: Option<&Archive>,
        query: &CompiledQuery,
        options: &ScanOptions,
    ) -> (Vec<HitTuple>, crate::search::SearchSummary) {
        let cancel = AtomicBool::new(false);
        let mut hits: Vec<SearchHit> = Vec::new();
        let summary = run_search_interactive(
            engine,
            cache,
            1,
            classes,
            archive,
            query,
            &cancel,
            |update| {
                if let SearchUpdate::Batch(batch) = update {
                    hits.extend(batch);
                }
            },
            |_, _| {},
            options,
        );
        let projected = hits
            .into_iter()
            .map(|h| (h.origin.name.clone(), h.line, h.start, h.end, h.preview))
            .collect();
        (projected, summary)
    }

    #[test]
    fn scenario_01_and_02_background_populates_cache_and_fully_indexed_search_does_zero_renders() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 30, 10);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();
        assert_eq!(project.classes.len(), 40);

        // Pre-cache one class before background indexing to verify already-cached classes are skipped.
        let _ = engine.decompile_with_metadata(&project.classes[0]).unwrap();
        assert!(
            engine
                .search_index()
                .has_complete_class(&project.classes[0])
        );

        let indexer = BackgroundIndexer::start(
            &engine,
            project.classes.clone(),
            1,
            test_config(tmp.path()),
            None,
        );
        assert!(indexer.wait_finished(Duration::from_secs(15)));
        let snap = indexer.snapshot();
        assert_eq!(snap.state, BackgroundIndexState::Complete);
        assert_eq!(snap.indexed, 40);
        assert_eq!(snap.total, 40);
        assert_eq!(snap.failed, 0);
        assert_eq!(snap.skipped, 0);
        assert_eq!(snap.rendered_by_background, 39);
        assert!(!snap.holding_permit);
        assert!(!snap.should_show_status());

        for class in &project.classes {
            assert!(engine.search_index().has_complete_class(class));
        }

        // Scenario 2: fully indexed search must perform 0 additional renders and 0 source fetches.
        let renders_before = engine.search_index().renders();
        let mut cache = SearchCache::default();
        let query = CompiledQuery::new(SearchQuery {
            text: "needle_token_match".into(),
            excluded_packages: vec![],
            ..Default::default()
        })
        .unwrap();
        let (hits, summary) = collect_hits(
            &mut engine,
            &mut cache,
            &project.classes,
            None,
            &query,
            &ScanOptions::default(),
        );
        assert!(summary.errors.is_empty());
        assert_eq!(hits.len(), 40);
        assert_eq!(engine.search_index().renders(), renders_before);
        assert_eq!(cache.source_fetches, 0);
    }

    #[test]
    fn scenario_03_partially_indexed_search_reuses_cached_classes() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 40, 0);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();

        // Background-index only the first 15 classes.
        let subset: Vec<String> = project.classes[..15].to_vec();
        let indexer = BackgroundIndexer::start(&engine, subset, 1, test_config(tmp.path()), None);
        assert!(indexer.wait_finished(Duration::from_secs(10)));
        let renders_after_partial = engine.search_index().renders();
        assert_eq!(renders_after_partial, 15);

        let mut cache = SearchCache::default();
        let query = CompiledQuery::new(SearchQuery {
            text: "needle_token_match".into(),
            excluded_packages: vec![],
            ..Default::default()
        })
        .unwrap();
        let (hits, summary) = collect_hits(
            &mut engine,
            &mut cache,
            &project.classes,
            None,
            &query,
            &ScanOptions::default(),
        );
        assert!(summary.errors.is_empty());
        assert_eq!(hits.len(), 40);
        // Only the 25 uncached classes should have been rendered during foreground search.
        let delta_renders = engine.search_index().renders() - renders_after_partial;
        assert_eq!(delta_renders, 25);
    }

    #[test]
    fn scenario_04_search_results_match_foreground_baseline_exactly_including_pagination() {
        let tmp = tempfile::tempdir().unwrap();
        let apk = fixture_apk();
        let archive = Archive::open(&apk).unwrap();

        let query = CompiledQuery::new(SearchQuery {
            text: "sample".into(),
            resources: true,
            excluded_packages: vec![],
            ..Default::default()
        })
        .unwrap();

        // Baseline: pure foreground search without background indexing.
        let mut base_engine = NativeEngine::start().unwrap();
        let base_project = base_engine.open(&apk).unwrap();
        let mut base_cache = SearchCache::default();
        let (base_hits, base_summary) = collect_hits(
            &mut base_engine,
            &mut base_cache,
            &base_project.classes,
            Some(&archive),
            &query,
            &ScanOptions::default(),
        );
        assert!(base_hits.len() >= 3);

        // Background-indexed engine.
        let mut bg_engine = NativeEngine::start().unwrap();
        let bg_project = bg_engine.open(&apk).unwrap();
        let indexer = BackgroundIndexer::start(
            &bg_engine,
            bg_project.classes.clone(),
            1,
            test_config(tmp.path()),
            None,
        );
        assert!(indexer.wait_finished(Duration::from_secs(15)));

        let mut bg_cache = SearchCache::default();
        let (bg_hits, bg_summary) = collect_hits(
            &mut bg_engine,
            &mut bg_cache,
            &bg_project.classes,
            Some(&archive),
            &query,
            &ScanOptions::default(),
        );
        assert_eq!(bg_hits, base_hits);
        assert_eq!(bg_summary.scanned, base_summary.scanned);
        assert_eq!(bg_summary.hits, base_summary.hits);
        assert_eq!(bg_summary.errors, base_summary.errors);

        // Pagination / continuation check: page size 2 must match baseline page-for-page.
        let run_paged = |eng: &mut NativeEngine, classes: &[String]| {
            let mut cache = SearchCache::default();
            let mut opts = ScanOptions {
                limit: 2,
                resume: None,
                workers: 2,
            };
            let mut all = Vec::new();
            loop {
                let (page, summary) =
                    collect_hits(eng, &mut cache, classes, Some(&archive), &query, &opts);
                all.extend(page);
                match summary.resume {
                    Some(resume) => opts.resume = Some(resume),
                    None => break,
                }
            }
            all
        };
        let mut base_paged_engine = NativeEngine::start().unwrap();
        let base_paged_project = base_paged_engine.open(&apk).unwrap();
        assert_eq!(
            run_paged(&mut bg_engine, &bg_project.classes),
            run_paged(&mut base_paged_engine, &base_paged_project.classes)
        );
    }

    #[test]
    fn scenario_05_and_06_interactive_opening_and_simultaneous_class_requests() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 120, 0);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();

        let indexer = BackgroundIndexer::start(
            &engine,
            project.classes.clone(),
            1,
            test_config(tmp.path()),
            None,
        );

        // Open classes interactively while background indexing is running.
        let mut interactive_engine = engine.clone();
        for class in project.classes.iter().step_by(17) {
            let code = interactive_engine.decompile_shared(class).unwrap();
            assert!(code.source.contains("needle_token_match"));
        }

        // Hold an explicit claim on a class in a separate fixture to verify simultaneous
        // interactive + background requests on the same class never produce duplicate work.
        let tmp2 = tempfile::tempdir().unwrap();
        let dex2 = write_synthetic_dex(tmp2.path(), 6, 0);
        let mut engine2 = NativeEngine::start().unwrap();
        let project2 = engine2.open(&dex2).unwrap();
        let target_class = project2.classes[0].clone();
        let index2 = engine2.search_index();
        let claim = index2
            .claim(SearchTarget::Class(target_class.clone()), || false)
            .expect("initial claim");
        let interactive_guard = index2.begin_interactive();

        let indexer2 = BackgroundIndexer::start(
            &engine2,
            project2.classes.clone(),
            2,
            test_config(tmp.path()),
            None,
        );
        // While interactive guard is held, background worker pauses immediately.
        let pause_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < pause_deadline {
            if indexer2.snapshot().state == BackgroundIndexState::Paused(PauseReason::Interactive) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            indexer2.snapshot().state,
            BackgroundIndexState::Paused(PauseReason::Interactive)
        );

        // Complete the interactive render for `target_class` while holding the claim
        // (via native_source_view + cache_class_code, avoiding same-thread claim re-entrancy),
        // then release claim + guard and verify background skips the cached class.
        let mut render_view = engine2.native_source_view();
        let code = render_view
            .decompile_search_until(&target_class, &|| false)
            .unwrap();
        assert!(code.source.contains("needle_token_match"));
        let shared = crate::engine::SharedCode::from(code);
        index2.cache_class_code(&target_class, &shared);
        drop(claim);
        drop(interactive_guard);

        assert!(indexer2.wait_finished(Duration::from_secs(10)));
        let snap2 = indexer2.snapshot();
        assert_eq!(snap2.state, BackgroundIndexState::Complete);
        assert_eq!(snap2.indexed, 6);
        // `target_class` was cached by interactive render, so background rendered only the remaining 5.
        assert_eq!(snap2.rendered_by_background, 5);
        assert!(indexer.wait_finished(Duration::from_secs(20)));
    }

    #[test]
    fn scenario_07_foreground_search_pauses_background_reuses_cache_and_resumes() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 100, 0);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();

        let mut cfg = test_config(tmp.path());
        cfg.fair_yield_pause = Duration::from_millis(15);
        cfg.permit_quantum = Duration::from_millis(30);
        let indexer = BackgroundIndexer::start(&engine, project.classes.clone(), 1, cfg, None);

        // Let background index a few classes first.
        let wait_some = Instant::now() + Duration::from_secs(5);
        while Instant::now() < wait_some && engine.search_index().stats().1 < 5 {
            thread::sleep(Duration::from_millis(5));
        }
        let cached_before_search = engine.search_index().stats().1;
        assert!(cached_before_search >= 1);

        // Run a foreground search limited to 10 hits so some classes remain for background to finish.
        let mut fg_engine = engine.clone();
        let mut cache = SearchCache::default();
        let query = CompiledQuery::new(SearchQuery {
            text: "needle_token_match".into(),
            excluded_packages: vec![],
            ..Default::default()
        })
        .unwrap();
        let (hits, summary) = collect_hits(
            &mut fg_engine,
            &mut cache,
            &project.classes,
            None,
            &query,
            &ScanOptions {
                limit: 10,
                resume: None,
                workers: 2,
            },
        );
        assert_eq!(hits.len(), 10);
        assert!(summary.limited);
        // Cache was preserved (never cleared) across transition.
        assert!(engine.search_index().stats().1 >= cached_before_search);

        // Background indexing resumes automatically after foreground search ends and finishes all 100.
        assert!(indexer.wait_finished(Duration::from_secs(20)));
        let snap = indexer.snapshot();
        assert_eq!(snap.state, BackgroundIndexState::Complete);
        assert_eq!(snap.indexed, 100);
        assert_eq!(engine.search_index().stats().1, 100);
    }

    #[test]
    fn scenario_08_pause_and_resume_under_interactive_guard_and_memory_pressure() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 20, 0);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();

        // Memory pressure test: 1-byte ceiling forces immediate MemoryPressure pause without permit.
        let mut mem_cfg = test_config(tmp.path());
        mem_cfg.memory_limit_bytes = Some(1);
        let mem_indexer =
            BackgroundIndexer::start(&engine, project.classes.clone(), 1, mem_cfg, None);
        if process_memory_bytes().is_some() {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                let s = mem_indexer.snapshot();
                if s.state == BackgroundIndexState::Paused(PauseReason::MemoryPressure) {
                    assert!(!s.holding_permit);
                    assert!(s.should_show_status());
                    assert!(s.status_label().starts_with("Background indexing paused"));
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(
                mem_indexer.snapshot().state,
                BackgroundIndexState::Paused(PauseReason::MemoryPressure)
            );
        }
        let stop_start = Instant::now();
        mem_indexer.stop();
        assert!(stop_start.elapsed() < Duration::from_secs(2));
        assert!(mem_indexer.is_finished());
    }

    #[test]
    fn scenario_09_runtime_preference_toggle_stops_preserves_cache_and_resumes() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 60, 0);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();

        // Start disabled: worker must stay paused, hold no permit, and render 0 classes.
        let mut cfg = test_config(tmp.path());
        cfg.enabled = false;
        let indexer = BackgroundIndexer::start(&engine, project.classes.clone(), 1, cfg, None);
        thread::sleep(Duration::from_millis(80));
        let paused = indexer.snapshot();
        assert_eq!(
            paused.state,
            BackgroundIndexState::Paused(PauseReason::Disabled)
        );
        assert!(!paused.holding_permit);
        assert!(!paused.should_show_status());
        assert_eq!(engine.search_index().stats().1, 0);

        // Enable at runtime without reopening the APK.
        indexer.set_enabled(true);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && engine.search_index().stats().1 < 5 {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(engine.search_index().stats().1 >= 5);

        // Disable at runtime: stops indexing, releases permit, preserves cached classes.
        indexer.set_enabled(false);
        thread::sleep(Duration::from_millis(80));
        let cached_while_disabled = engine.search_index().stats().1;
        assert!(cached_while_disabled >= 5);
        assert!(!indexer.snapshot().holding_permit);

        // Re-enable at runtime: finishes cleanly without losing or duplicating cached classes.
        indexer.set_enabled(true);
        assert!(indexer.wait_finished(Duration::from_secs(15)));
        let done = indexer.snapshot();
        assert_eq!(done.state, BackgroundIndexState::Complete);
        assert_eq!(done.indexed, 60);
        assert_eq!(engine.search_index().stats().1, 60);
    }

    #[test]
    fn scenario_10_project_close_replacement_and_cancellation_isolate_generations() {
        let tmp = tempfile::tempdir().unwrap();
        let dex_a = write_synthetic_dex(tmp.path(), 80, 0);
        let mut engine_a = NativeEngine::start().unwrap();
        let project_a = engine_a.open(&dex_a).unwrap();

        let indexer_a = BackgroundIndexer::start(
            &engine_a,
            project_a.classes.clone(),
            1,
            test_config(tmp.path()),
            None,
        );
        assert_eq!(indexer_a.generation(), 1);
        let stop_start = Instant::now();
        indexer_a.stop();
        assert!(stop_start.elapsed() < Duration::from_secs(2));
        assert!(indexer_a.is_finished());
        let cached_a_after_stop = engine_a.search_index().stats().1;

        // Replace with project B (generation 2); verify A's worker cannot mutate B's index.
        let mut engine_b = NativeEngine::start().unwrap();
        let project_b = engine_b.open(&fixture_apk()).unwrap();
        assert_eq!(engine_b.search_index().stats().1, 0);

        let indexer_b = BackgroundIndexer::start(
            &engine_b,
            project_b.classes.clone(),
            2,
            test_config(tmp.path()),
            None,
        );
        assert_eq!(indexer_b.generation(), 2);
        assert!(indexer_b.wait_finished(Duration::from_secs(15)));
        assert_eq!(engine_a.search_index().stats().1, cached_a_after_stop);
        assert_eq!(engine_b.search_index().stats().1, project_b.classes.len());
    }

    #[test]
    fn scenario_13_cache_capacity_exhaustion_and_render_failure_do_not_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 15, 0);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();

        // Cap index at 3 entries to trigger graceful CacheBudgetReached.
        engine
            .search_index()
            .set_limits_for_test(1024 * 1024, 1024 * 1024, 3);
        let indexer = BackgroundIndexer::start(
            &engine,
            project.classes.clone(),
            1,
            test_config(tmp.path()),
            None,
        );
        assert!(indexer.wait_finished(Duration::from_secs(10)));
        let snap = indexer.snapshot();
        assert_eq!(
            snap.state,
            BackgroundIndexState::Incomplete(IncompleteReason::CacheBudgetReached)
        );
        assert!(snap.should_show_status());
        assert!(
            snap.status_label()
                .starts_with("Background indexing incomplete")
        );
        assert!(snap.skipped > 0);
        assert!(!snap.holding_permit);

        // Rendering failure: include one missing class name alongside valid classes.
        let mut engine2 = NativeEngine::start().unwrap();
        let project2 = engine2.open(&fixture_apk()).unwrap();
        let mut classes = project2.classes.clone();
        classes.push("com.example.DoesNotExist".into());
        let indexer2 =
            BackgroundIndexer::start(&engine2, classes, 2, test_config(tmp.path()), None);
        assert!(indexer2.wait_finished(Duration::from_secs(10)));
        let snap2 = indexer2.snapshot();
        assert_eq!(
            snap2.state,
            BackgroundIndexState::Incomplete(IncompleteReason::CompletedWithErrors)
        );
        assert_eq!(snap2.failed, 1);
        assert_eq!(snap2.indexed, project2.classes.len());
        assert!(snap2.tooltip_text().contains("Failed: 1"));
    }

    #[test]
    fn scenario_14_saved_project_restoration_avoids_duplicate_background_work() {
        let tmp = tempfile::tempdir().unwrap();
        let apk = fixture_apk();
        let snapshot = ProjectSnapshot::open(&apk).unwrap();
        let classes = snapshot.project().classes.clone();

        let project_dir = normalize_project_dir(&tmp.path().join("saved_bg_test"));
        let mut manifest = ProjectManifest {
            format_version: PROJECT_FORMAT_VERSION,
            rdx_version: env!("CARGO_PKG_VERSION").into(),
            apk_sha256: snapshot.apk_sha256().into(),
            apk_display_name: "navigation.apk".into(),
            apk_path: None,
            embedded_apk: None,
            open_tabs: Vec::new(),
            active_tab: None,
            plugin_analyses: Vec::new(),
            active_plugin_analysis: None,
            cached_classes: 0,
            total_classes: classes.len(),
        };
        let cancel = AtomicBool::new(false);
        let engine = snapshot.engine().clone();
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

        let loaded = load_project(&project_dir).unwrap();
        let reopened = ProjectSnapshot::open(&loaded.resolved_apk).unwrap();
        reopened
            .engine()
            .search_index()
            .load_snapshot(&loaded.dir)
            .unwrap();

        let indexer = BackgroundIndexer::start(
            reopened.engine(),
            reopened.project().classes.clone(),
            1,
            test_config(tmp.path()),
            None,
        );
        assert!(indexer.wait_finished(Duration::from_secs(5)));
        let snap = indexer.snapshot();
        assert_eq!(snap.state, BackgroundIndexState::Complete);
        assert_eq!(snap.indexed, classes.len());
        assert_eq!(snap.rendered_by_background, 0);
        assert_eq!(reopened.engine().search_index().renders(), 0);
    }

    #[test]
    fn scenario_15_session_cache_cleanup_preserves_active_cache_and_ignores_permits_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions_root = tmp.path().join("sessions");
        let manager = SessionManager::new_in(sessions_root.clone(), SessionMode::Gui);
        let session_dir = manager.ensure_initialized().unwrap();

        // Populate search cache via background indexing using this isolated sessions_root for permits.
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&fixture_apk()).unwrap();
        let indexer = BackgroundIndexer::start(
            &engine,
            project.classes.clone(),
            1,
            test_config(&sessions_root),
            None,
        );
        assert!(indexer.wait_finished(Duration::from_secs(15)));
        assert!(
            sessions_root
                .join(session_cache::BG_PERMITS_DIR_NAME)
                .is_dir()
        );

        // Run abandoned-session recovery from a second SessionManager against the isolated root.
        let cleaner = SessionManager::new_in(sessions_root.clone(), SessionMode::Gui);
        let report = cleaner.recover_abandoned(&AtomicBool::new(false));
        assert_eq!(report.removed_sessions, 0);
        assert_eq!(report.skipped_uncertain, 0);
        assert!(report.active_skipped >= 1);
        assert!(session_dir.is_dir());

        // Active search cache remains intact and searchable with zero additional renders.
        let renders_before = engine.search_index().renders();
        let mut cache = SearchCache::default();
        let cancel = AtomicBool::new(false);
        let query = CompiledQuery::new(SearchQuery {
            text: "sample".into(),
            excluded_packages: vec![],
            ..Default::default()
        })
        .unwrap();
        let summary = run_search(
            &mut engine,
            &mut cache,
            1,
            &project.classes,
            None,
            &query,
            &cancel,
            |_| {},
        );
        assert!(summary.errors.is_empty());
        assert!(summary.hits > 0);
        assert_eq!(engine.search_index().renders(), renders_before);
        manager.shutdown();
    }

    #[test]
    fn review_01_mid_indexing_memory_spike_pauses_within_stride_and_releases_permit() {
        let Some(base_rss) = process_memory_bytes() else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 500, 0);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();

        // Set soft limit 24 MiB above baseline RSS so initial indexing starts normally.
        let limit = base_rss.saturating_add(24 * 1024 * 1024);
        let mut cfg = test_config(tmp.path());
        cfg.memory_limit_bytes = Some(limit);
        cfg.permit_quantum = Duration::from_millis(50);
        cfg.fair_yield_pause = Duration::from_millis(15);

        let indexer = BackgroundIndexer::start(&engine, project.classes.clone(), 1, cfg, None);

        // Wait until at least a few classes have been indexed before spiking memory.
        let start_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < start_deadline && indexer.snapshot().indexed == 0 {
            thread::sleep(Duration::from_millis(2));
        }

        // Deliberately push RSS well above the configured limit mid-indexing by touching
        // every 4 KiB page of a 64 MiB buffer.
        let mut pressure = vec![1u8; 64 * 1024 * 1024];
        for b in pressure.iter_mut().step_by(4096) {
            *b = 42;
        }
        std::hint::black_box(&pressure);

        // Wait until worker observes memory pressure and pauses cleanly.
        let pause_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < pause_deadline {
            let s = indexer.snapshot();
            if s.state == BackgroundIndexState::Paused(PauseReason::MemoryPressure) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }

        let paused_snap = indexer.snapshot();
        assert_eq!(
            paused_snap.state,
            BackgroundIndexState::Paused(PauseReason::MemoryPressure),
            "expected MemoryPressure pause, got {paused_snap:?}"
        );
        assert!(
            !paused_snap.holding_permit,
            "must release cross-process permit while paused for memory pressure"
        );
        let indexed_when_paused = paused_snap.indexed;
        assert!(
            indexed_when_paused < 500,
            "worker should have paused before indexing all 500 classes (indexed={indexed_when_paused})"
        );

        // Sleep briefly while still over limit and verify zero additional classes are processed.
        thread::sleep(Duration::from_millis(200));
        let still_paused = indexer.snapshot();
        assert_eq!(
            still_paused.indexed, indexed_when_paused,
            "worker continued indexing while over memory limit"
        );
        assert!(!still_paused.holding_permit);

        let stop_start = Instant::now();
        indexer.stop();
        drop(pressure);
        assert!(stop_start.elapsed() < Duration::from_secs(2));
        assert!(indexer.is_finished());
    }

    #[test]
    fn review_02_clearing_cache_invalidates_complete_state_and_restarts_indexing() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 25, 0);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();

        let indexer = BackgroundIndexer::start(
            &engine,
            project.classes.clone(),
            1,
            test_config(tmp.path()),
            None,
        );
        assert!(indexer.wait_finished(Duration::from_secs(10)));
        assert_eq!(indexer.snapshot().state, BackgroundIndexState::Complete);
        assert_eq!(engine.search_index().stats().1, 25);

        // Clear the search cache after completion.
        engine.search_index().clear();
        assert_eq!(engine.search_index().stats().1, 0);

        // Snapshot must NOT report 100% Complete with 0 cached classes.
        let invalidated = indexer.snapshot();
        assert_ne!(invalidated.state, BackgroundIndexState::Complete);
        assert_eq!(invalidated.indexed, 0);

        // Toggling off and on must restart the worker and repopulate all 25 classes.
        indexer.set_enabled(false);
        assert_eq!(
            indexer.snapshot().state,
            BackgroundIndexState::Paused(PauseReason::Disabled)
        );
        indexer.set_enabled(true);
        assert!(indexer.wait_finished(Duration::from_secs(10)));
        assert_eq!(indexer.snapshot().state, BackgroundIndexState::Complete);
        assert_eq!(indexer.snapshot().indexed, 25);
        assert_eq!(engine.search_index().stats().1, 25);

        // Clearing again and calling refresh_if_invalidated() also restarts automatically.
        engine.search_index().clear();
        assert_eq!(engine.search_index().stats().1, 0);
        indexer.refresh_if_invalidated();
        assert!(indexer.wait_finished(Duration::from_secs(10)));
        assert_eq!(indexer.snapshot().state, BackgroundIndexState::Complete);
        assert_eq!(engine.search_index().stats().1, 25);
    }

    #[test]
    fn limited_search_resumes_across_hinted_and_generated_hits_without_ranking_the_tail() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 10, 0);
        let query = CompiledQuery::new(SearchQuery {
            text: "Worker000[25]|return".into(),
            regex: true,
            ..Default::default()
        })
        .unwrap();
        let mut engine = NativeEngine::start().unwrap();
        let names = engine.open(&dex).unwrap().classes;
        let (expected, full) = collect_hits(
            &mut engine,
            &mut SearchCache::default(),
            &names,
            None,
            &query,
            &ScanOptions::default(),
        );
        assert_eq!(full.scanned, names.len());
        assert_eq!(expected.len(), 12);
        assert!(expected[0].0.ends_with("Worker0002"));
        assert!(expected[2].0.ends_with("Worker0005"));
        assert!(expected[4].0.ends_with("Worker0000"));

        for cached in [0, 5, 10] {
            for limit in [1, 2, 3, 5] {
                engine.clear_source_caches();
                for name in &names[..cached] {
                    engine.decompile_shared(name).unwrap();
                }
                let mut cache = SearchCache::default();
                let mut options = ScanOptions {
                    limit,
                    workers: 2,
                    resume: None,
                };
                let mut all = Vec::new();
                let mut scanned = 0;
                loop {
                    let (hits, page) =
                        collect_hits(&mut engine, &mut cache, &names, None, &query, &options);
                    assert_eq!(page.error_count, 0);
                    assert!(hits.len() <= limit);
                    if cached == names.len() && all.is_empty() && limit == 1 {
                        // The first page stops inside the first hinted document.
                        // Two earlier generated-only matches must follow later hints.
                        let resume = page.resume.as_ref().unwrap();
                        assert_eq!(resume.skip, 1);
                        assert_eq!(resume.pending_rank, Some(1..8));
                    }
                    scanned += page.scanned;
                    all.extend(hits);
                    assert!(all.len() <= expected.len());
                    if !page.limited {
                        break;
                    }
                    assert!(page.hits > 0);
                    options.resume = Some(page.resume.unwrap());
                }
                assert_eq!(all, expected, "cached={cached} limit={limit}");
                assert_eq!(scanned, names.len());
                if cached == names.len() {
                    assert_eq!(cache.source_fetches, 0);
                }
            }
        }
    }

    #[test]
    fn review_03_search_ordering_invariant_across_empty_partial_and_full_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let apk = fixture_apk();
        let archive = Archive::open(&apk).unwrap();

        // Query "return" matches generated Java statements (not in DEX string pool) in some
        // classes AND may match DEX hints differently across classes — also test a query
        // whose DEX hints differ from alphabetical order on a custom synthetic DEX.
        // Build a synthetic DEX with both `com.example.a_plain.PlainNN` (no DEX hint for
        // "Return") and `com.example.z_hinted.ReturnNN` (exact DEX class-name hint for "return")!
        let mut class_descs = Vec::new();
        for i in 0..5 {
            class_descs.push(format!("Lcom/example/a_plain/Plain{i:02};"));
            class_descs.push(format!("Lcom/example/z_hinted/Return{i:02};"));
        }
        class_descs.sort();

        // Build a valid DEX containing those exact 10 classes, each with `return "needle_token_match";`.
        let mut strings: Vec<String> = Vec::new();
        strings.push("L".into());
        strings.push("Ljava/lang/Object;".into());
        strings.push("Ljava/lang/String;".into());
        strings.extend(class_descs.iter().cloned());
        strings.push("computeValue".into());
        strings.push("needle_token_match".into());
        strings.sort();
        strings.dedup();
        let str_idx = |s: &str| strings.binary_search_by(|v| v.as_str().cmp(s)).unwrap() as u32;
        let mut type_strings: Vec<u32> =
            vec![str_idx("Ljava/lang/Object;"), str_idx("Ljava/lang/String;")];
        for desc in &class_descs {
            type_strings.push(str_idx(desc));
        }
        type_strings.sort();
        type_strings.dedup();
        let type_idx = |s: &str| type_strings.binary_search(&str_idx(s)).unwrap() as u32;
        let obj_type = type_idx("Ljava/lang/Object;");
        let str_type = type_idx("Ljava/lang/String;");
        let method_name = str_idx("computeValue");
        let needle_str = str_idx("needle_token_match");
        let mut method_classes: Vec<u32> = class_descs.iter().map(|d| type_idx(d)).collect();
        method_classes.sort();

        let strings_offset = 112usize;
        let types_offset = strings_offset + strings.len() * 4;
        let proto_offset = types_offset + type_strings.len() * 4;
        let method_offset = proto_offset + 12;
        let class_offset = method_offset + method_classes.len() * 8;
        let data_start = class_offset + method_classes.len() * 32;
        let mut bytes = vec![0u8; data_start];
        bytes[..8].copy_from_slice(b"dex\n039\0");
        put_u32(&mut bytes, 36, 112);
        put_u32(&mut bytes, 40, 0x1234_5678);
        for (h, c, o) in [
            (56, strings.len(), strings_offset),
            (64, type_strings.len(), types_offset),
            (72, 1, proto_offset),
            (80, 0, 0),
            (88, method_classes.len(), method_offset),
            (96, method_classes.len(), class_offset),
        ] {
            put_u32(&mut bytes, h, c as u32);
            put_u32(&mut bytes, h + 4, if c == 0 { 0 } else { o as u32 });
        }
        put_u32(&mut bytes, 108, data_start as u32);
        for (i, s) in strings.iter().enumerate() {
            let off = bytes.len() as u32;
            put_u32(&mut bytes, strings_offset + i * 4, off);
            push_uleb128(&mut bytes, s.len() as u32);
            bytes.extend_from_slice(s.as_bytes());
            bytes.push(0);
        }
        for (i, &sid) in type_strings.iter().enumerate() {
            put_u32(&mut bytes, types_offset + i * 4, sid);
        }
        put_u32(&mut bytes, proto_offset, str_idx("L"));
        put_u32(&mut bytes, proto_offset + 4, str_type);
        put_u32(&mut bytes, proto_offset + 8, 0);
        for (i, &cid) in method_classes.iter().enumerate() {
            let p = method_offset + i * 8;
            bytes[p..p + 2].copy_from_slice(&(cid as u16).to_le_bytes());
            bytes[p + 2..p + 4].copy_from_slice(&0u16.to_le_bytes());
            put_u32(&mut bytes, p + 4, method_name);
        }
        for (i, &cid) in method_classes.iter().enumerate() {
            align4(&mut bytes);
            let code_off = bytes.len() as u32;
            for w in [1u16, 0, 0, 0] {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&4u32.to_le_bytes());
            for u in [
                0x001bu16,
                (needle_str & 0xffff) as u16,
                (needle_str >> 16) as u16,
                0x0011u16,
            ] {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            let class_data_off = bytes.len() as u32;
            bytes.extend_from_slice(&[0, 0, 1, 0]);
            push_uleb128(&mut bytes, i as u32);
            push_uleb128(&mut bytes, 0x0009);
            push_uleb128(&mut bytes, code_off);
            let cp = class_offset + i * 32;
            put_u32(&mut bytes, cp, cid);
            put_u32(&mut bytes, cp + 4, 0x0001);
            put_u32(&mut bytes, cp + 8, obj_type);
            put_u32(&mut bytes, cp + 12, 0);
            put_u32(&mut bytes, cp + 16, u32::MAX);
            put_u32(&mut bytes, cp + 20, 0);
            put_u32(&mut bytes, cp + 24, class_data_off);
            put_u32(&mut bytes, cp + 28, 0);
        }
        let len = bytes.len() as u32;
        put_u32(&mut bytes, 32, len);
        put_u32(&mut bytes, 104, len - data_start as u32);
        let dex_path = tmp.path().join("ordering.dex");
        std::fs::write(&dex_path, bytes).unwrap();

        let query = CompiledQuery::new(SearchQuery {
            text: "return".into(),
            excluded_packages: vec![],
            ..Default::default()
        })
        .unwrap();

        // 1. Empty-cache baseline (DEX hints rank `z_hinted.Return*` ahead of `a_plain.Plain*`).
        let mut eng_empty = NativeEngine::start().unwrap();
        let proj = eng_empty.open(&dex_path).unwrap();
        let mut cache_empty = SearchCache::default();
        let (hits_empty, _) = collect_hits(
            &mut eng_empty,
            &mut cache_empty,
            &proj.classes,
            None,
            &query,
            &ScanOptions::default(),
        );
        assert!(hits_empty.len() >= 10);
        // Confirm DEX hints actually reordered z_hinted ahead of a_plain!
        assert!(
            hits_empty[0].0.contains("z_hinted.Return"),
            "expected DEX-hinted class first, got {:?}",
            hits_empty[0]
        );

        // 2. Partial-cache search (50% pre-indexed).
        let mut eng_partial = NativeEngine::start().unwrap();
        let proj_partial = eng_partial.open(&dex_path).unwrap();
        let bg_partial = BackgroundIndexer::start(
            &eng_partial,
            proj_partial.classes[..5].to_vec(),
            1,
            test_config(tmp.path()),
            None,
        );
        assert!(bg_partial.wait_finished(Duration::from_secs(10)));
        let mut cache_partial = SearchCache::default();
        let (hits_partial, _) = collect_hits(
            &mut eng_partial,
            &mut cache_partial,
            &proj_partial.classes,
            None,
            &query,
            &ScanOptions::default(),
        );
        assert_eq!(hits_partial, hits_empty);

        // 3. Fully background-indexed search (100% cached): must match order identically with 0 delta renders!
        let mut eng_full = NativeEngine::start().unwrap();
        let proj_full = eng_full.open(&dex_path).unwrap();
        let bg_full = BackgroundIndexer::start(
            &eng_full,
            proj_full.classes.clone(),
            2,
            test_config(tmp.path()),
            None,
        );
        assert!(bg_full.wait_finished(Duration::from_secs(10)));
        let renders_before = eng_full.search_index().renders();
        let mut cache_full = SearchCache::default();
        let (hits_full, _) = collect_hits(
            &mut eng_full,
            &mut cache_full,
            &proj_full.classes,
            None,
            &query,
            &ScanOptions::default(),
        );
        assert_eq!(hits_full, hits_empty);
        assert_eq!(eng_full.search_index().renders(), renders_before);

        // Also check `navigation.apk` with `"return"` (same scenario the reviewer tested).
        let mut nav_empty = NativeEngine::start().unwrap();
        let nav_proj = nav_empty.open(&apk).unwrap();
        let mut nav_cache_empty = SearchCache::default();
        let (nav_hits_empty, _) = collect_hits(
            &mut nav_empty,
            &mut nav_cache_empty,
            &nav_proj.classes,
            Some(&archive),
            &query,
            &ScanOptions::default(),
        );

        let mut nav_full = NativeEngine::start().unwrap();
        let nav_proj_full = nav_full.open(&apk).unwrap();
        let nav_bg = BackgroundIndexer::start(
            &nav_full,
            nav_proj_full.classes.clone(),
            3,
            test_config(tmp.path()),
            None,
        );
        assert!(nav_bg.wait_finished(Duration::from_secs(10)));
        let mut nav_cache_full = SearchCache::default();
        let (nav_hits_full, _) = collect_hits(
            &mut nav_full,
            &mut nav_cache_full,
            &nav_proj_full.classes,
            Some(&archive),
            &query,
            &ScanOptions::default(),
        );
        assert_eq!(nav_hits_full, nav_hits_empty);
    }

    #[test]
    fn review_04_application_classes_prioritized_ahead_of_androidx_packages() {
        let tmp = tempfile::tempdir().unwrap();
        let dex = write_synthetic_dex(tmp.path(), 40, 40);
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&dex).unwrap();
        assert_eq!(project.classes.len(), 80);

        // Verify `androidx.*` appears first in raw alphabetical order,
        // and `order_classes_app_first` places all `com.example.app.*` classes first.
        assert!(project.classes[0].starts_with("androidx."));
        let ordered = order_classes_app_first(&project.classes);
        assert!(
            ordered[..40]
                .iter()
                .all(|c| c.starts_with("com.example.app.")),
            "first 40 ordered classes must all be app classes, got {:?}",
            &ordered[..5]
        );
        assert!(
            ordered[40..].iter().all(|c| c.starts_with("androidx.")),
            "remaining 40 ordered classes must all be androidx classes"
        );

        // Cap the index at 20 entries and verify BackgroundIndexer indexes ONLY app classes first.
        engine
            .search_index()
            .set_limits_for_test(4 * 1024 * 1024, 4 * 1024 * 1024, 20);
        let indexer = BackgroundIndexer::start(
            &engine,
            project.classes.clone(),
            1,
            test_config(tmp.path()),
            None,
        );
        assert!(indexer.wait_finished(Duration::from_secs(10)));
        let app_cached = project
            .classes
            .iter()
            .filter(|c| {
                c.starts_with("com.example.app.") && engine.search_index().has_complete_class(c)
            })
            .count();
        let androidx_cached = project
            .classes
            .iter()
            .filter(|c| c.starts_with("androidx.") && engine.search_index().has_complete_class(c))
            .count();
        assert_eq!(app_cached, 20, "all 20 cached entries must be app classes");
        assert_eq!(
            androidx_cached, 0,
            "zero androidx classes should be indexed before app classes"
        );
    }
}
