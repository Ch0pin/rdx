//! Private, bounded, disposable project-session source index.
use crate::engine::{CodeDefinition, CodeLink, DecompiledCode, SharedCode};
use crate::native_java::class_display::{ClassNames, Patches};
use crate::search::{CachedValue, SearchDocument, SearchTarget};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    hash::{Hash, Hasher},
    io::{BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
// Floors for small projects. A project-sized index grows them so that every
// class of a large APK can hold a filter and a payload: measured generated Java
// costs about 7 KiB of compressed payload and 1.2 KiB of filter metadata per
// class, so 16 KiB and 2 KiB per class leave room for heavier code.
const DEFAULT_DISK_LIMIT: usize = 1024 * 1024 * 1024;
const DISK_PER_CLASS: usize = 16 * 1024;
// Includes conservative hash-table slack, owned class-name capacity, and a free
// extent per live entry. The separate metadata bound gives a 116,005-class
// project room for adaptive filters even when its source payload quota is full.
// Filter admission remains bounded and fails open when this budget is exhausted.
const DEFAULT_META_LIMIT: usize = 256 * 1024 * 1024;
const META_PER_CLASS: usize = 2 * 1024;
const DEFAULT_ENTRY_LIMIT: usize = 150_000;
const ENTRY_BASE_METADATA: usize = 384;
const DOC_LIMIT: usize = 32 * 1024 * 1024;
// Session-only format: magic, little-endian metadata length, source length.
// Source stays raw UTF-8 instead of being escaped and decoded as JSON.
const RECORD_MAGIC: &[u8; 4] = b"RDX1";
const RECORD_HEADER: usize = 12;
// RDX2 stores display patches and packed navigation links before the JSON.
// Older records and records that exceed the combined budget use RDX1.
const DISPLAY_MAGIC: &[u8; 4] = b"RDX2";
const COMPRESSED_MAGIC: &[u8; 4] = b"RDXZ";
const COMPRESSED_HEADER: usize = 8;
const SNAPSHOT_META_MAGIC: &[u8; 4] = b"RDXM";
const SNAPSHOT_FORMAT_VERSION_JSON: u32 = 1;
const SNAPSHOT_FORMAT_VERSION_BIN: u32 = 2;
const PREVIOUS_DISPLAY_NAMES: u8 = 1 << 6;
const CURRENT_DISPLAY_NAMES: u8 = 1 << 7;
const LEGACY_BOOLEAN_NAME: &str = "boolean _rdx_";
pub const SNAPSHOT_PACK_FILE: &str = "source_index.rdx";
pub const SNAPSHOT_META_FILE: &str = "source_index.meta";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapshotStats {
    pub entries: usize,
    pub payloads: usize,
    pub store_bytes: usize,
}

/// One bounded disk index per parsed project, shared by GUI and MCP workers.
/// Only index I/O holds this mutex; rendering and matching happen outside it.
#[derive(Clone, Default)]
pub struct SharedIndex(Arc<SharedState>);
struct SharedState {
    identity: Mutex<Option<[u8; 32]>>,
    disk: Mutex<DiskIndex>,
    active: Mutex<HashSet<SearchTarget>>,
    wake: std::sync::Condvar,
    renders: AtomicU64,
    source_page_active: Mutex<bool>,
    source_page_wake: std::sync::Condvar,
    interactive_active: AtomicUsize,
    interactive_idle: Mutex<Option<Instant>>,
    interactive_wake: std::sync::Condvar,
    cache_epoch: AtomicU64,
}
impl Default for SharedState {
    fn default() -> Self {
        Self {
            identity: Mutex::new(None),
            disk: Mutex::new(DiskIndex::default()),
            active: Mutex::new(HashSet::new()),
            wake: std::sync::Condvar::new(),
            renders: AtomicU64::new(0),
            source_page_active: Mutex::new(false),
            source_page_wake: std::sync::Condvar::new(),
            interactive_active: AtomicUsize::new(0),
            interactive_idle: Mutex::new(None),
            interactive_wake: std::sync::Condvar::new(),
            cache_epoch: AtomicU64::new(0),
        }
    }
}

/// RAII priority guard held while an interactive operation (GUI class open, navigation,
/// foreground search, Find usages, Save Project pre-decompile, or interactive MCP request)
/// is active against this project. Background indexing yields immediately while any guard is held.
pub struct InteractiveActivityGuard {
    index: SharedIndex,
}
impl Drop for InteractiveActivityGuard {
    fn drop(&mut self) {
        let prev = self
            .index
            .0
            .interactive_active
            .fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            let mut idle = self
                .index
                .0
                .interactive_idle
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *idle = Some(Instant::now());
            self.index.0.interactive_wake.notify_all();
        }
    }
}

/// Outcome of inserting a complete class render into the bounded disk cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheInsertOutcome {
    Inserted,
    AlreadyComplete,
    CapacityExhausted,
    StoreUnavailable,
}
pub(crate) struct RenderClaim {
    index: SharedIndex,
    key: SearchTarget,
}
impl Drop for RenderClaim {
    fn drop(&mut self) {
        self.index.0.active.lock().unwrap().remove(&self.key);
        self.index.0.wake.notify_all();
    }
}
/// One MCP page may render per project at a time; GUI navigation/search remains independent.
pub(crate) struct SourcePagePermit {
    index: SharedIndex,
}
impl Drop for SourcePagePermit {
    fn drop(&mut self) {
        *self.index.0.source_page_active.lock().unwrap() = false;
        self.index.0.source_page_wake.notify_all();
    }
}
impl SharedIndex {
    pub(crate) fn source_page(&self, cancelled: impl Fn() -> bool) -> Option<SourcePagePermit> {
        let mut active = self.0.source_page_active.lock().unwrap();
        loop {
            if cancelled() {
                return None;
            }
            if !*active {
                *active = true;
                return Some(SourcePagePermit {
                    index: self.clone(),
                });
            }
            active = self
                .0
                .source_page_wake
                .wait_timeout(active, std::time::Duration::from_millis(20))
                .unwrap()
                .0;
        }
    }
    pub fn for_project(classes: usize) -> Self {
        Self(Arc::new(SharedState {
            disk: Mutex::new(DiskIndex::for_project(classes)),
            ..Default::default()
        }))
    }
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn identity(&self) -> Result<[u8; 32], String> {
        let mut identity = self.0.identity.lock().unwrap();
        if let Some(identity) = *identity {
            return Ok(identity);
        }
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| format!("Source cursor random identity: {error}"))?;
        *identity = Some(nonce);
        Ok(nonce)
    }
    pub fn renders(&self) -> u64 {
        self.0.renders.load(Ordering::Relaxed)
    }
    pub(crate) fn rendered(&self) {
        self.0.renders.fetch_add(1, Ordering::Relaxed);
    }
    /// Signal that an interactive operation has begun against this project.
    /// Background indexing yields immediately until all guards drop and idle cooldown elapses.
    pub fn begin_interactive(&self) -> InteractiveActivityGuard {
        self.0.interactive_active.fetch_add(1, Ordering::AcqRel);
        self.0.interactive_wake.notify_all();
        InteractiveActivityGuard {
            index: self.clone(),
        }
    }

    /// True if any interactive operation (GUI or MCP) is currently active on this project.
    pub fn interactive_active(&self) -> bool {
        self.0.interactive_active.load(Ordering::Acquire) > 0
    }

    /// Wake any background worker waiting on interactive-idle transitions (e.g. on cancel/toggle).
    pub(crate) fn notify_interactive_waiters(&self) {
        self.0.interactive_wake.notify_all();
    }

    /// Sleep on a condvar (no busy polling) until no interactive operation is active AND
    /// `idle_delay` has elapsed since the last interactive guard dropped, or `should_stop()` is true.
    /// Returns `false` if interrupted by `should_stop()`.
    pub(crate) fn wait_until_idle(
        &self,
        idle_delay: Duration,
        should_stop: impl Fn() -> bool,
    ) -> bool {
        let mut guard = self
            .0
            .interactive_idle
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loop {
            if should_stop() {
                return false;
            }
            if self.interactive_active() {
                guard = self
                    .0
                    .interactive_wake
                    .wait_timeout(guard, Duration::from_millis(200))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
                continue;
            }
            if idle_delay.is_zero() {
                return true;
            }
            let Some(last) = *guard else {
                return true;
            };
            let elapsed = last.elapsed();
            if elapsed >= idle_delay {
                return true;
            }
            let wait = (idle_delay - elapsed).min(Duration::from_millis(200));
            guard = self
                .0
                .interactive_wake
                .wait_timeout(guard, wait)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Non-blocking render claim: returns `None` immediately if another worker is already
    /// rendering `key`, allowing background indexing to avoid blocking on interactive work.
    pub(crate) fn try_claim(&self, key: SearchTarget) -> Option<RenderClaim> {
        let mut active = self.0.active.lock().unwrap();
        if active.insert(key.clone()) {
            Some(RenderClaim {
                index: self.clone(),
                key,
            })
        } else {
            None
        }
    }

    /// O(1) check whether disk, metadata, or entry budgets are already exhausted or store is disabled.
    pub(crate) fn capacity_exhausted(&self) -> bool {
        self.0.disk.lock().unwrap().capacity_exhausted()
    }

    /// Insert a complete prepared class entry and report whether admission succeeded or
    /// hit cache budget / storage limits so background indexing never retries uncacheable work.
    pub(crate) fn try_insert_complete_class(
        &self,
        key: SearchTarget,
        prepared: PreparedEntry,
    ) -> CacheInsertOutcome {
        self.0
            .disk
            .lock()
            .unwrap()
            .try_insert_complete_class(key, prepared)
    }

    pub(crate) fn claim(
        &self,
        key: SearchTarget,
        cancelled: impl Fn() -> bool,
    ) -> Option<RenderClaim> {
        let mut active = self.0.active.lock().unwrap();
        loop {
            if cancelled() {
                return None;
            }
            if active.insert(key.clone()) {
                return Some(RenderClaim {
                    index: self.clone(),
                    key,
                });
            }
            active = self
                .0
                .wake
                .wait_timeout(active, std::time::Duration::from_millis(20))
                .unwrap()
                .0;
        }
    }
    pub fn contains(&self, key: &SearchTarget) -> bool {
        self.0.disk.lock().unwrap().contains(key)
    }
    pub(crate) fn load(&self, key: &SearchTarget) -> Option<CachedValue> {
        self.0.disk.lock().unwrap().load(key)
    }
    /// Only for transient matching. Navigation always reloads the full entry.
    pub(crate) fn load_for_matching(&self, key: &SearchTarget) -> Option<CachedValue> {
        self.0.disk.lock().unwrap().load_inner(key, true)
    }
    pub(crate) fn insert(&self, key: SearchTarget, value: &CachedValue) {
        // Prepare filters/compression outside the index lock.
        if let Some(prepared) = PreparedEntry::prepare(value) {
            self.insert_prepared(key, prepared);
        }
    }
    pub(crate) fn insert_prepared(&self, key: SearchTarget, entry: PreparedEntry) {
        self.0.disk.lock().unwrap().insert_prepared(key, entry);
    }
    pub fn rejects(
        &self,
        key: &SearchTarget,
        text: &str,
        sensitive: bool,
        regex: bool,
        definitions: bool,
    ) -> bool {
        self.0
            .disk
            .lock()
            .unwrap()
            .rejects(key, text, sensitive, regex, definitions)
    }
    pub fn remove(&self, key: &SearchTarget) {
        self.0.disk.lock().unwrap().remove(key);
        self.0.cache_epoch.fetch_add(1, Ordering::AcqRel);
    }
    pub fn stats(&self) -> (usize, usize, usize, usize) {
        self.0.disk.lock().unwrap().stats()
    }
    pub fn clear(&self) {
        self.0.disk.lock().unwrap().clear();
        self.0.cache_epoch.fetch_add(1, Ordering::AcqRel);
        self.notify_interactive_waiters();
    }
    /// Monotonic generation bumped whenever cached entries are cleared or invalidated.
    pub fn cache_epoch(&self) -> u64 {
        self.0.cache_epoch.load(Ordering::Acquire)
    }
    pub fn has_complete_class(&self, class: &str) -> bool {
        self.0
            .disk
            .lock()
            .unwrap()
            .has_complete(&SearchTarget::Class(class.to_owned()))
    }
    pub fn filter_missing_complete_classes(&self, classes: &[String]) -> Vec<String> {
        let disk = self.0.disk.lock().unwrap();
        classes
            .iter()
            .filter(|class| !disk.has_complete(&SearchTarget::Class((*class).clone())))
            .cloned()
            .collect()
    }
    pub(crate) fn insert_prepared_batch(&self, batch: Vec<(SearchTarget, PreparedEntry)>) {
        if batch.is_empty() {
            return;
        }
        self.0.disk.lock().unwrap().insert_prepared_batch(batch);
    }
    pub fn load_class_code(&self, class: &str) -> Option<DecompiledCode> {
        let key = SearchTarget::Class(class.to_owned());
        let cached = self.load(&key)??;
        let (doc, defs, note, _) = cached;
        if !doc.metadata_complete || note.is_some() {
            return None;
        }
        let source_hash = doc.source_hash.clone()?;
        Some(DecompiledCode {
            source: doc.source.clone(),
            source_hash,
            links: doc.links.clone(),
            definitions: (*defs).clone(),
        })
    }
    pub fn cache_class_code(&self, class: &str, code: &SharedCode) {
        if self.has_complete_class(class) {
            return;
        }
        if let Some(prepared) = PreparedEntry::prepare_complete_class(
            class,
            &code.source,
            &code.source_hash,
            &code.links,
            &code.definitions,
            || false,
        ) {
            self.0
                .disk
                .lock()
                .unwrap()
                .insert_or_upgrade_complete(SearchTarget::Class(class.to_owned()), prepared);
        }
    }
    pub fn save_snapshot(&self, dir: &Path) -> Result<SnapshotStats> {
        self.0.disk.lock().unwrap().save_snapshot(dir)
    }
    pub fn load_snapshot(&self, dir: &Path) -> Result<SnapshotStats> {
        self.0.disk.lock().unwrap().load_snapshot(dir)
    }
    #[cfg(test)]
    pub(crate) fn truncate_payload_for_test(&self) {
        self.0.disk.lock().unwrap().truncate_payload_for_test();
    }
    #[cfg(test)]
    pub(crate) fn set_session_for_test(&self, session: Arc<crate::session_cache::SessionManager>) {
        self.0.disk.lock().unwrap().set_session(session);
    }
    #[cfg(test)]
    pub(crate) fn backing_directory_for_test(&self) -> Option<PathBuf> {
        self.0
            .disk
            .lock()
            .unwrap()
            .backing_directory()
            .map(Path::to_path_buf)
    }
    #[cfg(test)]
    pub fn set_limits_for_test(&self, disk_limit: usize, meta_limit: usize, entry_limit: usize) {
        let mut disk = self.0.disk.lock().unwrap();
        disk.disk_limit = disk_limit;
        disk.meta_limit = meta_limit;
        disk.entry_limit = entry_limit;
    }
}
#[derive(Default)]
struct OwnedDirectories {
    paths: HashSet<PathBuf>,
    shutting_down: bool,
}
fn registry() -> Arc<Mutex<OwnedDirectories>> {
    static REGISTRY: OnceLock<Arc<Mutex<OwnedDirectories>>> = OnceLock::new();
    REGISTRY
        .get_or_init(|| Arc::new(Mutex::new(OwnedDirectories::default())))
        .clone()
}
/// Install at process entry so normal GUI exit cleans indexes still owned by workers.
/// Forced termination/crashes can leave private temporary files for OS cleanup.
pub struct SessionCleanup {
    registry: Arc<Mutex<OwnedDirectories>>,
}
impl Default for SessionCleanup {
    fn default() -> Self {
        Self::new()
    }
}
impl SessionCleanup {
    pub fn new() -> Self {
        Self {
            registry: registry(),
        }
    }
}
impl Drop for SessionCleanup {
    fn drop(&mut self) {
        shutdown_registry(&self.registry);
    }
}

pub(crate) fn shutdown_owned_directories() {
    shutdown_registry(&registry());
}

fn shutdown_registry(registry: &Arc<Mutex<OwnedDirectories>>) {
    let paths = {
        let mut owned = registry.lock().unwrap_or_else(|error| error.into_inner());
        owned.shutting_down = true;
        owned.paths.drain().collect::<Vec<_>>()
    };
    for path in paths {
        let _ = fs::remove_dir_all(path);
    }
}

// Deduplicate at most 64K folded trigrams; temporary storage stays bounded.
// Documents exceeding that diversity keep their cached source and fail open.
const FILTER_MAX_TRIGRAMS: usize = 64 * 1024;
const FILTER_MAX_BYTES: usize = 128 * 1024;
#[derive(Clone, Serialize, Deserialize)]
struct Filter {
    bits: Vec<u64>,
    ascii_fold_exception: bool,
    // Older saved projects indexed only displayed text and definitions.
    #[serde(default)]
    display_names: bool,
}
fn ascii_fold_exception(text: &str) -> bool {
    if text.is_ascii() {
        return false;
    }
    // Ask the search regex engine itself which non-ASCII scalars can match an
    // ASCII letter under its Unicode simple-case-folding rules.
    static ASCII_LETTER: OnceLock<regex::Regex> = OnceLock::new();
    let matcher = ASCII_LETTER.get_or_init(|| regex::Regex::new("(?i:[a-z])").unwrap());
    text.chars().filter(|ch| !ch.is_ascii()).any(|ch| {
        let mut buffer = [0; 4];
        matcher.is_match(ch.encode_utf8(&mut buffer))
    })
}
impl Filter {
    fn document(
        source: &str,
        definitions: &[CodeDefinition],
        links: &[CodeLink],
    ) -> (Self, Option<Arc<[u8]>>) {
        let numeric_aliases: Vec<_> = links
            .iter()
            .filter_map(crate::resource_search::link_id)
            .flat_map(|id| [id.to_string(), format!("0x{id:08x}"), format!("0x{id:x}")])
            .collect();
        // Include trigrams crossing shortened identifiers, e.g. "class 0001".
        // Raw Java remains searchable by source tools sharing this filter.
        let mut patches = Patches::default();
        let projected = ClassNames::project_recording(source, links, Some(&mut patches));
        let filter = Self::new(
            std::iter::once(source)
                .chain(projected.iter().map(|(shown, _)| shown.as_str()))
                .chain(definitions.iter().map(|d| d.name.as_str()))
                .chain(links.iter().filter_map(crate::search::linked_class))
                .chain(numeric_aliases.iter().map(String::as_str)),
        );
        (filter, patches.finish().map(Arc::from))
    }

    fn new(texts: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let mut unique = HashSet::new();
        let mut exception = false;
        for text in texts {
            let text = text.as_ref();
            exception |= ascii_fold_exception(text);
            for bytes in text.as_bytes().windows(3) {
                unique.insert(packed_trigram(bytes));
                if unique.len() > FILTER_MAX_TRIGRAMS {
                    return Self {
                        bits: Vec::new(),
                        ascii_fold_exception: exception,
                        display_names: true,
                    };
                }
            }
        }
        let bit_count = (unique.len() * 10).clamp(256, FILTER_MAX_BYTES * 8);
        let mut value = Self {
            bits: vec![0; bit_count.div_ceil(64)],
            ascii_fold_exception: exception,
            display_names: true,
        };
        let bit_count = value.bits.len() * 64;
        for packed in unique {
            for hash in packed_hashes(packed, bit_count) {
                value.bits[hash / 64] |= 1 << (hash % 64);
            }
        }
        value
    }
    fn bytes(&self) -> usize {
        self.bits.capacity() * std::mem::size_of::<u64>()
    }
    fn may_match(&self, literal: &str, sensitive: bool, regex: bool) -> bool {
        if self.bits.is_empty()
            || regex
            || !literal.is_ascii()
            || literal.len() < 3
            || (!sensitive && self.ascii_fold_exception)
        {
            return true;
        }
        literal.as_bytes().windows(3).all(|bytes| {
            hashes(bytes, self.bits.len() * 64)
                .into_iter()
                .all(|h| self.bits[h / 64] & (1 << (h % 64)) != 0)
        })
    }
}
fn packed_trigram(bytes: &[u8]) -> u32 {
    u32::from(bytes[0].to_ascii_lowercase())
        | (u32::from(bytes[1].to_ascii_lowercase()) << 8)
        | (u32::from(bytes[2].to_ascii_lowercase()) << 16)
}
fn hashes(bytes: &[u8], bit_count: usize) -> [usize; 3] {
    packed_hashes(packed_trigram(bytes), bit_count)
}
fn packed_hashes(packed: u32, bit_count: usize) -> [usize; 3] {
    fn mix(mut value: u32) -> usize {
        value ^= value >> 16;
        value = value.wrapping_mul(0x7feb352d);
        value ^= value >> 15;
        value = value.wrapping_mul(0x846ca68b);
        (value ^ (value >> 16)) as usize
    }
    [
        mix(packed),
        mix(packed ^ 0x9e3779b9),
        mix(packed ^ 0x85ebca6b),
    ]
    .map(|hash| hash % bit_count)
}
struct Entry {
    offset: u64,
    bytes: usize,
    metadata: usize,
    digest: u64,
    filter: Filter,
    complete: bool,
    partial: bool,
}
pub struct DiskIndex {
    registry: Arc<Mutex<OwnedDirectories>>,
    session: Option<Arc<crate::session_cache::SessionManager>>,
    directory: Option<PathBuf>,
    store: Option<fs::File>,
    store_len: usize,
    free: BTreeMap<u64, usize>,
    entries: HashMap<SearchTarget, Entry>,
    bytes: usize,
    metadata: usize,
    disabled: bool,
    disk_limit: usize,
    meta_limit: usize,
    entry_limit: usize,
}
impl Default for DiskIndex {
    fn default() -> Self {
        Self {
            registry: registry(),
            session: None,
            directory: None,
            store: None,
            store_len: 0,
            free: BTreeMap::new(),
            entries: HashMap::new(),
            bytes: 0,
            metadata: 0,
            disabled: false,
            disk_limit: DEFAULT_DISK_LIMIT,
            meta_limit: DEFAULT_META_LIMIT,
            entry_limit: DEFAULT_ENTRY_LIMIT,
        }
    }
}
impl DiskIndex {
    /// An index whose quotas cover every class of the project, so a complete
    /// scan leaves no class to re-render on the next search. Quotas never
    /// shrink below the defaults.
    pub fn for_project(classes: usize) -> Self {
        let mut index = Self::default();
        index.disk_limit = DEFAULT_DISK_LIMIT.max(classes.saturating_mul(DISK_PER_CLASS));
        index.meta_limit = DEFAULT_META_LIMIT.max(classes.saturating_mul(META_PER_CLASS));
        // Headroom for resource documents and class-name capacity rounding.
        index.entry_limit = DEFAULT_ENTRY_LIMIT.max(classes.saturating_add(classes / 8));
        index
    }

    /// Bind this index to an explicit session manager (used by isolated tests).
    #[cfg(test)]
    pub(crate) fn set_session(&mut self, session: Arc<crate::session_cache::SessionManager>) {
        self.session = Some(session);
    }

    /// Current private backing directory, if initialized.
    #[cfg(test)]
    pub(crate) fn backing_directory(&self) -> Option<&Path> {
        self.directory.as_deref()
    }
}
#[derive(Serialize, Deserialize)]
struct SnapshotMeta {
    format_version: u32,
    store_len: usize,
    free: Vec<(u64, usize)>,
    entries: Vec<SnapshotEntry>,
}
#[derive(Serialize, Deserialize)]
struct SnapshotEntry {
    key: SearchTarget,
    offset: u64,
    bytes: usize,
    digest: u64,
    filter: Filter,
    complete: bool,
    partial: bool,
}

fn decode_binary_snapshot_meta(data: &[u8]) -> Result<SnapshotMeta> {
    let mut pos = 0usize;
    let read_exact = |pos: &mut usize, n: usize| -> Result<&[u8]> {
        let end = pos
            .checked_add(n)
            .context("Truncated binary snapshot metadata")?;
        ensure!(end <= data.len(), "Truncated binary snapshot metadata");
        let slice = &data[*pos..end];
        *pos = end;
        Ok(slice)
    };
    let read_u8 = |pos: &mut usize| -> Result<u8> { Ok(read_exact(pos, 1)?[0]) };
    let read_u32 = |pos: &mut usize| -> Result<u32> {
        Ok(u32::from_le_bytes(read_exact(pos, 4)?.try_into().unwrap()))
    };
    let read_u64 = |pos: &mut usize| -> Result<u64> {
        Ok(u64::from_le_bytes(read_exact(pos, 8)?.try_into().unwrap()))
    };

    let store_len = usize::try_from(read_u64(&mut pos)?).context("Snapshot store_len overflow")?;
    let free_count = read_u32(&mut pos)? as usize;
    let entry_count = read_u32(&mut pos)? as usize;
    ensure!(
        free_count <= 2_000_000 && entry_count <= 2_000_000,
        "Snapshot metadata counts exceed bounds"
    );

    let mut free = Vec::with_capacity(free_count);
    for _ in 0..free_count {
        let offset = read_u64(&mut pos)?;
        let len = usize::try_from(read_u64(&mut pos)?).context("Snapshot free len overflow")?;
        free.push((offset, len));
    }

    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let kind = read_u8(&mut pos)?;
        let key = match kind {
            0 => {
                let name_len = read_u32(&mut pos)? as usize;
                let bytes = read_exact(&mut pos, name_len)?;
                let name = std::str::from_utf8(bytes)
                    .context("Invalid UTF-8 class name in snapshot metadata")?
                    .to_owned();
                SearchTarget::Class(name)
            }
            1 => {
                let index =
                    usize::try_from(read_u64(&mut pos)?).context("Resource index overflow")?;
                SearchTarget::Resource(index)
            }
            _ => anyhow::bail!("Unknown target kind {kind} in snapshot metadata"),
        };
        let offset = read_u64(&mut pos)?;
        let bytes = read_u32(&mut pos)? as usize;
        let digest = read_u64(&mut pos)?;
        let flags = read_u8(&mut pos)?;
        let complete = (flags & 1) != 0;
        let partial = (flags & 2) != 0;
        let ascii_fold_exception = (flags & 4) != 0;
        let filter_words = read_u32(&mut pos)? as usize;
        ensure!(
            filter_words <= FILTER_MAX_BYTES / 8 + 16,
            "Snapshot filter size exceeds limit"
        );
        let raw_bits = read_exact(&mut pos, filter_words * 8)?;
        let mut bits = Vec::with_capacity(filter_words);
        for &chunk in raw_bits.as_chunks::<8>().0 {
            bits.push(u64::from_le_bytes(chunk));
        }
        let mut filter = Filter {
            bits,
            ascii_fold_exception,
            display_names: flags & CURRENT_DISPLAY_NAMES != 0,
        };
        // Previous snapshots differ only for boolean locals named after an
        // encoded method. Preserve unaffected filters without loading sources.
        if !filter.display_names
            && flags & PREVIOUS_DISPLAY_NAMES != 0
            && !filter.may_match(LEGACY_BOOLEAN_NAME, true, false)
        {
            filter.display_names = true;
        }
        entries.push(SnapshotEntry {
            key,
            offset,
            bytes,
            digest,
            filter,
            complete,
            partial,
        });
    }

    Ok(SnapshotMeta {
        format_version: SNAPSHOT_FORMAT_VERSION_BIN,
        store_len,
        free,
        entries,
    })
}
#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    #[serde(skip)]
    display: Option<Arc<[u8]>>,
    name: String,
    syntax: String,
    source_hash: Option<String>,
    metadata_complete: bool,
    links: Vec<(usize, usize, String)>,
    definitions: Vec<(usize, usize, String, String)>,
    note: Option<String>,
}
// Each packed link stores its original character start, end and UTF-8
// byte length. Tag declaration labels so ordinary matching can skip the
// remaining strings without allocating or parsing every navigation link.
const DECLARATION: u32 = 1 << 31;
fn encode_record(mut stored: Stored, source: &str) -> Option<Vec<u8>> {
    if source.len() > DOC_LIMIT {
        return None;
    }
    let mut bytes = vec![0; RECORD_HEADER];
    let mut magic = RECORD_MAGIC;
    if stored.display.is_some() || !stored.links.is_empty() {
        let plan = stored.display.as_deref().unwrap_or_default();
        let links = std::mem::take(&mut stored.links);
        let starts: HashSet<_> = stored.definitions.iter().map(|d| d.0).collect();
        bytes.extend_from_slice(&(plan.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(links.len() as u32).to_le_bytes());
        bytes.extend_from_slice(plan);
        let mut complete = true;
        for (start, end, label) in &links {
            if bytes.len() + 12 + label.len() > DOC_LIMIT {
                complete = false;
                break;
            }
            let len = label.len() as u32
                | if starts.contains(start) {
                    DECLARATION
                } else {
                    0
                };
            bytes.extend_from_slice(&u32::try_from(*start).ok()?.to_le_bytes());
            bytes.extend_from_slice(&u32::try_from(*end).ok()?.to_le_bytes());
            bytes.extend_from_slice(&len.to_le_bytes());
            bytes.extend_from_slice(label.as_bytes());
        }
        serde_json::to_writer(&mut bytes, &stored).ok()?;
        if complete && bytes.len().checked_add(source.len())? <= DOC_LIMIT {
            magic = DISPLAY_MAGIC;
        } else {
            // The optional display stream must never displace a usable record.
            stored.links = links;
            bytes.truncate(RECORD_HEADER);
        }
    }
    if magic == RECORD_MAGIC {
        serde_json::to_writer(&mut bytes, &stored).ok()?;
    }
    if bytes.len().checked_add(source.len())? > DOC_LIMIT {
        return None;
    }
    let metadata_len = bytes.len() - RECORD_HEADER;
    bytes[..4].copy_from_slice(magic);
    bytes[4..8].copy_from_slice(&u32::try_from(metadata_len).ok()?.to_le_bytes());
    bytes[8..12].copy_from_slice(&u32::try_from(source.len()).ok()?.to_le_bytes());
    bytes.extend_from_slice(source.as_bytes());
    Some(bytes)
}
// Keep the raw record as the compatibility format and compress only when the
// complete container shrinks. Level 1 bounds first-scan CPU overhead.
fn encode_storage_record(stored: Stored, source: &str) -> Option<Vec<u8>> {
    let raw = encode_record(stored, source)?;
    if raw.len() < 1024 {
        return Some(raw);
    }
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    if encoder.write_all(&raw).is_err() {
        return Some(raw);
    }
    let Ok(body) = encoder.finish() else {
        return Some(raw);
    };
    if body.len().checked_add(COMPRESSED_HEADER)? >= raw.len() {
        return Some(raw);
    }
    let mut compressed = Vec::with_capacity(COMPRESSED_HEADER + body.len());
    compressed.extend_from_slice(COMPRESSED_MAGIC);
    compressed.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    compressed.extend_from_slice(&body);
    Some(compressed)
}
#[cfg(test)]
fn decode_record(bytes: Vec<u8>) -> Option<(Stored, String)> {
    decode_for_use(bytes, false)
}
fn decode_for_use(mut bytes: Vec<u8>, matching: bool) -> Option<(Stored, String)> {
    if bytes.len() > DOC_LIMIT {
        return None;
    }
    if bytes.starts_with(COMPRESSED_MAGIC) {
        let raw_len = u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?) as usize;
        if !(RECORD_HEADER..=DOC_LIMIT).contains(&raw_len) {
            return None;
        }
        let body = bytes.get(COMPRESSED_HEADER..)?;
        let mut raw = vec![0; raw_len];
        let mut decoder = flate2::Decompress::new(false);
        let status = decoder
            .decompress(body, &mut raw, flate2::FlushDecompress::Finish)
            .ok()?;
        if status != flate2::Status::StreamEnd
            || decoder.total_in() != body.len() as u64
            || decoder.total_out() != raw_len as u64
        {
            return None;
        }
        bytes = raw;
    }
    if bytes.len() < RECORD_HEADER || bytes.len() > DOC_LIMIT {
        return None;
    }
    let has_display = &bytes[..4] == DISPLAY_MAGIC;
    if !has_display && &bytes[..4] != RECORD_MAGIC {
        return None;
    }
    let metadata_len = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
    let source_len = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let source_start = RECORD_HEADER.checked_add(metadata_len)?;
    if source_start.checked_add(source_len)? != bytes.len() {
        return None;
    }
    let metadata = bytes.get(RECORD_HEADER..source_start)?;
    let stored: Stored = if has_display {
        let (header, rest) = metadata.split_at_checked(8)?;
        let size = u32::from_le_bytes(header[..4].try_into().ok()?) as usize;
        let count = u32::from_le_bytes(header[4..].try_into().ok()?) as usize;
        let (plan, mut data) = rest.split_at_checked(size)?;
        if count > data.len() / 12 {
            return None;
        }
        let mut links = Vec::new();
        // When an old/oversized entry has no patches it may need all links
        // to reconstruct display names. Never cache the transient subset.
        let skip = matching
            && (!plan.is_empty()
                || !std::str::from_utf8(&bytes[source_start..])
                    .ok()?
                    .contains("_rdx_"));
        for _ in 0..count {
            let (span, next) = data.split_at_checked(12)?;
            let len = u32::from_le_bytes(span[8..].try_into().ok()?);
            let (label, next) = next.split_at_checked((len & !DECLARATION) as usize)?;
            data = next;
            if skip && len & DECLARATION == 0 {
                continue;
            }
            let start = u32::from_le_bytes(span[..4].try_into().ok()?) as usize;
            let end = u32::from_le_bytes(span[4..8].try_into().ok()?) as usize;
            links.push((start, end, std::str::from_utf8(label).ok()?.to_owned()));
        }
        let mut stored: Stored = serde_json::from_slice(data).ok()?;
        stored.links = links;
        if !plan.is_empty() {
            stored.display = Some(Arc::from(plan));
        }
        stored
    } else {
        serde_json::from_slice(metadata).ok()?
    };
    // Reuse the record allocation for the returned source rather than allocating
    // another full source buffer during JSON deserialization.
    bytes.drain(..source_start);
    let source = String::from_utf8(bytes).ok()?;
    Some((stored, source))
}
/// CPU-only preparation owned by a render worker until coordinator admission.
/// Cancellation drops the whole result, including negative filter evidence.
pub(crate) struct PreparedEntry {
    filter: Filter,
    bytes: Option<Vec<u8>>,
    digest: u64,
    complete: bool,
    partial: bool,
}
impl PreparedEntry {
    pub(crate) fn prepare(value: &CachedValue) -> Option<Self> {
        Self::prepare_cancellable(value, || false)
    }

    pub(crate) fn prepare_complete_class(
        name: &str,
        source: &str,
        source_hash: &str,
        links: &[CodeLink],
        definitions: &[CodeDefinition],
        cancelled: impl Fn() -> bool,
    ) -> Option<Self> {
        if cancelled() {
            return None;
        }
        let (filter, display) = Filter::document(source, definitions, links);
        if cancelled() {
            return None;
        }
        let stored = Stored {
            display,
            name: name.to_owned(),
            syntax: "java".into(),
            source_hash: Some(source_hash.to_owned()),
            metadata_complete: true,
            links: links
                .iter()
                .map(|l| (l.start, l.end, l.label.clone()))
                .collect(),
            definitions: definitions
                .iter()
                .map(|d| (d.start, d.end, d.kind.clone(), d.name.clone()))
                .collect(),
            note: None,
        };
        if cancelled() {
            return None;
        }
        let bytes = encode_storage_record(stored, source);
        if cancelled() {
            return None;
        }
        let digest = bytes.as_deref().map(digest).unwrap_or(0);
        if cancelled() {
            return None;
        }
        Some(Self {
            filter,
            bytes,
            digest,
            complete: true,
            partial: false,
        })
    }

    pub(crate) fn prepare_cancellable(
        value: &CachedValue,
        cancelled: impl Fn() -> bool,
    ) -> Option<Self> {
        let (doc, defs, note, cache) = value.as_ref()?;
        if cancelled() {
            return None;
        }
        let (filter, display) = Filter::document(&doc.source, defs, &doc.links);
        if let Some(plan) = &display {
            let _ = cache.set(plan.clone());
        }
        if cancelled() {
            return None;
        }
        let stored = Stored {
            display,
            name: doc.name.clone(),
            syntax: doc.syntax.clone(),
            source_hash: doc.source_hash.clone(),
            metadata_complete: doc.metadata_complete,
            links: doc
                .links
                .iter()
                .map(|l| (l.start, l.end, l.label.clone()))
                .collect(),
            definitions: defs
                .iter()
                .map(|d| (d.start, d.end, d.kind.clone(), d.name.clone()))
                .collect(),
            note: note.clone(),
        };
        if cancelled() {
            return None;
        }
        let bytes = encode_storage_record(stored, &doc.source);
        if cancelled() {
            return None;
        }
        let digest = bytes.as_deref().map(digest).unwrap_or(0);
        if cancelled() {
            return None;
        }
        Some(Self {
            filter,
            bytes,
            digest,
            complete: doc.metadata_complete,
            partial: note.is_some(),
        })
    }

    /// Owned allocations retained in a queued worker result.
    pub(super) fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.filter.bytes())
            .saturating_add(self.bytes.as_ref().map_or(0, Vec::capacity))
    }
}

impl DiskIndex {
    #[cfg(test)]
    pub(super) fn truncate_payload_for_test(&mut self) {
        self.store
            .as_mut()
            .expect("fixture has payload storage")
            .set_len(0)
            .unwrap();
    }
    /// Membership only: avoids allocating or reading cached source during prefetch.
    pub fn contains(&self, key: &SearchTarget) -> bool {
        self.entries.get(key).is_some_and(|entry| entry.bytes != 0)
    }

    pub fn has_complete(&self, key: &SearchTarget) -> bool {
        self.entries
            .get(key)
            .is_some_and(|entry| entry.bytes != 0 && entry.complete && !entry.partial)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.free.clear();
        self.bytes = 0;
        self.metadata = 0;
        self.store_len = 0;
        if let Some(store) = &mut self.store {
            let _ = store.set_len(0);
        }
    }

    pub(super) fn capacity_exhausted(&self) -> bool {
        self.disabled
            || self.entries.len() >= self.entry_limit
            || self.metadata >= self.meta_limit
            || self.bytes >= self.disk_limit
            || self.store_len >= self.disk_limit
    }

    pub(super) fn try_insert_complete_class(
        &mut self,
        key: SearchTarget,
        prepared: PreparedEntry,
    ) -> CacheInsertOutcome {
        if let Some(existing) = self.entries.get(&key)
            && existing.bytes != 0
            && existing.complete
            && !existing.partial
        {
            return CacheInsertOutcome::AlreadyComplete;
        }
        if self.disabled {
            return CacheInsertOutcome::StoreUnavailable;
        }
        if self.entries.len() >= self.entry_limit
            || self.metadata >= self.meta_limit
            || self.bytes >= self.disk_limit
            || self.store_len >= self.disk_limit
        {
            return CacheInsertOutcome::CapacityExhausted;
        }
        let had_payload = prepared.bytes.is_some();
        let payload_len = prepared.bytes.as_ref().map_or(0, Vec::len);
        self.insert_or_upgrade_complete(key.clone(), prepared);
        if self.disabled {
            return CacheInsertOutcome::StoreUnavailable;
        }
        match self.entries.get(&key) {
            Some(entry) if entry.bytes != 0 && entry.complete => CacheInsertOutcome::Inserted,
            Some(_) if !had_payload || payload_len > DOC_LIMIT => CacheInsertOutcome::Inserted,
            Some(_) => {
                if self.bytes + payload_len > self.disk_limit
                    || self.store_len + payload_len > self.disk_limit
                {
                    CacheInsertOutcome::CapacityExhausted
                } else {
                    CacheInsertOutcome::StoreUnavailable
                }
            }
            None => CacheInsertOutcome::CapacityExhausted,
        }
    }

    pub(super) fn insert_or_upgrade_complete(
        &mut self,
        key: SearchTarget,
        prepared: PreparedEntry,
    ) {
        if let Some(existing) = self.entries.get(&key) {
            if existing.bytes != 0 && existing.complete && !existing.partial {
                return;
            }
            self.remove(&key);
        }
        self.insert_prepared(key, prepared);
    }

    /// Batch-insert prepared entries with a single coalesced append write to minimize
    /// mutex contention and OS syscalls during bulk pre-decompilation.
    pub(super) fn insert_prepared_batch(&mut self, batch: Vec<(SearchTarget, PreparedEntry)>) {
        // Fast path when no free-list holes exist: coalesce all payloads into one write.
        if !self.free.is_empty() {
            for (key, prepared) in batch {
                self.insert_or_upgrade_complete(key, prepared);
            }
            return;
        }
        let mut append_buf: Vec<u8> = Vec::new();
        let mut pending_updates: Vec<(SearchTarget, u64, usize, u64)> = Vec::new();
        let mut virtual_store_len = self.store_len;
        let mut virtual_bytes = self.bytes;

        let mut iter = batch.into_iter();
        while let Some((key, prepared)) = iter.next() {
            if let Some(existing) = self.entries.get(&key) {
                if existing.bytes != 0 && existing.complete && !existing.partial {
                    continue;
                }
                if !append_buf.is_empty() {
                    let start = pending_updates[0].1 as usize;
                    self.flush_batch_append(start, &mut append_buf, &mut pending_updates);
                }
                self.insert_or_upgrade_complete(key, prepared);
                virtual_store_len = self.store_len;
                virtual_bytes = self.bytes;
                if !self.free.is_empty() {
                    for (rest_key, rest_prepared) in iter {
                        self.insert_or_upgrade_complete(rest_key, rest_prepared);
                    }
                    return;
                }
                continue;
            }
            if self.entries.len() >= self.entry_limit || self.metadata >= self.meta_limit {
                continue;
            }
            let PreparedEntry {
                mut filter,
                bytes,
                digest,
                complete,
                partial,
            } = prepared;
            let base_metadata = ENTRY_BASE_METADATA
                + match &key {
                    SearchTarget::Class(name) => name.capacity(),
                    _ => 0,
                };
            if self.metadata + base_metadata + filter.bytes() > self.meta_limit {
                filter.bits = Vec::new();
            }
            let metadata = base_metadata + filter.bytes();
            if self.metadata + metadata > self.meta_limit {
                continue;
            }
            self.metadata += metadata;
            self.entries.insert(
                key.clone(),
                Entry {
                    offset: 0,
                    bytes: 0,
                    metadata,
                    digest: 0,
                    filter,
                    complete,
                    partial,
                },
            );
            let Some(bytes) = bytes else {
                continue;
            };
            if bytes.len() > DOC_LIMIT
                || virtual_bytes + bytes.len() > self.disk_limit
                || virtual_store_len + bytes.len() > self.disk_limit
            {
                continue;
            }
            let offset = virtual_store_len as u64;
            virtual_store_len += bytes.len();
            virtual_bytes += bytes.len();
            append_buf.extend_from_slice(&bytes);
            pending_updates.push((key, offset, bytes.len(), digest));
        }

        if !append_buf.is_empty() {
            self.flush_batch_append(
                pending_updates[0].1 as usize,
                &mut append_buf,
                &mut pending_updates,
            );
        }
    }

    fn flush_batch_append(
        &mut self,
        start_offset: usize,
        append_buf: &mut Vec<u8>,
        pending_updates: &mut Vec<(SearchTarget, u64, usize, u64)>,
    ) {
        if append_buf.is_empty() {
            pending_updates.clear();
            return;
        }
        let written = if let Some(store) = self.store() {
            store
                .seek(SeekFrom::Start(start_offset as u64))
                .and_then(|_| store.write_all(append_buf))
                .is_ok()
        } else {
            false
        };
        if written {
            self.store_len = start_offset + append_buf.len();
            for (key, offset, len, digest) in pending_updates.drain(..) {
                if let Some(entry) = self.entries.get_mut(&key) {
                    entry.offset = offset;
                    entry.bytes = len;
                    entry.digest = digest;
                    self.bytes += len;
                }
            }
        } else {
            pending_updates.clear();
        }
        append_buf.clear();
    }

    pub fn save_snapshot(&mut self, dir: &Path) -> Result<SnapshotStats> {
        fs::create_dir_all(dir)
            .with_context(|| format!("Cannot create snapshot directory {}", dir.display()))?;
        let pack_tmp = dir.join(format!("{SNAPSHOT_PACK_FILE}.tmp"));
        let pack_final = dir.join(SNAPSHOT_PACK_FILE);
        if self.store_len > 0 {
            if let Some(store) = self.store.as_mut() {
                store.flush().context("Cannot flush search index store")?;
            }
            let src_pack = self
                .directory
                .as_ref()
                .map(|d| d.join("sources.pack"))
                .context("Search index has payloads without a backing store")?;
            fs::copy(&src_pack, &pack_tmp)
                .with_context(|| format!("Cannot copy source store to {}", pack_tmp.display()))?;
            let copied = fs::OpenOptions::new()
                .write(true)
                .open(&pack_tmp)
                .with_context(|| format!("Cannot open {}", pack_tmp.display()))?;
            copied
                .set_len(self.store_len as u64)
                .context("Cannot trim copied source store")?;
        } else {
            fs::write(&pack_tmp, [])
                .with_context(|| format!("Cannot write empty {}", pack_tmp.display()))?;
        }

        // Write compact binary metadata (v2): avoids JSON-formatting millions of bloom-filter u64s
        // and avoids running deflate over incompressible pseudorandom filter bitmaps.
        let meta_tmp = dir.join(format!("{SNAPSHOT_META_FILE}.tmp"));
        let meta_final = dir.join(SNAPSHOT_META_FILE);
        {
            let file = fs::File::create(&meta_tmp)
                .with_context(|| format!("Cannot create {}", meta_tmp.display()))?;
            let mut out = BufWriter::with_capacity(256 * 1024, file);
            out.write_all(SNAPSHOT_META_MAGIC)?;
            out.write_all(&SNAPSHOT_FORMAT_VERSION_BIN.to_le_bytes())?;
            out.write_all(&(self.store_len as u64).to_le_bytes())?;
            out.write_all(&u32::try_from(self.free.len())?.to_le_bytes())?;
            out.write_all(&u32::try_from(self.entries.len())?.to_le_bytes())?;
            for (&offset, &len) in &self.free {
                out.write_all(&offset.to_le_bytes())?;
                out.write_all(&(len as u64).to_le_bytes())?;
            }
            for (key, entry) in &self.entries {
                match key {
                    SearchTarget::Class(name) => {
                        out.write_all(&[0u8])?;
                        out.write_all(&u32::try_from(name.len())?.to_le_bytes())?;
                        out.write_all(name.as_bytes())?;
                    }
                    SearchTarget::Resource(index) => {
                        out.write_all(&[1u8])?;
                        out.write_all(&(*index as u64).to_le_bytes())?;
                    }
                }
                out.write_all(&entry.offset.to_le_bytes())?;
                out.write_all(&u32::try_from(entry.bytes)?.to_le_bytes())?;
                out.write_all(&entry.digest.to_le_bytes())?;
                let flags = u8::from(entry.complete)
                    | (u8::from(entry.partial) << 1)
                    | (u8::from(entry.filter.ascii_fold_exception) << 2)
                    | if entry.filter.display_names {
                        CURRENT_DISPLAY_NAMES
                    } else {
                        0
                    };
                out.write_all(&[flags])?;
                out.write_all(&u32::try_from(entry.filter.bits.len())?.to_le_bytes())?;
                for &word in &entry.filter.bits {
                    out.write_all(&word.to_le_bytes())?;
                }
            }
            out.flush()?;
        }

        fs::rename(&pack_tmp, &pack_final)
            .with_context(|| format!("Cannot finalize {}", pack_final.display()))?;
        fs::rename(&meta_tmp, &meta_final)
            .with_context(|| format!("Cannot finalize {}", meta_final.display()))?;
        Ok(SnapshotStats {
            entries: self.entries.len(),
            payloads: self.entries.values().filter(|e| e.bytes != 0).count(),
            store_bytes: self.store_len,
        })
    }

    pub fn load_snapshot(&mut self, dir: &Path) -> Result<SnapshotStats> {
        let meta_path = dir.join(SNAPSHOT_META_FILE);
        let pack_path = dir.join(SNAPSHOT_PACK_FILE);
        let raw_meta =
            fs::read(&meta_path).with_context(|| format!("Cannot read {}", meta_path.display()))?;
        ensure!(
            raw_meta.len() >= 8 && &raw_meta[..4] == SNAPSHOT_META_MAGIC,
            "Invalid source index metadata header"
        );
        let version = u32::from_le_bytes(raw_meta[4..8].try_into().unwrap());
        let meta = match version {
            SNAPSHOT_FORMAT_VERSION_BIN => decode_binary_snapshot_meta(&raw_meta[8..])?,
            SNAPSHOT_FORMAT_VERSION_JSON => {
                let mut decoder = flate2::read::DeflateDecoder::new(&raw_meta[8..]);
                let mut json_bytes = Vec::new();
                decoder
                    .read_to_end(&mut json_bytes)
                    .context("Corrupt source index metadata stream")?;
                let parsed: SnapshotMeta = serde_json::from_slice(&json_bytes)
                    .context("Corrupt source index metadata JSON")?;
                ensure!(
                    parsed.format_version == SNAPSHOT_FORMAT_VERSION_JSON,
                    "Unsupported source index snapshot format {}",
                    parsed.format_version
                );
                parsed
            }
            _ => anyhow::bail!("Unsupported source index metadata version {version}"),
        };
        let pack_file_len = fs::metadata(&pack_path)
            .with_context(|| format!("Cannot read {}", pack_path.display()))?
            .len();
        ensure!(
            pack_file_len >= meta.store_len as u64,
            "Truncated source index store ({pack_file_len} < {})",
            meta.store_len
        );

        self.clear();
        // Close any previous store before replacing the backing file in our temp session dir.
        self.store.take();
        if meta.store_len > 0 {
            let session_dir = self
                .directory()
                .context("Cannot allocate session cache directory")?
                .clone();
            let dst_pack = session_dir.join("sources.pack");
            fs::copy(&pack_path, &dst_pack)
                .with_context(|| format!("Cannot stage {}", pack_path.display()))?;
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true);
            let file = options
                .open(&dst_pack)
                .with_context(|| format!("Cannot open staged {}", dst_pack.display()))?;
            if pack_file_len > meta.store_len as u64 {
                file.set_len(meta.store_len as u64)?;
            }
            self.store = Some(file);
        }

        let mut total_bytes = 0usize;
        let mut total_metadata = 0usize;
        let mut entries = HashMap::with_capacity(meta.entries.len());
        for item in meta.entries {
            let valid_payload = item.bytes == 0
                || (item.bytes <= DOC_LIMIT
                    && item
                        .offset
                        .checked_add(item.bytes as u64)
                        .is_some_and(|end| end <= meta.store_len as u64));
            if !valid_payload {
                continue;
            }
            let base_metadata = ENTRY_BASE_METADATA
                + match &item.key {
                    SearchTarget::Class(name) => name.capacity(),
                    _ => 0,
                };
            let entry_metadata = base_metadata + item.filter.bytes();
            total_bytes = total_bytes.saturating_add(item.bytes);
            total_metadata = total_metadata.saturating_add(entry_metadata);
            entries.insert(
                item.key,
                Entry {
                    offset: item.offset,
                    bytes: item.bytes,
                    metadata: entry_metadata,
                    digest: item.digest,
                    filter: item.filter,
                    complete: item.complete,
                    partial: item.partial,
                },
            );
        }

        self.disk_limit = self.disk_limit.max(meta.store_len);
        self.meta_limit = self.meta_limit.max(total_metadata);
        self.entry_limit = self.entry_limit.max(entries.len());
        self.store_len = meta.store_len;
        self.bytes = total_bytes;
        self.metadata = total_metadata;
        self.entries = entries;
        self.free = meta
            .free
            .into_iter()
            .filter(|&(off, len)| {
                len > 0
                    && off
                        .checked_add(len as u64)
                        .is_some_and(|end| end <= meta.store_len as u64)
            })
            .collect();

        Ok(SnapshotStats {
            entries: self.entries.len(),
            payloads: self.entries.values().filter(|e| e.bytes != 0).count(),
            store_bytes: self.store_len,
        })
    }

    /// Bounded-cache coverage for profiling: retained filters, payloads,
    /// charged metadata bytes, and stored payload bytes.
    pub(super) fn stats(&self) -> (usize, usize, usize, usize) {
        (
            self.entries.len(),
            self.entries
                .values()
                .filter(|entry| entry.bytes != 0)
                .count(),
            self.metadata,
            self.bytes,
        )
    }

    fn store(&mut self) -> Option<&mut fs::File> {
        if self.store.is_none() {
            let path = self.directory()?.join("sources.pack");
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            self.store = Some(options.open(path).ok()?);
        }
        self.store.as_mut()
    }

    fn release(&mut self, mut offset: u64, mut bytes: usize) {
        if let Some((&previous, &len)) = self.free.range(..offset).next_back()
            && previous + len as u64 == offset
        {
            self.free.remove(&previous);
            offset = previous;
            bytes += len;
        }
        if let Some((&next, &len)) = self.free.range(offset..).next()
            && offset + bytes as u64 == next
        {
            self.free.remove(&next);
            bytes += len;
        }
        if offset + bytes as u64 == self.store_len as u64 {
            self.store_len = offset as usize;
            if let Some(store) = &self.store {
                let _ = store.set_len(offset);
            }
        } else {
            self.free.insert(offset, bytes);
        }
    }

    fn directory(&mut self) -> Option<&PathBuf> {
        if self.disabled {
            return None;
        }
        if self.directory.is_none() {
            // Creation and registration share the shutdown lock: cleanup cannot miss a new directory.
            let mut owned = self
                .registry
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if owned.shutting_down {
                self.disabled = true;
                return None;
            }
            let session = self
                .session
                .clone()
                .unwrap_or_else(crate::session_cache::process_session);
            match session.allocate_dir(crate::session_cache::CacheCategory::Search) {
                Ok(path) => {
                    owned.paths.insert(path.clone());
                    self.directory = Some(path);
                }
                Err(_) => {
                    self.disabled = true;
                    return None;
                }
            }
        }
        self.directory.as_ref()
    }
    pub fn rejects(
        &self,
        key: &SearchTarget,
        text: &str,
        sensitive: bool,
        regex: bool,
        definitions: bool,
    ) -> bool {
        self.entries.get(key).is_some_and(|entry| {
            !entry.partial
                && (!definitions || entry.complete)
                && (entry.filter.display_names
                    || !matches!(key, SearchTarget::Class(_))
                    || (!crate::search::class_alias_query(text)
                        && !entry.filter.may_match("_rdx_", true, false)))
                && !entry.filter.may_match(text, sensitive, regex)
                && (regex
                    || crate::resource_search::query_id(text)
                        .is_none_or(|id| !entry.filter.may_match(&id.to_string(), true, false)))
        })
    }
    pub fn insert(&mut self, key: SearchTarget, value: &CachedValue) {
        if self.entries.contains_key(&key)
            || self.entries.len() >= self.entry_limit
            || self.metadata >= self.meta_limit
        {
            return;
        }
        if let Some(prepared) = PreparedEntry::prepare(value) {
            self.insert_prepared(key, prepared);
        }
    }

    pub(super) fn insert_prepared(&mut self, key: SearchTarget, prepared: PreparedEntry) {
        if self.entries.contains_key(&key) {
            return;
        }
        if self.entries.len() >= self.entry_limit || self.metadata >= self.meta_limit {
            return;
        }
        let PreparedEntry {
            mut filter,
            bytes,
            digest,
            complete,
            partial,
        } = prepared;
        let base_metadata = ENTRY_BASE_METADATA
            + match &key {
                SearchTarget::Class(name) => name.capacity(),
                _ => 0,
            };
        if self.metadata + base_metadata + filter.bytes() > self.meta_limit {
            filter.bits = Vec::new();
        }
        let metadata = base_metadata + filter.bytes();
        if self.metadata + metadata > self.meta_limit {
            return;
        }
        // Negative evidence is session metadata, independent of optional source
        // storage. A zero-byte entry never claims to contain a cached document.
        self.metadata += metadata;
        self.entries.insert(
            key.clone(),
            Entry {
                offset: 0,
                bytes: 0,
                metadata,
                digest: 0,
                filter,
                complete,
                partial,
            },
        );
        if self.bytes >= self.disk_limit {
            return;
        }
        let Some(bytes) = bytes else {
            return;
        };
        if bytes.len() > DOC_LIMIT || self.bytes + bytes.len() > self.disk_limit {
            return;
        }
        if self.store().is_none() {
            return;
        }
        let reused = self
            .free
            .iter()
            .find_map(|(&offset, &len)| (len >= bytes.len()).then_some((offset, len)));
        let offset = if let Some((offset, len)) = reused {
            self.free.remove(&offset);
            if len > bytes.len() {
                self.free
                    .insert(offset + bytes.len() as u64, len - bytes.len());
            }
            offset
        } else {
            if self.store_len + bytes.len() > self.disk_limit {
                return;
            }
            let offset = self.store_len as u64;
            self.store_len += bytes.len();
            offset
        };
        let store = self.store.as_mut().unwrap();
        if store
            .seek(SeekFrom::Start(offset))
            .and_then(|_| store.write_all(&bytes))
            .is_err()
        {
            self.release(offset, bytes.len());
            return;
        }
        self.bytes += bytes.len();
        let entry = self.entries.get_mut(&key).unwrap();
        entry.offset = offset;
        entry.bytes = bytes.len();
        entry.digest = digest;
    }
    pub fn remove(&mut self, key: &SearchTarget) {
        if let Some(entry) = self.entries.remove(key) {
            self.bytes = self.bytes.saturating_sub(entry.bytes);
            self.metadata = self.metadata.saturating_sub(entry.metadata);
            if entry.bytes != 0 {
                self.release(entry.offset, entry.bytes);
            }
        }
    }
    pub fn load(&mut self, key: &SearchTarget) -> Option<CachedValue> {
        self.load_inner(key, false)
    }
    fn load_inner(&mut self, key: &SearchTarget, matching: bool) -> Option<CachedValue> {
        // A valid filter-only entry survives a source miss. Corrupt payloads
        // below invalidate the whole entry and force fresh source evidence.
        if !self.contains(key) {
            return None;
        }
        let result = (|| {
            let entry = self.entries.get(key)?;
            let store = self.store.as_mut()?;
            if entry.bytes > DOC_LIMIT
                || store.metadata().ok()?.len() < entry.offset + entry.bytes as u64
            {
                return None;
            }
            let mut bytes = vec![0; entry.bytes];
            store.seek(SeekFrom::Start(entry.offset)).ok()?;
            store.read_exact(&mut bytes).ok()?;
            if digest(&bytes) != entry.digest {
                return None;
            }
            let (stored, source) = decode_for_use(bytes, matching)?;
            // An old display patch and its offsets refer to the old Java.
            // Re-render this entry on demand, leaving other classes intact.
            if !entry.filter.display_names
                && matches!(key, SearchTarget::Class(_))
                && source.contains(LEGACY_BOOLEAN_NAME)
            {
                return None;
            }
            Some(Some((
                Arc::new(SearchDocument {
                    target: key.clone(),
                    name: stored.name,
                    source,
                    syntax: stored.syntax,
                    source_hash: stored.source_hash,
                    metadata_complete: stored.metadata_complete,
                    links: stored
                        .links
                        .into_iter()
                        .map(|(start, end, label)| CodeLink { start, end, label })
                        .collect(),
                }),
                Arc::new(
                    stored
                        .definitions
                        .into_iter()
                        .map(|(start, end, kind, name)| CodeDefinition {
                            start,
                            end,
                            kind,
                            name,
                        })
                        .collect(),
                ),
                stored.note,
                stored.display.map(OnceLock::from).unwrap_or_default(),
            )))
        })();
        if result.is_none() {
            self.remove(key);
        }
        result
    }
}
fn digest(bytes: &[u8]) -> u64 {
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hash);
    hash.finish()
}
impl Drop for DiskIndex {
    fn drop(&mut self) {
        // Windows requires the packed file handle closed before directory removal.
        self.store.take();
        if let Some(path) = &self.directory {
            let mut owned = self
                .registry
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match fs::remove_dir_all(path) {
                Ok(()) => {
                    owned.paths.remove(path);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    owned.paths.remove(path);
                }
                Err(_) => {} // Keep ownership registered so shutdown can retry.
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn value(key: &SearchTarget) -> CachedValue {
        Some((
            Arc::new(SearchDocument {
                target: key.clone(),
                name: "Example".into(),
                source: "return 42;".into(),
                syntax: "java".into(),
                source_hash: None,
                metadata_complete: false,
                links: vec![],
            }),
            Arc::new(vec![]),
            None,
            Default::default(),
        ))
    }
    #[test]
    fn old_boolean_local_cache_is_refreshed_without_losing_other_classes() {
        let dir = tempfile::tempdir().unwrap();
        let stale = SearchTarget::Class("Example".into());
        let ordinary = SearchTarget::Class("Other".into());
        let mut disk = DiskIndex::default();
        let mut old = value(&stale);
        Arc::get_mut(&mut old.as_mut().unwrap().0).unwrap().source =
            "boolean _rdx_612d62 = T._rdx_612d62();".into();
        disk.insert(stale.clone(), &old);
        disk.insert(ordinary.clone(), &value(&ordinary));
        disk.save_snapshot(dir.path()).unwrap();
        let path = dir.path().join(SNAPSHOT_META_FILE);
        let mut meta = fs::read(&path).unwrap();
        // Recreate the flags emitted by the build that cached encoded locals.
        for key in ["Example", "Other"] {
            let at = meta
                .windows(key.len())
                .position(|s| s == key.as_bytes())
                .unwrap()
                + key.len()
                + 8
                + 4
                + 8;
            assert_ne!(meta[at] & CURRENT_DISPLAY_NAMES, 0);
            meta[at] = (meta[at] & !CURRENT_DISPLAY_NAMES) | PREVIOUS_DISPLAY_NAMES;
        }
        fs::write(path, meta).unwrap();
        let mut restored = DiskIndex::default();
        restored.load_snapshot(dir.path()).unwrap();
        assert!(!restored.rejects(&stale, "flag", true, false, false));
        assert!(restored.load(&stale).is_none());
        assert!(!restored.contains(&stale));
        assert!(restored.load(&ordinary).is_some());
        assert!(restored.entries[&ordinary].filter.display_names);
        assert!(disk.load(&stale).is_some());
    }

    #[test]
    fn original_class_links_survive_warm_filters_and_legacy_snapshots() {
        let key = SearchTarget::Class("Example".into());
        let mut value = value(&key);
        let (doc, _, _, _) = value.as_mut().unwrap();
        let doc = Arc::get_mut(doc).unwrap();
        doc.source = "_rdx_30527453 v;".into();
        doc.metadata_complete = true;
        doc.links.push(CodeLink {
            start: 0,
            end: 13,
            label: "X.0RtS".into(),
        });
        let background = PreparedEntry::prepare_complete_class(
            "Example",
            &doc.source,
            "hash",
            &doc.links,
            &[],
            || false,
        )
        .unwrap();
        for entry in [background, PreparedEntry::prepare(&value).unwrap()] {
            let mut disk = DiskIndex::default();
            disk.insert_prepared(key.clone(), entry);
            assert!(!disk.rejects(&key, "X.0RtS", true, false, false));
            assert!(!disk.rejects(&key, "x.0rts", false, false, false));
            assert!(disk.rejects(&key, "Other.NotHere", true, false, false));
            assert!(!disk.rejects(&key, "0RtS v", true, false, false));
            assert!(!disk.rejects(&key, "_rdx_30527453", true, false, false));
            let filter = &mut disk.entries.get_mut(&key).unwrap().filter;
            *filter = Filter::new(["_rdx_30527453 v;"]);
            filter.display_names = false;
            assert!(!disk.rejects(&key, "X.0RtS", true, false, false));
            // Older snapshots can only rule out displayed matches if the
            // original could not contain an encoded name.
            assert!(!disk.rejects(&key, "RtS", true, false, false));
            assert!(!disk.rejects(&key, "0RtS v", true, false, false));
        }
    }

    #[test]
    fn matching_only_reads_do_not_drop_navigation_or_change_node_labels() {
        let index = SharedIndex::for_project(1);
        let source = "class _rdx_30303031 { void run() { T.go(); } }";
        let method = source.find("run").unwrap();
        let link = |text: &str, label: &str| {
            let start = source.find(text).unwrap();
            CodeLink {
                start,
                end: start + text.len(),
                label: label.into(),
            }
        };
        let code = SharedCode::from(DecompiledCode {
            source: source.into(),
            source_hash: "raw".into(),
            links: vec![
                link("_rdx_30303031", "X.0001"),
                link("run", "X.0001.run()V"),
                link("go", "T.go()V"),
            ],
            definitions: vec![CodeDefinition {
                start: method,
                end: method + 3,
                kind: "method".into(),
                name: "run".into(),
            }],
        });
        index.cache_class_code("X.0001", &code);
        let key = SearchTarget::Class("X.0001".into());
        let (light, defs, _, plan) = index.load_for_matching(&key).unwrap().unwrap();
        assert_eq!(light.links.len(), 1);
        let (text, map) = ClassNames::replay(&light.source, plan.get().unwrap()).unwrap();
        assert_eq!(text, "class 0001 { void run() { T.go(); } }");
        assert_eq!(
            map.original(text.find("go").unwrap()),
            source.find("go").unwrap()
        );
        let (full, _, _, _) = index.load(&key).unwrap().unwrap();
        assert_eq!(full.links.len(), 3);
        assert_eq!(
            crate::search::member_nodes(&light, &defs),
            crate::search::member_nodes(&full, &defs)
        );
        let nav = index.load_class_code("X.0001").unwrap();
        assert_eq!(nav.links[2].label, "T.go()V");
        assert_eq!(nav.source, source);
        assert_eq!(nav.source_hash, "raw");
    }

    #[test]
    fn packed_link_lengths_are_bounded_and_legacy_links_still_load() {
        let stored = Stored {
            display: None,
            name: "C".into(),
            syntax: "java".into(),
            source_hash: None,
            metadata_complete: true,
            links: vec![(0, 1, "C".into())],
            definitions: vec![],
            note: None,
        };
        let packed = encode_record(stored.clone(), "C").unwrap();
        for offset in [RECORD_HEADER, RECORD_HEADER + 4, RECORD_HEADER + 16] {
            let mut bad = packed.clone();
            bad[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(decode_for_use(bad, true).is_none());
        }
        let json = serde_json::to_vec(&stored).unwrap();
        let mut legacy = RECORD_MAGIC.to_vec();
        legacy.extend_from_slice(&(json.len() as u32).to_le_bytes());
        legacy.extend_from_slice(&1u32.to_le_bytes());
        legacy.extend(json);
        legacy.push(b'C');
        let (old, source) = decode_for_use(legacy, true).unwrap();
        assert_eq!(old.links, stored.links);
        assert!(old.display.is_none());
        assert_eq!(source, "C");
    }

    #[test]
    fn display_patches_survive_both_indexers_and_saved_projects() {
        let key = SearchTarget::Class("Example".into());
        let mut value = value(&key);
        let doc = Arc::get_mut(&mut value.as_mut().unwrap().0).unwrap();
        doc.source = format!("class _rdx_30303031 {{}}\n{}", "// café\n".repeat(500));
        doc.source_hash = Some("raw-hash".into());
        doc.metadata_complete = true;
        doc.links.push(CodeLink {
            start: 6,
            end: 19,
            label: "X.0001".into(),
        });
        let background = PreparedEntry::prepare_complete_class(
            "Example",
            &doc.source,
            "raw-hash",
            &doc.links,
            &[],
            || false,
        )
        .unwrap();
        let foreground = PreparedEntry::prepare(&value).unwrap();
        let memory = value.as_ref().unwrap().3.get().expect("prepared in memory");
        for entry in [foreground, background] {
            let dir = tempfile::tempdir().unwrap();
            let index = SharedIndex::for_project(1);
            index.insert_prepared(key.clone(), entry);
            index.save_snapshot(dir.path()).unwrap();
            let restored = SharedIndex::for_project(1);
            restored.load_snapshot(dir.path()).unwrap();
            let (doc, _, _, cache) = restored.load(&key).unwrap().unwrap();
            let data = cache.get().expect("loaded from disk");
            assert_eq!(memory, data);
            let (shown, map) = ClassNames::replay(&doc.source, data).unwrap();
            assert!(shown.starts_with("class 0001 {}"));
            assert_eq!(map.original(10), 19);
            assert!(doc.source.starts_with("class _rdx_30303031"));
            assert_eq!(doc.source_hash.as_deref(), Some("raw-hash"));
        }
    }

    #[test]
    fn prepared_insert_matches_direct_insert_and_preserves_metadata() {
        let key = SearchTarget::Class("Prepared".into());
        let mut value = value(&key);
        let (doc, definitions, note, _) = value.as_mut().unwrap();
        let doc = Arc::get_mut(doc).unwrap();
        doc.source = "R.anim.fade\n".repeat(512);
        doc.metadata_complete = true;
        doc.source_hash = Some("hash".into());
        doc.links.push(CodeLink {
            start: 0,
            end: 11,
            label: "resource://7f010066/anim/fade".into(),
        });
        Arc::get_mut(definitions).unwrap().push(CodeDefinition {
            start: 0,
            end: 11,
            kind: "method".into(),
            name: "definitionOnly".into(),
        });
        *note = Some("partial evidence".into());
        let prepared = PreparedEntry::prepare(&value).unwrap();
        assert!(
            prepared
                .bytes
                .as_ref()
                .unwrap()
                .starts_with(COMPRESSED_MAGIC)
        );
        assert!(prepared.estimated_bytes() >= prepared.bytes.as_ref().unwrap().capacity());
        let mut direct = DiskIndex::default();
        let mut worker = DiskIndex::default();
        direct.insert(key.clone(), &value);
        worker.insert_prepared(key.clone(), prepared);
        assert_eq!(direct.stats(), worker.stats());
        for query in ["definitionOnly", "2130772070", "0x7f010066", "absent"] {
            for definitions in [false, true] {
                assert_eq!(
                    direct.rejects(&key, query, true, false, definitions),
                    worker.rejects(&key, query, true, false, definitions)
                );
            }
        }
        let loaded = worker.load(&key).unwrap().unwrap();
        let original = value.as_ref().unwrap();
        assert_eq!(loaded.0.source, original.0.source);
        assert_eq!(loaded.0.source_hash, original.0.source_hash);
        assert_eq!(loaded.0.metadata_complete, original.0.metadata_complete);
        assert_eq!(loaded.0.links[0].label, original.0.links[0].label);
        assert_eq!(loaded.1[0].name, original.1[0].name);
        assert_eq!(loaded.2, original.2);
        worker.insert_prepared(key.clone(), PreparedEntry::prepare(&value).unwrap());
        assert_eq!(direct.stats(), worker.stats());
    }

    #[test]
    fn prepared_admission_preserves_coordinator_budgets() {
        let key = SearchTarget::Class("Budget".into());
        let value = value(&key);
        let mut disk = DiskIndex::default();
        disk.bytes = disk.disk_limit;
        disk.insert_prepared(key.clone(), PreparedEntry::prepare(&value).unwrap());
        assert!(!disk.contains(&key));
        assert!(disk.rejects(&key, "absent-boundary", true, false, false));
        assert!(disk.directory.is_none());

        let mut disk = DiskIndex::default();
        let base = ENTRY_BASE_METADATA
            + match &key {
                SearchTarget::Class(name) => name.capacity(),
                _ => 0,
            };
        disk.metadata = disk.meta_limit - base;
        disk.insert_prepared(key.clone(), PreparedEntry::prepare(&value).unwrap());
        assert_eq!(disk.metadata, disk.meta_limit);
        assert!(disk.entries[&key].filter.bits.is_empty());
        assert!(!disk.rejects(&key, "absent-boundary", true, false, false));
        let other = SearchTarget::Class("Rejected".into());
        disk.insert_prepared(other.clone(), PreparedEntry::prepare(&value).unwrap());
        assert!(!disk.entries.contains_key(&other));
    }

    #[test]
    fn cancelled_preparation_never_produces_partial_evidence() {
        let key = SearchTarget::Class("Cancelled".into());
        let value = value(&key);
        for stop in 0..5 {
            let checks = std::cell::Cell::new(0);
            let prepared = PreparedEntry::prepare_cancellable(&value, || {
                let current = checks.get();
                checks.set(current + 1);
                current == stop
            });
            assert!(prepared.is_none());
        }
        assert!(PreparedEntry::prepare(&None).is_none());
    }

    #[test]
    fn cached_resource_symbols_remain_searchable_by_numeric_alias() {
        let key = SearchTarget::Class("example.Resources".into());
        let mut doc = value(&key);
        let document = Arc::get_mut(&mut doc.as_mut().unwrap().0).unwrap();
        document.source = "R.anim.fade".into();
        document.links = vec![CodeLink {
            start: 0,
            end: 11,
            label: "resource://7f010066/anim/fade".into(),
        }];
        let mut disk = DiskIndex::default();
        disk.insert_prepared(key.clone(), PreparedEntry::prepare(&doc).unwrap());
        for query in ["2130772070", "0x7f010066", "0X7F010066", "02130772070"] {
            assert!(!disk.rejects(&key, query, true, false, false));
        }
        assert_eq!(
            disk.load(&key).unwrap().unwrap().0.links[0].label,
            "resource://7f010066/anim/fade"
        );
    }
    #[test]
    fn project_sized_quotas_cover_every_class_and_never_shrink() {
        let small = DiskIndex::for_project(1_000);
        let default = DiskIndex::default();
        assert_eq!(small.disk_limit, default.disk_limit);
        assert_eq!(small.meta_limit, default.meta_limit);
        assert_eq!(small.entry_limit, default.entry_limit);
        let large = DiskIndex::for_project(222_039);
        assert!(large.entry_limit >= 222_039 + 222_039 / 8);
        assert_eq!(large.meta_limit, 222_039 * META_PER_CLASS);
        assert_eq!(large.disk_limit, 222_039 * DISK_PER_CLASS);
        // Filter metadata for a large project fits the scaled bound with the
        // measured 1.2 KiB per class, payload with the measured 7 KiB per class.
        assert!(large.meta_limit >= 222_039 * 1_300);
        assert!(large.disk_limit >= 222_039 * 7 * 1024);
        let mut disk = DiskIndex::for_project(200_000);
        disk.bytes = disk.disk_limit;
        for i in 0..160_000 {
            let key = SearchTarget::Class(format!("com.example.application.Component{i:06}"));
            disk.insert(key, &value(&SearchTarget::Class(String::new())));
        }
        assert_eq!(disk.entries.len(), 160_000);
        assert!(disk.metadata < disk.meta_limit);
    }

    #[test]
    fn packed_index_admits_one_hundred_thousand_classes() {
        let mut disk = DiskIndex::default();
        for i in 0..100_000 {
            let key =
                SearchTarget::Class(format!("com.example.application.feature.Component{i:06}"));
            disk.insert(key.clone(), &value(&key));
        }
        assert_eq!(disk.entries.len(), 100_000);
        assert!(disk.metadata < disk.meta_limit);
        assert!(disk.bytes < 32 * 1024 * 1024);
        let directory = disk.directory.as_ref().unwrap();
        assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
        // Reopen the file handle, retaining this session's metadata.
        disk.store = Some(
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(directory.join("sources.pack"))
                .unwrap(),
        );
        for i in [0, 45_370, 99_999] {
            let key =
                SearchTarget::Class(format!("com.example.application.feature.Component{i:06}"));
            assert!(disk.contains(&key));
            assert_eq!(disk.load(&key).unwrap().unwrap().0.source, "return 42;");
        }
    }
    #[test]
    fn full_project_filters_survive_payload_quota() {
        let mut disk = DiskIndex::default();
        disk.bytes = disk.disk_limit;
        for i in 0..116_005 {
            let key = SearchTarget::Class(format!("com.example.application.Component{i:06}"));
            disk.insert(key, &value(&SearchTarget::Class(String::new())));
        }
        assert_eq!(disk.entries.len(), 116_005);
        assert!(disk.metadata < disk.meta_limit);
        assert!(disk.directory.is_none());
        let key = SearchTarget::Class("com.example.application.Component116004".into());
        assert!(disk.rejects(&key, "absent-boundary", true, false, false));
        assert!(!disk.contains(&key));
        assert!(disk.load(&key).is_none());
        // Possible matches must obtain source from the engine; a source miss
        // must not erase independent, valid negative evidence.
        assert!(!disk.rejects(&key, "return", true, false, false));
        assert!(disk.rejects(&key, "absent-boundary", true, false, false));
        assert!(!disk.rejects(&key, "absent-boundary", true, true, false));
        assert!(!disk.rejects(&key, "absent-boundary", true, false, true));
    }

    #[test]
    fn filter_only_entries_preserve_unicode_and_partial_fail_open() {
        let key = SearchTarget::Class("Unicode".into());
        let mut value = value(&key);
        Arc::get_mut(&mut value.as_mut().unwrap().0).unwrap().source = "ſymbol Kelvin".into();
        let mut disk = DiskIndex::default();
        disk.disabled = true; // Source-file creation failure retains the filter.
        disk.insert(key.clone(), &value);
        assert!(!disk.contains(&key));
        assert!(!disk.rejects(&key, "symbol", false, false, false));
        assert!(!disk.rejects(&key, "kelvin", false, false, false));
        assert!(!disk.rejects(&key, "ſymbol", true, false, false));
        disk.remove(&key);
        value.as_mut().unwrap().2 = Some("partial".into());
        disk.insert(key.clone(), &value);
        assert!(!disk.rejects(&key, "absent-boundary", true, false, false));
    }

    #[test]
    fn removed_records_reuse_space_and_coalesce() {
        let mut disk = DiskIndex::default();
        let keys: Vec<_> = (0..3)
            .map(|i| SearchTarget::Class(format!("C{i}")))
            .collect();
        for key in &keys {
            disk.insert(key.clone(), &value(key));
        }
        let original_len = disk.store_len;
        for _ in 0..100 {
            disk.remove(&keys[1]);
            disk.insert(keys[1].clone(), &value(&keys[1]));
            assert_eq!(disk.store_len, original_len);
            assert!(disk.load(&keys[0]).is_some());
            assert!(disk.load(&keys[2]).is_some());
        }
        disk.remove(&keys[0]);
        disk.remove(&keys[1]);
        disk.remove(&keys[2]);
        assert_eq!(disk.store_len, 0);
        assert_eq!(disk.bytes, 0);
        assert_eq!(disk.metadata, 0);
        assert!(disk.free.is_empty());
        assert_eq!(disk.store.as_ref().unwrap().metadata().unwrap().len(), 0);
    }
    #[test]
    fn filters_never_reject_matching_literals() {
        for source in [
            "class Example { String token = secret; }",
            "CAFÉ ſymbol Kelvin",
            "αβ😀 target",
        ] {
            let filter = Filter::new([source]);
            for (start, _) in source.char_indices() {
                for (relative, _) in source[start..].char_indices() {
                    let end = start + relative;
                    if end > start {
                        let literal = &source[start..end];
                        assert!(filter.may_match(literal, true, false));
                        assert!(filter.may_match(&literal.to_lowercase(), false, false));
                    }
                }
            }
            assert!(filter.may_match(".*", true, true));
        }
        assert!(Filter::new(["ſymbol"]).may_match("symbol", false, false));
        assert!(Filter::new(["Kelvin"]).may_match("kelvin", false, false));
        let unicode_identifiers = Filter::new(["class αβγ { String 😀 = target; }"]);
        assert!(!unicode_identifiers.ascii_fold_exception);
        assert!(!unicode_identifiers.may_match("absent_ascii_token", false, false));
        assert!(unicode_identifiers.may_match("TARGET", false, false));
        assert!(unicode_identifiers.may_match("target", true, false));
        assert!(unicode_identifiers.may_match("αβγ", false, false));
        // ASCII-sensitive queries can still reject even when Unicode folding
        // would require a conservative case-insensitive answer.
        assert!(!Filter::new(["ſymbol Kelvin"]).may_match("absent_ascii_token", true, false));
        assert!(!Filter::new(["ordinary text"]).may_match("zzzzzz", true, false));
    }
    #[test]
    fn adaptive_filters_reject_absent_text_in_diverse_large_sources() {
        let mut state = 17u32;
        let source: String = (0..200_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                char::from(b'a' + (state % 25) as u8)
            })
            .collect();
        let filter = Filter::new([source.as_str()]);
        assert!(filter.bytes() > 256);
        assert!(filter.bytes() <= FILTER_MAX_BYTES);
        assert!(!filter.may_match("~absent-boundary~", true, false));
        for offset in (0..source.len() - 32).step_by(997) {
            assert!(filter.may_match(&source[offset..offset + 32], true, false));
            assert!(filter.may_match(
                &source[offset..offset + 32].to_ascii_uppercase(),
                false,
                false
            ));
        }
        let large = Filter::new(["abc".repeat(400_000)]);
        assert!(large.bytes() < 1024);
        assert!(large.may_match("abcabc", true, false));
        assert!(!large.may_match("absent-boundary", true, false));
    }

    #[test]
    fn adaptive_filter_heap_is_charged_to_metadata_budget() {
        let mut disk = DiskIndex::default();
        let key = SearchTarget::Class("Adaptive".into());
        let value = Some((
            Arc::new(SearchDocument {
                target: key.clone(),
                name: "Adaptive".into(),
                source: "class Adaptive { int field; }".repeat(4096),
                syntax: "java".into(),
                links: vec![],
                source_hash: None,
                metadata_complete: true,
            }),
            Arc::new(vec![]),
            None,
            Default::default(),
        ));
        disk.insert(key.clone(), &value);
        let entry = &disk.entries[&key];
        assert_eq!(disk.metadata, entry.metadata);
        assert!(entry.metadata >= ENTRY_BASE_METADATA + entry.filter.bytes());
        assert!(entry.filter.bytes() <= FILTER_MAX_BYTES);
        assert!(disk.metadata <= disk.meta_limit);
        disk.remove(&key);
        assert_eq!(disk.metadata, 0);
        // Preserve source admission when only the optional filter cannot fit.
        disk.metadata = disk.meta_limit - 400;
        disk.insert(key.clone(), &value);
        assert!(disk.entries.contains_key(&key));
        assert!(disk.entries[&key].filter.bits.is_empty());
        assert!(disk.load(&key).is_some());
        assert!(disk.metadata <= disk.meta_limit);
    }
    #[test]
    fn disk_roundtrip_corruption_and_cleanup() {
        let mut disk = DiskIndex::default();
        let key = SearchTarget::Class("Example".into());
        let value = Some((
            Arc::new(SearchDocument {
                target: key.clone(),
                name: "Example".into(),
                source: "class Example {}".into(),
                syntax: "java".into(),
                links: vec![],
                source_hash: Some("hash".into()),
                metadata_complete: true,
            }),
            Arc::new(vec![]),
            None,
            Default::default(),
        ));
        disk.insert(key.clone(), &value);
        let directory = disk.directory.clone().unwrap();
        assert_eq!(
            disk.load(&key).unwrap().unwrap().0.source,
            "class Example {}"
        );
        fs::write(directory.join("sources.pack"), b"corrupt").unwrap();
        assert!(disk.load(&key).is_none());
        assert_eq!(disk.bytes, 0);
        assert_eq!(disk.metadata, 0);
        assert!(!disk.rejects(&key, "absent-boundary", true, false, false));
        disk.insert(key.clone(), &value);
        drop(disk);
        assert!(!directory.exists());
    }
    #[test]
    fn raw_source_roundtrip_preserves_unicode_and_metadata() {
        let mut disk = DiskIndex::default();
        let key = SearchTarget::Class("example.Δοκιμή".into());
        let source = "class Δοκιμή {\n\tString s = \"😀\\n\"; /* café\0 */\n}";
        let value = Some((
            Arc::new(SearchDocument {
                target: key.clone(),
                name: "Δοκιμή".into(),
                source: source.into(),
                syntax: "java".into(),
                source_hash: Some("original-source-hash".into()),
                metadata_complete: true,
                links: vec![CodeLink {
                    start: 6,
                    end: 18,
                    label: "example.Δοκιμή".into(),
                }],
            }),
            Arc::new(vec![CodeDefinition {
                start: 6,
                end: 18,
                kind: "class".into(),
                name: "Δοκιμή".into(),
            }]),
            Some("partial αβ".into()),
            Default::default(),
        ));
        disk.insert(key.clone(), &value);
        let packed = fs::read(disk.directory.as_ref().unwrap().join("sources.pack")).unwrap();
        assert!(packed.ends_with(source.as_bytes()));
        let (doc, definitions, note, _) = disk.load(&key).unwrap().unwrap();
        assert_eq!(doc.source, source);
        assert_eq!(doc.name, "Δοκιμή");
        assert_eq!(doc.source_hash.as_deref(), Some("original-source-hash"));
        assert!(doc.metadata_complete);
        assert_eq!(doc.links[0].label, "example.Δοκιμή");
        assert_eq!((doc.links[0].start, doc.links[0].end), (6, 18));
        assert_eq!(definitions[0].name, "Δοκιμή");
        assert_eq!(note.as_deref(), Some("partial αβ"));
    }
    #[test]
    fn compressed_records_roundtrip_and_bound_inflation() {
        let stored = Stored {
            display: None,
            name: "Δοκιμή".into(),
            syntax: "java".into(),
            source_hash: Some("source-hash".into()),
            metadata_complete: true,
            links: vec![(1, 5, "example.Target".into())],
            definitions: vec![(2, 6, "method".into(), "μέθοδος".into())],
            note: None,
        };
        let source = "class Δοκιμή { String s = \"😀 café\"; }\n".repeat(4096);
        let raw = encode_record(stored.clone(), &source).unwrap();
        let compressed = encode_storage_record(stored.clone(), &source).unwrap();
        assert!(compressed.starts_with(COMPRESSED_MAGIC));
        assert!(compressed.len() < raw.len());
        for encoded in [raw, compressed.clone()] {
            let (decoded, text) = decode_record(encoded).unwrap();
            assert_eq!(text, source);
            assert_eq!(decoded.name, stored.name);
            assert_eq!(decoded.links, stored.links);
            assert_eq!(decoded.definitions, stored.definitions);
            assert!(decoded.metadata_complete);
        }
        for corruption in 0..7 {
            let mut bytes = compressed.clone();
            match corruption {
                0 => bytes.truncate(7),
                1 => bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes()),
                2 => bytes[4..8].copy_from_slice(&12u32.to_le_bytes()),
                3 => {
                    let raw_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
                    bytes[4..8].copy_from_slice(&(raw_len + 1).to_le_bytes());
                }
                4 => {
                    bytes.pop();
                }
                5 => bytes.push(0), // Trailing compressed bytes are invalid.
                _ => bytes[COMPRESSED_HEADER..].fill(0xff),
            }
            assert!(
                decode_record(bytes).is_none(),
                "compressed corruption {corruption}"
            );
        }
    }

    #[test]
    fn malformed_frames_are_removed_even_with_matching_digest() {
        let key = SearchTarget::Class("Example".into());
        for corruption in 0..6 {
            let mut disk = DiskIndex::default();
            disk.insert(key.clone(), &value(&key));
            let path = disk.directory.as_ref().unwrap().join("sources.pack");
            let mut bytes = fs::read(&path).unwrap();
            match corruption {
                0 => bytes[..4].copy_from_slice(b"BAD!"),
                1 => bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes()),
                2 => bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes()),
                3 => bytes[RECORD_HEADER] = b'!',
                4 => *bytes.last_mut().unwrap() = 0xff,
                _ => {
                    bytes.pop();
                }
            }
            fs::write(path, &bytes).unwrap();
            let entry = disk.entries.get_mut(&key).unwrap();
            entry.digest = digest(&bytes);
            // A truncated file must be caught independently of digest checking.
            assert!(disk.load(&key).is_none(), "corruption {corruption}");
            assert!(!disk.contains(&key));
            assert_eq!(disk.bytes, 0);
        }
        assert!(decode_record(vec![0; RECORD_HEADER - 1]).is_none());
    }
    #[test]
    fn index_budgets_stop_admission_and_partial_text_is_not_rejected() {
        let key = SearchTarget::Class("Example".into());
        let value = Some((
            Arc::new(SearchDocument {
                target: key.clone(),
                name: "Example".into(),
                source: "class Example {}".into(),
                syntax: "java".into(),
                links: vec![],
                source_hash: None,
                metadata_complete: true,
            }),
            Arc::new(vec![]),
            Some("Truncated".into()),
            Default::default(),
        ));
        let mut disk = DiskIndex::default();
        disk.bytes = disk.disk_limit;
        disk.insert(key.clone(), &value);
        assert!(disk.directory.is_none());
        assert_eq!(disk.entries.len(), 1);
        assert!(!disk.contains(&key));
        disk.remove(&key);
        disk.bytes = 0;
        disk.metadata = disk.meta_limit;
        disk.insert(key.clone(), &value);
        assert!(disk.entries.is_empty());
        disk.metadata = 0;
        disk.insert(key.clone(), &value);
        assert!(!disk.rejects(&key, "ZZZZZZZZ", true, false, false));
    }
    #[test]
    fn session_shutdown_cleans_live_indexes_and_prevents_creation() {
        let registry = Arc::new(Mutex::new(OwnedDirectories::default()));
        let guard = SessionCleanup {
            registry: registry.clone(),
        };
        let mut live = DiskIndex::default();
        live.registry = registry.clone();
        let path = live.directory().unwrap().clone();
        assert!(path.exists());
        drop(guard);
        assert!(!path.exists());
        let mut late = DiskIndex::default();
        late.registry = registry;
        assert!(late.directory().is_none());
        drop(live);
    }
    #[test]
    fn source_page_admission_is_shared_cancellable_and_released() {
        use std::sync::{atomic::AtomicBool, mpsc};
        let index = SharedIndex::default();
        let first = index.source_page(|| false).unwrap();
        let cancel = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let other = index.clone();
            let cancel = &cancel;
            let waiter = scope.spawn(move || {
                other
                    .source_page(|| {
                        let _ = tx.send(());
                        cancel.load(Ordering::Relaxed)
                    })
                    .is_none()
            });
            rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap();
            cancel.store(true, Ordering::Relaxed);
            assert!(waiter.join().unwrap());
        });
        drop(first);
        assert!(index.source_page(|| false).is_some());
    }
    #[test]
    fn source_cursor_session_nonces_are_random_and_shared_only_by_clones() {
        let first = SharedIndex::default();
        let clone = first.clone();
        let independent = SharedIndex::default();
        assert_eq!(first.identity().unwrap(), clone.identity().unwrap());
        assert_ne!(first.identity().unwrap(), independent.identity().unwrap());
    }
    #[test]
    fn snapshot_round_trip_preserves_payloads_filters_links_and_definitions() {
        let dir = tempfile::tempdir().unwrap();
        let first = SharedIndex::for_project(16);
        let code = SharedCode::from(DecompiledCode {
            source: "public class Demo { void hello() { /* marker_xyz */ } }\n".repeat(40),
            source_hash: "sha-demo-1".into(),
            links: vec![CodeLink {
                start: 13,
                end: 17,
                label: "Demo".into(),
            }],
            definitions: vec![CodeDefinition {
                start: 25,
                end: 30,
                kind: "method".into(),
                name: "hello".into(),
            }],
        });
        first.cache_class_code("com.example.Demo", &code);
        assert!(first.has_complete_class("com.example.Demo"));
        let saved = first.save_snapshot(dir.path()).unwrap();
        assert_eq!(saved.entries, 1);
        assert_eq!(saved.payloads, 1);
        assert!(saved.store_bytes > 0);

        let second = SharedIndex::for_project(16);
        let loaded = second.load_snapshot(dir.path()).unwrap();
        assert_eq!(loaded, saved);
        assert!(second.has_complete_class("com.example.Demo"));
        assert!(second.rejects(
            &SearchTarget::Class("com.example.Demo".into()),
            "definitely_not_present_token",
            true,
            false,
            true
        ));
        assert!(!second.rejects(
            &SearchTarget::Class("com.example.Demo".into()),
            "marker_xyz",
            true,
            false,
            true
        ));
        let restored = second.load_class_code("com.example.Demo").unwrap();
        assert_eq!(restored.source, *code.source);
        assert_eq!(restored.source_hash, "sha-demo-1");
        assert_eq!(restored.links.len(), 1);
        assert_eq!(restored.links[0].label, "Demo");
        assert_eq!(restored.definitions.len(), 1);
        assert_eq!(restored.definitions[0].name, "hello");

        // Truncated pack file is rejected cleanly.
        fs::write(dir.path().join(SNAPSHOT_PACK_FILE), b"").unwrap();
        let third = SharedIndex::for_project(16);
        assert!(third.load_snapshot(dir.path()).is_err());
    }
}
