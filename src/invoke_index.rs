//! Project-owned disk postings, sorted by fingerprint within each shard so a lookup
//! binary-searches its run instead of scanning the shard. Raw DEX verifies each hit.
use super::{Catalog, Lookup, ScanFailures, check_cancel, scan_method};
use crate::{
    native_dex::{DexClass, DexMethod},
    native_xrefs::{self, Allocation, CallSite},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, TryLockError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Forward shards (by caller), reverse shards (by resolved callee) and allocation
/// shards (by allocated class), each `SHARDS` wide.
const SHARDS: usize = 32;
const RECORD: usize = 20;
fn fingerprint(s: &str) -> u64 {
    u64::from_le_bytes(Sha256::digest(s.as_bytes())[..8].try_into().unwrap())
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("{e}"))?;
        let path = std::env::temp_dir().join(format!(
            "rdx-invokes-{}-{:032x}",
            std::process::id(),
            u128::from_le_bytes(nonce)
        ));
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder.create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Default)]
pub(crate) struct Cache {
    index: Arc<Mutex<Option<Arc<Index>>>>,
    state: Arc<AtomicUsize>,
    scanned: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    sites: Arc<AtomicUsize>,
    allocations: Arc<AtomicUsize>,
    undecodable: Arc<AtomicUsize>,
    pub(crate) batches: Arc<Mutex<BTreeMap<String, Value>>>,
}
impl Cache {
    pub(crate) fn status(&self) -> Value {
        json!({"state":match self.state.load(Ordering::Relaxed) {1=>"building",2=>"ready",_=>"not_built"},
            "scanned_classes":self.scanned.load(Ordering::Relaxed),"total_classes":self.total.load(Ordering::Relaxed),
            "invoke_sites":self.sites.load(Ordering::Relaxed),"allocation_sites":self.allocations.load(Ordering::Relaxed),"undecodable_methods":self.undecodable.load(Ordering::Relaxed),"storage":"project_owned_disk_shards",
            "active_batches":*self.batches.lock().unwrap()})
    }
    pub(super) fn get(&self, catalog: &Catalog<'_>) -> Result<(Arc<Index>, bool)> {
        let mut slot = loop {
            check_cancel(catalog.cancel)?;
            match self.index.try_lock() {
                Ok(slot) => break slot,
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => anyhow::bail!("Invoke index unavailable; reopen project"),
            }
        };
        if let Some(index) = slot.as_ref() {
            return Ok((index.clone(), true));
        }
        self.state.store(1, Ordering::Relaxed);
        self.scanned.store(0, Ordering::Relaxed);
        self.sites.store(0, Ordering::Relaxed);
        self.allocations.store(0, Ordering::Relaxed);
        self.undecodable.store(0, Ordering::Relaxed);
        self.total.store(catalog.classes.len(), Ordering::Relaxed);
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Index::build(catalog, self)))
                .map_err(|_| anyhow::anyhow!("Invoke index build panicked; retry request"))
                .and_then(|r| r);
        match result {
            Ok(index) => {
                self.undecodable
                    .store(index.failures.count(), Ordering::Relaxed);
                self.state.store(2, Ordering::Relaxed);
                let index = Arc::new(index);
                *slot = Some(index.clone());
                Ok((index, false))
            }
            Err(e) => {
                self.state.store(0, Ordering::Relaxed);
                Err(e)
            }
        }
    }
}

pub(super) struct Index {
    directory: Directory,
    names: Vec<String>,
    lengths: Vec<u64>,
    /// Fingerprints of every raw invoke target, so alias probes skip shard scans
    /// for members nothing names.
    raw: HashSet<u64>,
    pub(super) failures: ScanFailures,
}
fn record_hash(record: &[u8; RECORD]) -> u64 {
    u64::from_le_bytes(record[..8].try_into().unwrap())
}
/// Order every shard by (fingerprint, class, method, pc) so equal fingerprints
/// form one contiguous, deterministic run. Shards are sorted a few at a time in
/// parallel; each holds a small fraction of the postings.
fn sort_shards(directory: &Path, shards: usize) -> Result<()> {
    let sort = |shard: usize| -> Result<()> {
        let path = directory.join(shard.to_string());
        let bytes = fs::read(&path)?;
        let mut records: Vec<[u8; RECORD]> = bytes.as_chunks::<RECORD>().0.to_vec();
        records.sort_unstable_by_key(|record| {
            (
                record_hash(record),
                u32::from_le_bytes(record[8..12].try_into().unwrap()),
                u32::from_le_bytes(record[12..16].try_into().unwrap()),
                u32::from_le_bytes(record[16..20].try_into().unwrap()),
            )
        });
        let mut writer = BufWriter::with_capacity(65536, File::create(&path)?);
        for record in &records {
            writer.write_all(record)?;
        }
        writer.flush()?;
        Ok(())
    };
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|worker| {
                let sort = &sort;
                scope.spawn(move || (worker..shards).step_by(workers).try_for_each(sort))
            })
            .collect();
        handles.into_iter().try_for_each(|handle| {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("Invoke index sort panicked; retry request"))?
        })
    })
}
const SHARD_FLUSH_BYTES: usize = 65536;

fn flush_shard(directory: &Path, shard: usize, buffer: &mut Vec<u8>) -> std::io::Result<u64> {
    let path = directory.join(shard.to_string());
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if !buffer.is_empty() {
        file.write_all(buffer)?;
        buffer.clear();
    }
    Ok(file.metadata()?.len())
}

fn buffer_record(
    directory: &Path,
    buffers: &mut [Vec<u8>],
    shard: usize,
    hash: u64,
    ci: usize,
    mi: usize,
    pc: usize,
) -> Result<()> {
    let mut record = [0u8; RECORD];
    record[..8].copy_from_slice(&hash.to_le_bytes());
    record[8..12].copy_from_slice(&u32::try_from(ci)?.to_le_bytes());
    record[12..16].copy_from_slice(&u32::try_from(mi)?.to_le_bytes());
    record[16..20].copy_from_slice(&u32::try_from(pc)?.to_le_bytes());
    let buf = &mut buffers[shard];
    buf.extend_from_slice(&record);
    if buf.len() >= SHARD_FLUSH_BYTES {
        flush_shard(directory, shard, buf)?;
    }
    Ok(())
}
impl Index {
    fn build(catalog: &Catalog<'_>, progress: &Cache) -> Result<Self> {
        let directory = Directory::new()?;
        let mut buffers: Vec<Vec<u8>> = (0..SHARDS * 3).map(|_| Vec::new()).collect();
        let mut names = Vec::new();
        let mut targets = HashMap::new();
        let mut raw = HashSet::new();
        let mut failures = ScanFailures::default();
        for (ci, (name, class)) in catalog.classes.iter().enumerate() {
            check_cancel(catalog.cancel)?;
            names.push(name.clone());
            for (mi, method) in class.methods.iter().enumerate() {
                let (sites, allocations) =
                    scan_method(class, method, catalog.cancel, &mut failures)?;
                for site in sites {
                    let key = (Arc::as_ptr(&class.symbols) as usize, site.method_index);
                    if targets.len() >= 262144 {
                        targets.clear();
                    }
                    let callee = *targets
                        .entry(key)
                        .or_insert_with(|| fingerprint(&catalog.canonical(&site.callee)));
                    raw.insert(fingerprint(&site.callee));
                    let caller = fingerprint(&site.caller);
                    for (base, hash) in [(0, caller), (SHARDS, callee)] {
                        let shard = base + hash as usize % SHARDS;
                        buffer_record(&directory.0, &mut buffers, shard, hash, ci, mi, site.pc)?;
                    }
                    progress.sites.fetch_add(1, Ordering::Relaxed);
                }
                for allocation in allocations {
                    let hash = fingerprint(&allocation.class);
                    let shard = 2 * SHARDS + hash as usize % SHARDS;
                    buffer_record(
                        &directory.0,
                        &mut buffers,
                        shard,
                        hash,
                        ci,
                        mi,
                        allocation.pc,
                    )?;
                    progress.allocations.fetch_add(1, Ordering::Relaxed);
                }
            }
            progress.scanned.store(ci + 1, Ordering::Relaxed);
        }
        let lengths = buffers
            .iter_mut()
            .enumerate()
            .map(|(shard, buf)| flush_shard(&directory.0, shard, buf))
            .collect::<std::io::Result<Vec<_>>>()?;
        drop(buffers);
        check_cancel(catalog.cancel)?;
        sort_shards(&directory.0, SHARDS * 3)?;
        check_cancel(catalog.cancel)?;
        Ok(Self {
            directory,
            names,
            lengths,
            raw,
            failures,
        })
    }
    /// Visit every posting in `shard` whose fingerprint matches, handing the raw
    /// DEX position to `visit`, which must verify the exact target itself. Postings
    /// are sorted by fingerprint, so the run is found by binary search and read
    /// contiguously.
    fn candidates(
        &self,
        catalog: &Catalog<'_>,
        shard: usize,
        hash: u64,
        mut visit: impl FnMut(&DexClass, &DexMethod, usize) -> Result<()>,
    ) -> Result<()> {
        let mut file = File::open(self.directory.0.join(shard.to_string()))?;
        ensure!(
            file.metadata()?.len() == self.lengths[shard],
            "Invoke index shard changed; reopen project"
        );
        let count = self.lengths[shard] / RECORD as u64;
        let mut record = [0u8; RECORD];
        let (mut low, mut high) = (0u64, count);
        while low < high {
            let middle = low + (high - low) / 2;
            file.seek(SeekFrom::Start(middle * RECORD as u64))?;
            file.read_exact(&mut record)?;
            if record_hash(&record) < hash {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        file.seek(SeekFrom::Start(low * RECORD as u64))?;
        let mut reader = BufReader::with_capacity(65536, file);
        for n in 0..count - low {
            if n % 1024 == 0 {
                check_cancel(catalog.cancel)?;
            }
            reader.read_exact(&mut record)?;
            if record_hash(&record) != hash {
                break;
            }
            let ci = u32::from_le_bytes(record[8..12].try_into().unwrap()) as usize;
            let mi = u32::from_le_bytes(record[12..16].try_into().unwrap()) as usize;
            let pc = u32::from_le_bytes(record[16..20].try_into().unwrap()) as usize;
            let class = self
                .names
                .get(ci)
                .and_then(|n| catalog.class(n))
                .context("Invalid invoke index class")?;
            let method = class
                .methods
                .get(mi)
                .context("Invalid invoke index method")?;
            visit(class, method, pc)?;
        }
        check_cancel(catalog.cancel)
    }
    pub(super) fn neighbors(
        &self,
        catalog: &Catalog<'_>,
        target: &str,
        reverse: bool,
    ) -> Result<Vec<CallSite>> {
        let hash = fingerprint(target);
        let shard = (hash as usize % SHARDS) + if reverse { SHARDS } else { 0 };
        let mut result = vec![];
        self.candidates(catalog, shard, hash, |class, method, pc| {
            let site =
                native_xrefs::call_site_at(class, method, pc)?.context("Invalid indexed invoke")?;
            let actual = if reverse {
                catalog.canonical(&site.callee)
            } else {
                site.caller.clone()
            };
            if actual == target {
                result.push(site);
            }
            Ok(())
        })?;
        Ok(result)
    }
    pub(super) fn allocators(&self, catalog: &Catalog<'_>, class: &str) -> Result<Vec<Allocation>> {
        let hash = fingerprint(class);
        let shard = 2 * SHARDS + hash as usize % SHARDS;
        let mut result = vec![];
        self.candidates(catalog, shard, hash, |owner, method, pc| {
            let allocation = native_xrefs::allocation_at(owner, method, pc)?
                .context("Invalid indexed allocation")?;
            if allocation.class == class {
                result.push(allocation);
            }
            Ok(())
        })?;
        Ok(result)
    }
}
impl Lookup for Index {
    fn neighbors(
        &self,
        catalog: &Catalog<'_>,
        method: &str,
        reverse: bool,
    ) -> Result<Vec<CallSite>> {
        Index::neighbors(self, catalog, method, reverse)
    }
    fn references_raw(&self, raw_callee: &str) -> bool {
        self.raw.contains(&fingerprint(raw_callee))
    }
    fn allocators(&self, catalog: &Catalog<'_>, class: &str) -> Result<Vec<Allocation>> {
        Index::allocators(self, catalog, class)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{allocate, class};
    use super::*;
    use std::sync::atomic::AtomicBool;
    fn fixtures() -> Vec<crate::native_dex::DexClass> {
        vec![
            class(
                "app.One",
                None,
                vec![(
                    "run",
                    vec![],
                    vec!["api.Parent.call()V", "api.Child.call()V"],
                )],
            ),
            class(
                "app.Two",
                None,
                vec![("run", vec![], vec!["api.Other.call()V"])],
            ),
            class("api.Parent", None, vec![("call", vec![], vec![])]),
            class("api.Child", Some("api.Parent"), vec![]),
        ]
    }
    #[test]
    fn index_reuses_exact_dex_sites_and_inherited_aliases() {
        let classes = fixtures();
        let cancel = AtomicBool::new(false);
        let catalog = Catalog::new(&classes, &cancel).unwrap();
        let cache = Cache::default();
        let (index, cached) = cache.get(&catalog).unwrap();
        assert!(!cached);
        let (again, cached) = cache.get(&catalog).unwrap();
        assert!(cached && Arc::ptr_eq(&index, &again));
        let hits = index
            .neighbors(&catalog, "api.Parent.call()V", true)
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].pc, 1);
        assert_eq!(hits[1].pc, 5);
        assert_eq!(hits[1].callee, "api.Child.call()V");
        assert_eq!(
            index
                .neighbors(&catalog, "api.Other.call()V", true)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            index
                .neighbors(&catalog, "app.One.run()V", false)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(cache.status()["state"], "ready");
        assert_eq!(cache.status()["scanned_classes"], 4);
        assert_eq!(cache.status()["invoke_sites"], 3);
        cancel.store(true, Ordering::Relaxed);
        assert!(
            index
                .neighbors(&catalog, "api.Parent.call()V", true)
                .is_err()
        );
    }
    #[test]
    fn shards_are_sorted_so_lookups_binary_search_their_run() {
        let mut classes = fixtures();
        // Many unrelated postings land between the first and last caller of the
        // target in scan order; sorting must still bring the run together.
        for i in 0..64 {
            let callee = format!("lib.Util{i}.helper()V");
            classes.push(class(
                &format!("app.Middle{i:02}"),
                None,
                vec![("run", vec![], vec![callee.as_str()])],
            ));
        }
        classes.push(class(
            "app.Zed",
            None,
            vec![("run", vec![], vec!["api.Parent.call()V"])],
        ));
        let cancel = AtomicBool::new(false);
        let catalog = Catalog::new(&classes, &cancel).unwrap();
        let (index, _) = Cache::default().get(&catalog).unwrap();
        for shard in 0..SHARDS * 3 {
            let bytes = fs::read(index.directory.0.join(shard.to_string())).unwrap();
            assert_eq!(bytes.len() as u64, index.lengths[shard]);
            let hashes: Vec<u64> = bytes
                .as_chunks::<RECORD>()
                .0
                .iter()
                .map(record_hash)
                .collect();
            assert!(hashes.windows(2).all(|pair| pair[0] <= pair[1]), "{shard}");
        }
        let hits = index
            .neighbors(&catalog, "api.Parent.call()V", true)
            .unwrap();
        let callers: Vec<&str> = hits.iter().map(|site| site.caller.as_str()).collect();
        assert_eq!(
            callers,
            ["app.One.run()V", "app.One.run()V", "app.Zed.run()V"]
        );
        for i in 0..64 {
            let hits = index
                .neighbors(&catalog, &format!("lib.Util{i}.helper()V"), true)
                .unwrap();
            assert_eq!(hits.len(), 1, "{i}");
            assert_eq!(hits[0].caller, format!("app.Middle{i:02}.run()V"));
        }
        assert!(
            index
                .neighbors(&catalog, "lib.Util99.helper()V", true)
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn fingerprint_candidates_are_verified_against_exact_target() {
        let classes = fixtures();
        let cancel = AtomicBool::new(false);
        let catalog = Catalog::new(&classes, &cancel).unwrap();
        let cache = Cache::default();
        let mut index = Index::build(&catalog, &cache).unwrap();
        let target = "api.Parent.call()V";
        let hash = fingerprint(target);
        let shard = hash as usize % SHARDS + SHARDS;
        // Simulate a hash collision pointing at app.Two's invoke of api.Other.
        let ci = index.names.iter().position(|s| s == "app.Two").unwrap() as u32;
        let mut bytes = Vec::new();
        bytes.extend(hash.to_le_bytes());
        bytes.extend(ci.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        fs::write(index.directory.0.join(shard.to_string()), bytes).unwrap();
        index.lengths[shard] = 20;
        assert!(index.neighbors(&catalog, target, true).unwrap().is_empty());
        fs::write(index.directory.0.join(shard.to_string()), []).unwrap();
        assert!(index.neighbors(&catalog, target, true).is_err());
    }
    #[test]
    fn waiting_for_shared_build_is_cancellable_without_blocking_progress() {
        let cache = Cache::default();
        let held = cache.index.lock().unwrap();
        let cancel = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let cache = &cache;
            let cancel = &cancel;
            let waiting = scope.spawn(move || {
                let classes = fixtures();
                let catalog = Catalog::new(&classes, cancel).unwrap();
                tx.send(()).unwrap();
                cache.get(&catalog).err().unwrap().to_string()
            });
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(cache.status()["state"], "not_built");
            cancel.store(true, Ordering::Relaxed);
            assert!(waiting.join().unwrap().contains("cancelled"));
        });
        drop(held);
        cancel.store(false, Ordering::Relaxed);
        let classes = fixtures();
        assert!(cache.get(&Catalog::new(&classes, &cancel).unwrap()).is_ok());
    }
    #[test]
    fn cancelled_build_is_retryable_and_files_follow_project_lifetime() {
        let classes = fixtures();
        let cancel = AtomicBool::new(true);
        let cache = Cache::default();
        let failed = Catalog::new(&classes, &cancel).and_then(|c| cache.get(&c));
        assert!(failed.is_err());
        cancel.store(false, Ordering::Relaxed);
        let catalog = Catalog::new(&classes, &cancel).unwrap();
        let (index, _) = cache.get(&catalog).unwrap();
        let path = index.directory.0.clone();
        assert!(path.exists());
        drop(index);
        drop(cache);
        assert!(!path.exists());
    }
    #[test]
    fn allocation_shards_and_raw_targets_are_verified_like_invokes() {
        let mut classes = fixtures();
        let mut maker = class("app.Maker", None, vec![("make", vec![], vec![])]);
        allocate(&mut maker, 0, "app.One");
        classes.push(maker);
        let cancel = AtomicBool::new(false);
        let catalog = Catalog::new(&classes, &cancel).unwrap();
        let cache = Cache::default();
        let (index, _) = cache.get(&catalog).unwrap();
        let hits = index.allocators(&catalog, "app.One").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, "app.Maker.make()V");
        assert_eq!(hits[0].class, "app.One");
        assert_eq!(hits[0].pc, 0);
        assert_eq!(hits[0].words, vec![0x0022, 0]);
        assert!(index.allocators(&catalog, "app.Two").unwrap().is_empty());
        assert!(Lookup::references_raw(&*index, "api.Child.call()V"));
        assert!(!Lookup::references_raw(&*index, "api.Parent.run()V"));
        assert_eq!(cache.status()["allocation_sites"], 1);
        assert_eq!(cache.status()["invoke_sites"], 3);
        // A colliding posting that points at another class fails verification.
        let mut forged = Index::build(&catalog, &cache).unwrap();
        let target = "app.Two";
        let hash = fingerprint(target);
        let shard = 2 * SHARDS + hash as usize % SHARDS;
        let ci = forged.names.iter().position(|s| s == "app.Maker").unwrap() as u32;
        let mut bytes = Vec::new();
        bytes.extend(hash.to_le_bytes());
        bytes.extend(ci.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        fs::write(forged.directory.0.join(shard.to_string()), bytes).unwrap();
        forged.lengths[shard] = 20;
        assert!(forged.allocators(&catalog, target).unwrap().is_empty());
        cancel.store(true, Ordering::Relaxed);
        assert!(index.allocators(&catalog, "app.One").is_err());
    }
}
