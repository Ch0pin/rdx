//! Project-owned export jobs with durable, validated continuation checkpoints.
use super::*;
use crate::package_scope::PackageScope;
use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom};

#[derive(Clone)]
struct Job {
    progress: Arc<Mutex<Value>>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
}
impl Job {
    fn wait(&self, request_cancel: &AtomicBool) -> Result<Value> {
        while !self.done.load(Ordering::Acquire) {
            if request_cancel.load(Ordering::Relaxed) {
                self.cancel.store(true, Ordering::Relaxed);
                bail!("CANCELLED");
            }
            thread::sleep(Duration::from_millis(25));
        }
        Ok(self.progress.lock().unwrap().clone())
    }
}
#[derive(Default)]
pub(super) struct Controller {
    stopped: AtomicBool,
    jobs: Mutex<BTreeMap<String, Job>>,
}
impl Controller {
    pub(super) fn cancel_all(&self) {
        self.stopped.store(true, Ordering::Release);
        for job in self.jobs.lock().unwrap().values() {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }
    pub(super) fn status(&self, id: &str, cancel: bool) -> Result<Value> {
        let jobs = self.jobs.lock().unwrap();
        let job = jobs.get(id).context("EXPORT_JOB_NOT_FOUND: jobs belong to this project session; resume an interrupted export using its out_path")?;
        if cancel {
            job.cancel.store(true, Ordering::Relaxed);
        }
        let mut result = job.progress.lock().unwrap().clone();
        result["cancel_requested"] = json!(job.cancel.load(Ordering::Relaxed));
        result["worker_finished"] = json!(job.done.load(Ordering::Acquire));
        Ok(result)
    }
    pub(super) fn start(
        &self,
        project: &LoadedProject,
        args: &Value,
        wait: Option<&AtomicBool>,
    ) -> Result<Value> {
        let mut jobs = self.jobs.lock().unwrap();
        ensure!(
            !self.stopped.load(Ordering::Acquire),
            "EXPORT_SERVICE_STOPPED"
        );
        ensure!(
            jobs.values().all(|j| j.done.load(Ordering::Acquire)),
            "EXPORT_BUSY: one export per project; poll or cancel the active job"
        );
        let mut session = Session::open(
            &project.analysis_snapshot,
            &project.project,
            args,
            &project.hash,
        )?;
        let progress = Arc::new(Mutex::new(session.state.clone()));
        let job = Job {
            progress: progress.clone(),
            cancel: Arc::new(AtomicBool::new(false)),
            done: Arc::new(AtomicBool::new(false)),
        };
        let id = session.state["job_id"].as_str().unwrap().to_owned();
        // Retain only bounded metadata; workers share the existing parsed project.
        while jobs.len() >= 8 {
            let key = jobs.keys().next().unwrap().clone();
            jobs.remove(&key);
        }
        let engine = project.analysis_snapshot.clone();
        let classes = project.project.clone();
        let path = project.path.clone();
        let metadata = project.metadata.clone();
        let worker = job.clone();
        let snapshot = session.state.clone();
        let started = thread::Builder::new()
            .name("rdx-source-export".into())
            .spawn(move || {
                let mut engine = engine.as_ref().clone();
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    session.run(
                        &mut engine,
                        &classes,
                        &worker.cancel,
                        Some(&worker.progress),
                        || {
                            let now = fs::metadata(&path)?;
                            ensure!(
                                now.len() == metadata.len()
                                    && now.modified()? == metadata.modified()?,
                                "PROJECT_FILE_CHANGED"
                            );
                            Ok(())
                        },
                    )
                }))
                .unwrap_or_else(|_| Err(anyhow::anyhow!("EXPORT_WORKER_PANICKED")));
                session.finish(outcome, &worker.cancel, Some(&worker.progress));
                drop(session);
                drop(engine);
                worker.done.store(true, Ordering::Release);
            });
        if let Err(error) = started {
            let mut failure = snapshot.clone();
            failure["status"] = json!("incomplete");
            failure["error"] = json!(format!("Cannot start export worker: {error}"));
            let out = Path::new(required(&failure, "out_path")?);
            save(&out.join("export-status.json"), &failure)?;
            save(&out.join("completion.json"), &failure)?;
            bail!("Cannot start export worker: {error}");
        }
        jobs.insert(id, job.clone());
        drop(jobs);
        if let Some(request_cancel) = wait {
            return job.wait(request_cancel);
        }
        Ok(snapshot)
    }
}

const INDEX_HEADER: &[u8] = b"descriptor\truntime_binary_name\tfile\n";

fn escape_tsv_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn write_index_row(
    writer: &mut impl Write,
    descriptor: &str,
    runtime_binary_name: &str,
    relative_file: &str,
) -> Result<()> {
    writer.write_all(escape_tsv_field(descriptor).as_bytes())?;
    writer.write_all(b"\t")?;
    writer.write_all(escape_tsv_field(runtime_binary_name).as_bytes())?;
    writer.write_all(b"\t")?;
    writer.write_all(escape_tsv_field(relative_file).as_bytes())?;
    writer.write_all(b"\n")?;
    Ok(())
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options
}
fn regular(path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "Expected a regular export file: {}",
        path.display()
    );
    Ok(())
}
fn save(path: &Path, value: &Value) -> Result<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().context("Missing export parent")?)?;
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}
fn selected<'a>(project: &'a Project, scope: &PackageScope) -> Vec<&'a String> {
    project
        .classes
        .iter()
        .filter(|n| scope.matches(n))
        .collect()
}

#[derive(Debug)]
pub(super) struct NoClasses {
    pub(super) details: Value,
}
impl std::fmt::Display for NoClasses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NO_CLASSES: No classes match package_prefix")
    }
}
impl std::error::Error for NoClasses {}

fn no_classes(engine: &NativeEngine, project: &Project, scope: &PackageScope) -> NoClasses {
    const MAX_CANDIDATES: usize = 8;
    const MAX_PACKAGE_BYTES: usize = 512;
    let package_of = |class: &str| class.rfind('.').filter(|split| *split > 0);
    let mut loaded_packages = BTreeMap::<&str, usize>::new();
    let mut default_package_classes = 0;
    for class in &project.classes {
        if let Some(split) = package_of(class) {
            *loaded_packages.entry(&class[..split]).or_default() += 1;
        } else {
            default_package_classes += 1;
        }
    }
    let matches = |prefix: &str| {
        project
            .classes
            .iter()
            .filter(|class| crate::package_scope::prefix_matches(prefix, class))
            .count()
    };
    let mut loaded: Vec<_> = loaded_packages
        .iter()
        .filter(|(prefix, _)| prefix.len() <= MAX_PACKAGE_BYTES)
        .collect();
    loaded.sort_unstable_by_key(|&(prefix, count)| (std::cmp::Reverse(*count), *prefix));
    let loaded_candidates: Vec<_> = loaded.into_iter().take(MAX_CANDIDATES)
        .map(|(prefix, count)| json!({"package_prefix":prefix,"direct_classes":count,"matching_classes":matches(prefix)}))
        .collect();

    let manifest = engine
        .read_resource_with_metadata("AndroidManifest.xml")
        .ok();
    let application_id = manifest
        .as_ref()
        .and_then(|code| crate::manifest_summary::package_name(&code.source).ok())
        .filter(|name| name.len() <= MAX_PACKAGE_BYTES);
    let components = manifest
        .as_ref()
        .and_then(|code| crate::manifest_summary::components(&code.source).ok());
    let mut component_packages = BTreeMap::<&str, usize>::new();
    if let Some(components) = &components {
        for component in components {
            for (attribute, class) in std::iter::once(("name", &component.name)).chain(
                (component.kind == "activity-alias")
                    .then_some(("targetActivity", &component.target)),
            ) {
                if let Some(split) = package_of(class)
                    && !class.starts_with(['@', '?'])
                    && split < class.len() - 1
                    && component.details.iter().any(|(key, value)| {
                        let raw = value.trim();
                        key == attribute && !raw.is_empty() && !raw.starts_with(['@', '?'])
                    })
                {
                    *component_packages.entry(&class[..split]).or_default() += 1;
                }
            }
        }
    }
    let mut manifest_scopes: Vec<_> = component_packages
        .iter()
        .filter(|(prefix, _)| prefix.len() <= MAX_PACKAGE_BYTES)
        .collect();
    manifest_scopes.sort_unstable_by_key(|&(prefix, count)| {
        (
            std::cmp::Reverse(loaded_packages.contains_key(prefix)),
            std::cmp::Reverse(*count),
            *prefix,
        )
    });
    let manifest_candidates: Vec<_> = manifest_scopes.into_iter().take(MAX_CANDIDATES)
        .map(|(prefix, count)| json!({"package_prefix":prefix,"component_class_references":count,"matching_classes":matches(prefix)}))
        .collect();
    let normalized = scope.export_identity();
    let scope_echo_omitted =
        serde_json::to_string(&normalized).is_ok_and(|text| text.len() > 16 * 1024);
    NoClasses {
        details: json!({
            "package_prefix":(!scope_echo_omitted).then_some(normalized),"scope_echo_omitted":scope_echo_omitted,
            "matching_classes":0,"loaded_classes":project.classes.len(),"default_package_classes":default_package_classes,
            "loaded_package_candidates":loaded_candidates,"loaded_package_count":loaded_packages.len(),
            "manifest_application_id":application_id,"manifest_components_available":components.is_some(),
            "manifest_component_package_candidates":manifest_candidates,"manifest_component_package_count":component_packages.len(),
            "max_candidates_per_list":MAX_CANDIDATES,
            "hint":"These are candidate scopes. Choose a package_prefix and retry. The manifest application ID can differ from the DEX class packages."
        }),
    }
}

struct Session {
    out: PathBuf,
    _lock: File,
    state: Value,
    scope: PackageScope,
}
impl Session {
    fn open(
        engine: &NativeEngine,
        project: &Project,
        args: &Value,
        apk_hash: &str,
    ) -> Result<Self> {
        let out = PathBuf::from(required(args, "out_path")?);
        ensure!(out.is_absolute(), "out_path must be absolute");
        let scope = PackageScope::for_export(&args["package_prefix"])?;
        let names = selected(project, &scope);
        if names.is_empty() {
            return Err(no_classes(engine, project, &scope).into());
        }
        let prefix = scope.export_identity();
        // Existing single-prefix status files keep their representation.
        let checkpoint_version = if prefix.is_array() { 2 } else { 1 };
        let selection_hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&names)?));
        let renderer = build_identity()["executable_sha256"].clone();
        ensure!(
            renderer.as_str().is_some_and(|s| !s.is_empty()),
            "Cannot identify the renderer executable for resumable export"
        );
        let resume = args["resume"] == true;
        if resume {
            ensure!(
                fs::symlink_metadata(&out)?.file_type().is_dir(),
                "Resume path must be a regular directory"
            );
        } else {
            discovery::check_export_parent(&out)?;
            fs::create_dir(&out)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&out, fs::Permissions::from_mode(0o700))?;
            }
        }
        let lock = options()
            .create(true)
            .truncate(false)
            .open(out.join(".export.lock"))?;
        lock.try_lock()
            .context("EXPORT_LOCKED: another worker owns this directory")?;
        let mut state = if resume {
            regular(&out.join("export-status.json"))?;
            let file = File::open(out.join("export-status.json"))?;
            ensure!(
                file.metadata()?.len() <= 65536,
                "Invalid export status size"
            );
            let state: Value = serde_json::from_reader(file)?;
            ensure!(
                state["checkpoint_version"] == checkpoint_version
                    && state["apk_sha256"] == apk_hash
                    && state["renderer_sha256"] == renderer
                    && state["package_prefix"] == prefix
                    && state["selection_hash"] == selection_hash
                    && state["total"] == names.len(),
                "EXPORT_IDENTITY_MISMATCH: resume requires the same APK, renderer and package selection"
            );
            ensure!(state["status"] != "complete", "EXPORT_ALREADY_COMPLETE");
            for key in ["next_class", "manifest_bytes", "exported", "failed"] {
                ensure!(
                    state[key].as_u64().is_some(),
                    "Invalid export checkpoint: {key}"
                );
            }
            ensure!(
                state["next_class"].as_u64().unwrap() <= names.len() as u64,
                "Invalid export cursor"
            );
            state
        } else {
            let manifest = options()
                .create_new(true)
                .open(out.join("manifest.jsonl"))?;
            manifest.sync_all()?;
            let mut index_file = options().create_new(true).open(out.join("index.tsv"))?;
            index_file.write_all(INDEX_HEADER)?;
            index_file.sync_all()?;
            json!({"checkpoint_version":checkpoint_version,"apk_sha256":apk_hash,"renderer_sha256":renderer,
                "package_prefix":prefix,"selection_hash":selection_hash,"total":names.len(),"selected":names.len(),
                "next_class":0,"manifest_bytes":0,"exported":0,"failed":0})
        };
        state["job_id"] = json!(random_id()?);
        state["instance_id"] = args["instance_id"].clone();
        state["project_id"] = args["project_id"].clone();
        state["out_path"] = json!(out);
        state["manifest_path"] = json!(out.join("manifest.jsonl"));
        state["index_path"] = json!(out.join("index.tsv"));
        state["status_path"] = json!(out.join("export-status.json"));
        state["completion_path"] = json!(out.join("completion.json"));
        state["status"] = json!("running");
        state["complete"] = json!(false);
        state["error"] = Value::Null;
        state["persistence_error"] = Value::Null;
        state["manifest_sha256"] = Value::Null;
        state["index_sha256"] = Value::Null;
        state["updated_at_unix_ms"] = json!(unix_ms());
        state["recovery"] = json!(
            "Resume with export_package_source(resume=true) and the same APK, executable, output directory and package scope. Single-prefix exports also support rdx --export-source INPUT OUTPUT --resume with the original prefix. A persisted running status without a live job marks interrupted work."
        );
        save(&out.join("export-status.json"), &state)?;
        if resume {
            // Clear a previous terminal marker for this continuation attempt.
            save(&out.join("completion.json"), &state)?;
        }
        Ok(Self {
            out,
            _lock: lock,
            state,
            scope,
        })
    }
    fn publish(&mut self, progress: Option<&Mutex<Value>>) -> Result<()> {
        self.state["updated_at_unix_ms"] = json!(unix_ms());
        save(&self.out.join("export-status.json"), &self.state)?;
        if let Some(progress) = progress {
            *progress.lock().unwrap() = self.state.clone();
        }
        Ok(())
    }
    fn run(
        &mut self,
        engine: &mut NativeEngine,
        project: &Project,
        cancel: &AtomicBool,
        progress: Option<&Mutex<Value>>,
        verify: impl Fn() -> Result<()>,
    ) -> Result<()> {
        let names = selected(project, &self.scope);
        let next = self.state["next_class"]
            .as_u64()
            .context("Invalid export cursor")? as usize;
        let manifest_path = self.out.join("manifest.jsonl");
        let index_path = self.out.join("index.tsv");
        regular(&manifest_path)?;
        if index_path.symlink_metadata().is_ok() {
            regular(&index_path)?;
        }
        let mut manifest = options().open(&manifest_path)?;
        let checkpoint = self.state["manifest_bytes"].as_u64().unwrap();
        ensure!(
            manifest.metadata()?.len() >= checkpoint,
            "EXPORT_CHECKPOINT_CORRUPT: manifest is shorter than checkpoint"
        );
        let mut temp_index = tempfile::NamedTempFile::new_in(&self.out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp_index.path(), fs::Permissions::from_mode(0o600))?;
        }
        {
            let mut staged = std::io::BufWriter::new(temp_index.as_file_mut());
            staged.write_all(INDEX_HEADER)?;
            let mut reader = BufReader::new((&mut manifest).take(checkpoint));
            let mut exported = 0;
            let mut failed = 0;
            for (i, name) in names.iter().take(next).enumerate() {
                ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
                let mut line = String::new();
                reader.by_ref().take(MAX_FRAME).read_line(&mut line)?;
                ensure!(
                    line.ends_with('\n'),
                    "EXPORT_CHECKPOINT_CORRUPT: incomplete manifest record"
                );
                let row: Value = serde_json::from_str(&line)?;
                ensure!(
                    row["class_id"] == name.as_str(),
                    "EXPORT_CHECKPOINT_CORRUPT: class order differs"
                );
                if row.get("error").is_some() {
                    failed += 1;
                } else {
                    let rel = format!("class-{i:08}.txt");
                    let path = self.out.join(&rel);
                    regular(&path)?;
                    ensure!(
                        row["source_path"] == json!(path) && row["sha256"] == digest(&path)?,
                        "EXPORT_CHECKPOINT_CORRUPT: source file changed"
                    );
                    let identity = review::class_identity(
                        engine
                            .dex_class(name)
                            .context("EXPORT_CHECKPOINT_CORRUPT: class unavailable")?,
                    );
                    ensure!(
                        row["descriptor"] == identity["descriptor"]
                            && row["runtime_binary_name"] == identity["runtime_binary_name"],
                        "EXPORT_CHECKPOINT_CORRUPT: class identity differs for {name}"
                    );
                    write_index_row(
                        &mut staged,
                        identity["descriptor"]
                            .as_str()
                            .context("Missing class descriptor")?,
                        identity["runtime_binary_name"]
                            .as_str()
                            .context("Missing runtime binary name")?,
                        &rel,
                    )?;
                    exported += 1;
                }
            }
            let mut extra = [0u8; 1];
            ensure!(
                reader.read(&mut extra)? == 0,
                "EXPORT_CHECKPOINT_CORRUPT: extra committed records"
            );
            ensure!(
                self.state["exported"] == exported && self.state["failed"] == failed,
                "EXPORT_CHECKPOINT_CORRUPT: counts differ"
            );
            staged.flush()?;
        }
        let mut index_file = temp_index.persist(&index_path).map_err(|e| e.error)?;
        index_file.seek(SeekFrom::End(0))?;
        let mut index_writer = std::io::BufWriter::new(&mut index_file);
        // Discard only the uncommitted journal tail; committed files were verified.
        manifest.set_len(checkpoint)?;
        manifest.seek(SeekFrom::Start(checkpoint))?;
        for (index, name) in names.iter().enumerate().skip(next) {
            ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
            verify()?;
            let rel = format!("class-{index:08}.txt");
            let path = self.out.join(&rel);
            let mut index_entry: Option<(String, String)> = None;
            let record = match engine.decompile_native_class_source_report(name, cancel) {
                Ok((code, coverage)) => {
                    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
                    let identity =
                        review::class_identity(engine.dex_class(name).context("SYMBOL_NOT_FOUND")?);
                    let hash = format!("{:x}", Sha256::digest(code.source.as_bytes()));
                    if path.symlink_metadata().is_ok() {
                        // A crash can publish source before its journal record. Re-render
                        // and verify exactly; never overwrite an existing source file.
                        regular(&path)?;
                        ensure!(
                            digest(&path)? == hash,
                            "EXPORT_FILE_CONFLICT: {}",
                            path.display()
                        );
                    } else {
                        let mut file = tempfile::NamedTempFile::new_in(&self.out)?;
                        file.write_all(code.source.as_bytes())?;
                        file.as_file().sync_all()?;
                        file.persist_noclobber(&path).map_err(|e| e.error)?;
                    }
                    if let (Some(desc), Some(runtime)) = (
                        identity["descriptor"].as_str(),
                        identity["runtime_binary_name"].as_str(),
                    ) {
                        index_entry = Some((desc.to_owned(), runtime.to_owned()));
                    }
                    json!({"class_id":name,"descriptor":identity["descriptor"],"runtime_binary_name":identity["runtime_binary_name"],"source_path":path,
                        "sha256":hash,"size_bytes":code.source.len(),"coverage":coverage})
                }
                Err(error) => {
                    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
                    json!({"class_id":name,"error":format!("{error:#}")})
                }
            };
            let serialized = serde_json::to_vec(&record)?;
            ensure!(
                serialized.len() < MAX_FRAME as usize - 1,
                "EXPORT_RECORD_TOO_LARGE: class coverage exceeds the resumable record budget"
            );
            manifest.write_all(&serialized)?;
            manifest.write_all(b"\n")?;
            manifest.sync_all()?;
            if let Some((desc, runtime)) = index_entry {
                write_index_row(&mut index_writer, &desc, &runtime, &rel)?;
                index_writer.flush()?;
            }
            let key = if record.get("error").is_some() {
                "failed"
            } else {
                "exported"
            };
            self.state[key] = json!(self.state[key].as_u64().unwrap() + 1);
            self.state["next_class"] = json!(index + 1);
            self.state["manifest_bytes"] = json!(manifest.stream_position()?);
            self.publish(progress)?;
        }
        drop(index_writer);
        index_file.sync_all()?;
        verify()?;
        self.state["manifest_sha256"] = json!(digest(&manifest_path)?);
        self.state["index_sha256"] = json!(digest(&index_path)?);
        Ok(())
    }
    fn finish(&mut self, result: Result<()>, cancel: &AtomicBool, progress: Option<&Mutex<Value>>) {
        let complete = result.is_ok() && self.state["failed"] == 0;
        self.state["status"] = json!(if complete {
            "complete"
        } else if cancel.load(Ordering::Relaxed) {
            "cancelled"
        } else {
            "incomplete"
        });
        self.state["complete"] = json!(complete);
        self.state["error"] = result
            .err()
            .map(|e| json!(format!("{e:#}")))
            .unwrap_or_else(|| {
                if complete {
                    Value::Null
                } else {
                    json!("Some classes could not be exported; inspect manifest error records")
                }
            });
        if let Err(error) = self
            .publish(progress)
            .and_then(|()| save(&self.out.join("completion.json"), &self.state))
        {
            self.state["status"] = json!("incomplete");
            self.state["complete"] = json!(false);
            self.state["persistence_error"] = json!(format!("{error:#}"));
        }
        if let Some(progress) = progress {
            *progress.lock().unwrap() = self.state.clone();
        }
    }
}

pub(super) fn synchronous(
    engine: &mut NativeEngine,
    project: &Project,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    let hash = digest(engine.opened_path().context("No loaded project path")?)?;
    let mut session = Session::open(engine, project, args, &hash)?;
    let result = session.run(engine, project, cancel, None, || Ok(()));
    session.finish(result, cancel, None);
    Ok(session.state)
}

/// Export directly from a CLI/library caller, with no GUI, socket or registration.
/// The same job worker and checkpoints serve both this entry point and MCP.
pub fn export_directory(
    input: &Path,
    output: &Path,
    package_prefix: &str,
    resume: bool,
    mut progress: impl FnMut(&Value),
) -> Result<Value> {
    ensure!(output.is_absolute(), "Output directory must be absolute");
    if !resume {
        discovery::check_export_parent(output)?;
    }
    let snapshot = ProjectSnapshot::open(input)?;
    let stop = Arc::new(AtomicBool::new(false));
    let loaded = LoadedProject::from_snapshot(snapshot, stop)?;
    check_project_file(&loaded)?;
    let args = json!({"out_path":output,"package_prefix":package_prefix,"resume":resume,"project_id":loaded.project_id});
    let started = loaded.exports.start(&loaded, &args, None)?;
    progress(&started);
    let id = required(&started, "job_id")?;
    let mut cancel_sent = false;
    loop {
        let cancel_now = !cancel_sent && crate::session_cache::shutdown_requested();
        if cancel_now {
            cancel_sent = true;
        }
        let state = loaded.exports.status(id, cancel_now)?;
        progress(&state);
        if state["worker_finished"] == true {
            return Ok(state);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Export tests exercise real durable file writes. Hosted Windows I/O and
    // concurrent fixture setup are not a useful 20-second performance bound.
    // Keep a finite deadlock guard, with a fresh budget for each async phase.
    const ASYNC_TEST_TIMEOUT: Duration = Duration::from_secs(120);

    fn wait_for_export(context: &str, mut poll: impl FnMut() -> Value) -> Value {
        let deadline = Instant::now() + ASYNC_TEST_TIMEOUT;
        loop {
            let state = poll();
            if state["worker_finished"] == true {
                assert_eq!(state["status"], "complete", "{context}: {state}");
                return state;
            }
            assert!(
                Instant::now() < deadline,
                "{context}: worker did not finish within {ASYNC_TEST_TIMEOUT:?}; last state: {state}"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn fixture() -> (NativeEngine, Project, String) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::default();
        let project = engine.open(&path).unwrap();
        (engine, project, digest(&path).unwrap())
    }
    #[test]
    fn cancelled_export_resumes_after_uncommitted_tail_and_orphan_source() {
        let (mut engine, project, hash) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let args = json!({"out_path":tmp.path().join("export"),"package_prefix":"","instance_id":"i","project_id":"p"});
        validate("export_package_source", &args).unwrap();
        let mut session = Session::open(&engine, &project, &args, &hash).unwrap();
        let cancel = AtomicBool::new(false);
        let visits = AtomicUsize::new(0);
        let result = session.run(&mut engine, &project, &cancel, None, || {
            if visits.fetch_add(1, Ordering::Relaxed) == 1 {
                cancel.store(true, Ordering::Relaxed);
                bail!("CANCELLED");
            }
            Ok(())
        });
        session.finish(result, &cancel, None);
        assert_eq!(session.state["status"], "cancelled");
        assert_eq!(session.state["next_class"], 1);
        let out = session.out.clone();
        let first = fs::read(out.join("class-00000000.txt")).unwrap();
        let checkpoint = session.state["manifest_bytes"].as_u64().unwrap();
        let code = engine
            .decompile_class_source_report(&project.classes[1], &AtomicBool::new(false))
            .unwrap()
            .0;
        fs::write(out.join("class-00000001.txt"), &code.source).unwrap();
        OpenOptions::new()
            .append(true)
            .open(out.join("manifest.jsonl"))
            .unwrap()
            .write_all(b"{broken uncommitted tail")
            .unwrap();
        let mut resume = args.clone();
        resume["resume"] = json!(true);
        assert!(
            Session::open(&engine, &project, &resume, &hash)
                .err()
                .unwrap()
                .to_string()
                .contains("EXPORT_LOCKED")
        );
        drop(session);
        assert!(
            Session::open(&engine, &project, &resume, "wrong-hash")
                .err()
                .unwrap()
                .to_string()
                .contains("EXPORT_IDENTITY_MISMATCH")
        );
        let mut session = Session::open(&engine, &project, &resume, &hash).unwrap();
        let cancel = AtomicBool::new(false);
        let result = session.run(&mut engine, &project, &cancel, None, || Ok(()));
        session.finish(result, &cancel, None);
        assert_eq!(session.state["status"], "complete", "{}", session.state);
        assert_eq!(session.state["exported"], project.classes.len());
        assert_eq!(fs::read(out.join("class-00000000.txt")).unwrap(), first);
        let manifest = fs::read_to_string(out.join("manifest.jsonl")).unwrap();
        assert_eq!(manifest.lines().count(), project.classes.len());
        assert!(manifest.len() as u64 > checkpoint);
        assert_eq!(
            digest(&out.join("manifest.jsonl")).unwrap(),
            session.state["manifest_sha256"]
        );
        drop(session);
        assert!(
            Session::open(&engine, &project, &resume, &hash)
                .err()
                .unwrap()
                .to_string()
                .contains("EXPORT_ALREADY_COMPLETE")
        );
    }
    #[test]
    fn resume_rejects_modified_committed_source_and_records_terminal_error() {
        let (mut engine, project, hash) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let args = json!({"out_path":tmp.path().join("export"),"package_prefix":"sample"});
        let mut session = Session::open(&engine, &project, &args, &hash).unwrap();
        let cancel = AtomicBool::new(false);
        let visits = AtomicUsize::new(0);
        let result = session.run(&mut engine, &project, &cancel, None, || {
            ensure!(
                visits.fetch_add(1, Ordering::Relaxed) < 1,
                "simulate interrupted export"
            );
            Ok(())
        });
        session.finish(result, &cancel, None);
        fs::write(session.out.join("class-00000000.txt"), "user content").unwrap();
        let out = session.out.clone();
        drop(session);
        let mut resume = args;
        resume["resume"] = json!(true);
        let result = synchronous(&mut engine, &project, &resume, &cancel).unwrap();
        assert_eq!(result["status"], "incomplete");
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("source file changed")
        );
        assert_eq!(
            fs::read_to_string(out.join("class-00000000.txt")).unwrap(),
            "user content"
        );
        let terminal: Value =
            serde_json::from_slice(&fs::read(out.join("completion.json")).unwrap()).unwrap();
        assert_eq!(terminal["status"], "incomplete");
    }
    #[test]
    fn background_job_releases_request_and_interactive_mutex() {
        let tmp = tempfile::tempdir().unwrap();
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let stop = Arc::new(AtomicBool::new(false));
        let loaded =
            LoadedProject::from_snapshot(ProjectSnapshot::open(&path).unwrap(), stop).unwrap();
        let _interactive = loaded.engine.lock().unwrap();
        let args = json!({"out_path":tmp.path().join("export"),"package_prefix":"sample","project_id":loaded.project_id,"instance_id":"i"});
        let request_cancel = AtomicBool::new(false);
        let started =
            project_request(&loaded, "export_package_source", &args, &request_cancel).unwrap();
        // Returning or timing out the initiating request must not cancel the job.
        request_cancel.store(true, Ordering::Relaxed);
        assert!(started["job_id"].is_string());
        let id = started["job_id"].as_str().unwrap();
        // _interactive remains held until completion, so the deadlock proof
        // does not depend on the runner's wall-clock speed.
        wait_for_export("export while interactive mutex is held", || {
            project_request(
                &loaded,
                "get_export_status",
                &json!({"job_id":id}),
                &AtomicBool::new(false),
            )
            .unwrap()
        });
        assert!(loaded.exports.status("missing", false).is_err());
        loaded.exports.cancel_all();
        assert!(
            loaded
                .exports
                .start(&loaded, &args, None)
                .unwrap_err()
                .to_string()
                .contains("EXPORT_SERVICE_STOPPED")
        );
    }

    #[test]
    fn package_prefix_union_deduplicates_classes_and_binds_checkpoint_scope() {
        let (mut engine, project, hash) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("union");
        let mut args = json!({"out_path":out,"package_prefix":["sample.Target.","sample.","sample.Target","sample"],
            "instance_id":"i","project_id":"p"});
        validate("export_package_source", &args).unwrap();
        let session = Session::open(&engine, &project, &args, &hash).unwrap();
        assert_eq!(session.state["checkpoint_version"], 2);
        assert_eq!(
            session.state["package_prefix"],
            json!(["sample", "sample.Target"])
        );
        assert_eq!(session.state["total"], project.classes.len());
        drop(session);

        args["resume"] = json!(true);
        args["package_prefix"] = json!("sample");
        assert!(
            Session::open(&engine, &project, &args, &hash)
                .err()
                .unwrap()
                .to_string()
                .contains("EXPORT_IDENTITY_MISMATCH")
        );
        args["package_prefix"] = json!(["sample", "sample.Target", "sample."]);
        let mut resumed = Session::open(&engine, &project, &args, &hash).unwrap();
        let cancel = AtomicBool::new(false);
        let result = resumed.run(&mut engine, &project, &cancel, None, || Ok(()));
        resumed.finish(result, &cancel, None);
        assert_eq!(resumed.state["status"], "complete", "{}", resumed.state);
        let manifest = fs::read_to_string(out.join("manifest.jsonl")).unwrap();
        let rows: Vec<Value> = manifest
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), project.classes.len());
        for (index, (row, class)) in rows.iter().zip(&project.classes).enumerate() {
            assert_eq!(row["class_id"], class.as_str());
            assert_eq!(row["descriptor"], format!("L{};", class.replace('.', "/")));
            assert_eq!(
                row["source_path"],
                json!(out.join(format!("class-{index:08}.txt")))
            );
        }

        let mut legacy = json!({"out_path":tmp.path().join("legacy"),"package_prefix":"sample."});
        let old = Session::open(&engine, &project, &legacy, &hash).unwrap();
        assert_eq!(old.state["checkpoint_version"], 1);
        assert_eq!(old.state["package_prefix"], "sample");
        drop(old);
        legacy["resume"] = json!(true);
        legacy["package_prefix"] = json!(["sample", "sample."]);
        let resumed = Session::open(&engine, &project, &legacy, &hash).unwrap();
        assert_eq!(resumed.state["checkpoint_version"], 1);
        assert_eq!(resumed.state["package_prefix"], "sample");
    }

    #[test]
    fn export_package_prefix_validation_rejects_invalid_or_empty_unions() {
        let mut args = json!({"instance_id":"i","project_id":"p","out_path":"/tmp/new-export"});
        for scope in [
            json!([]),
            json!([""]),
            json!(["."]),
            json!([42]),
            json!(vec!["sample"; 65]),
        ] {
            args["package_prefix"] = scope;
            assert!(validate("export_package_source", &args).is_err(), "{args}");
        }
        for scope in [json!(""), json!("sample."), json!(["sample", "other"])] {
            args["package_prefix"] = scope;
            validate("export_package_source", &args).unwrap();
        }
        let (engine, project, hash) = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("oversized");
        args["out_path"] = json!(out);
        args["package_prefix"] = json!(["bad, prefix"]);
        let absent = Session::open(&engine, &project, &args, &hash)
            .err()
            .unwrap()
            .to_string();
        assert!(absent.contains("No classes match package_prefix"));
        args["package_prefix"] = json!(["sample", &"z".repeat(16 * 1024)]);
        let error = validate("export_package_source", &args).unwrap_err();
        assert!(
            error.to_string().contains("16384-byte checkpoint"),
            "{error}"
        );
        assert!(Session::open(&engine, &project, &args, &hash).is_err());
        assert!(!out.exists());
    }

    #[test]
    fn legacy_scalar_export_prefixes_keep_literal_dex_matching() {
        let (engine, _, hash) = fixture();
        let project = Project {
            classes: vec![
                "obfuscated-root.X".into(),
                "sample.Has Space".into(),
                "sample.Has Space.Child".into(),
                "sample.Has Spaces".into(),
                "tk.a".into(),
            ],
            resources: vec![],
        };
        let tmp = tempfile::tempdir().unwrap();
        for prefix in ["", "...", "obfuscated-root", "sample.Has Space.."] {
            let args = json!({"package_prefix":prefix});
            let legacy: Vec<_> = project
                .classes
                .iter()
                .filter(|name| scan::package_matches(name, &args))
                .collect();
            let scope = PackageScope::for_export(&args["package_prefix"]).unwrap();
            assert_eq!(selected(&project, &scope), legacy);
        }
        let mut args = json!({"package_prefix":"sample.Has Space.","out_path":tmp.path().join("legacy-spaces")});
        let session = Session::open(&engine, &project, &args, &hash).unwrap();
        assert_eq!(session.state["checkpoint_version"], 1);
        assert_eq!(session.state["package_prefix"], "sample.Has Space");
        assert_eq!(session.state["total"], 2);
        drop(session);
        args["resume"] = json!(true);
        args["package_prefix"] = json!(["sample.Has Space", "sample.Has Space."]);
        let session = Session::open(&engine, &project, &args, &hash).unwrap();
        assert_eq!(session.state["checkpoint_version"], 1);
        assert_eq!(session.state["total"], 2);
    }

    #[test]
    fn synchronous_export_shares_worker_admission_and_forwards_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let loaded = LoadedProject::from_snapshot(
            ProjectSnapshot::open(&path).unwrap(),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let pending = Job {
            progress: Arc::new(Mutex::new(json!({"status":"running"}))),
            cancel: Arc::new(AtomicBool::new(false)),
            done: Arc::new(AtomicBool::new(false)),
        };
        // Hold an admitted job open deterministically; fixture rendering can
        // otherwise finish before the competing request reaches admission.
        loaded
            .exports
            .jobs
            .lock()
            .unwrap()
            .insert("active".into(), pending.clone());
        let out = tmp.path().join("synchronous");
        let mut args = json!({"out_path":out,"package_prefix":["sample.Caller","sample.Target"],
            "project_id":loaded.project_id,"instance_id":"i"});
        let request_cancel = AtomicBool::new(false);
        for background in [true, false] {
            args["background"] = json!(background);
            let error = project_request(&loaded, "export_package_source", &args, &request_cancel)
                .unwrap_err();
            assert!(error.to_string().contains("EXPORT_BUSY"), "{error}");
            assert!(!out.exists());
        }
        let cancelled = AtomicBool::new(true);
        assert_eq!(
            pending.wait(&cancelled).unwrap_err().to_string(),
            "CANCELLED"
        );
        assert!(pending.cancel.load(Ordering::Relaxed));
        pending.done.store(true, Ordering::Release);

        let complete =
            project_request(&loaded, "export_package_source", &args, &request_cancel).unwrap();
        assert_eq!(complete["status"], "complete", "{complete}");
        assert_eq!(complete["exported"], 2);
        assert_eq!(
            loaded
                .exports
                .status(complete["job_id"].as_str().unwrap(), false)
                .unwrap()["worker_finished"],
            true
        );
    }
    #[test]
    fn export_job_and_manifest_filters_roundtrip_over_service() {
        let tmp = tempfile::tempdir().unwrap();
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let server = Server::start_in(path, tmp.path().to_owned(), random_id().unwrap()).unwrap();
        let registration: Registration =
            serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
        let deadline = Instant::now() + ASYNC_TEST_TIMEOUT;
        loop {
            let status = server.status();
            if status.state == "Running" {
                break;
            }
            assert_ne!(status.state, "Failed", "{}", status.last_error);
            assert!(
                Instant::now() < deadline,
                "export service startup timed out: state={}, error={}",
                status.state,
                status.last_error
            );
            thread::sleep(Duration::from_millis(10));
        }
        let project = server.status().project_id;
        let args = json!({"instance_id":server.instance_id,"project_id":project,"out_path":tmp.path().join("export"),"package_prefix":"sample"});
        validate("export_package_source", &args).unwrap();
        let started = remote(&registration, "export_package_source", &args).unwrap();
        let poll = json!({"instance_id":server.instance_id,"project_id":project,"job_id":started["data"]["job_id"]});
        validate("get_export_status", &poll).unwrap();
        wait_for_export("export over service", || {
            let state = remote(&registration, "get_export_status", &poll).unwrap();
            assert_eq!(
                remote(&registration, "get_instance_info", &json!({})).unwrap()["state"],
                "Running"
            );
            state["data"].clone()
        });
        validate("cancel_export", &poll).unwrap();
        assert_eq!(
            remote(&registration, "cancel_export", &poll).unwrap()["data"]["cancel_requested"],
            true
        );
        for exported in ["true", "false", "unresolved"] {
            let args = json!({"instance_id":server.instance_id,"project_id":project,"exported_state":exported,"max_bytes":1024,"fields":"name,exported_state"});
            validate("get_manifest_components", &args).unwrap();
            let result = remote(&registration, "get_manifest_components", &args).unwrap();
            assert!(serde_json::to_vec(&result["data"]["items"]).unwrap().len() <= 1024);
            for record in result["data"]["items"].as_array().unwrap() {
                assert_eq!(
                    record["exported_state"]["effective"],
                    match exported {
                        "true" => json!(true),
                        "false" => json!(false),
                        _ => Value::Null,
                    }
                );
            }
        }
        // Verify index.tsv is exposed in completion status and matches manifest.jsonl.
        let status = remote(&registration, "get_export_status", &poll).unwrap()["data"].clone();
        let index_path = PathBuf::from(status["index_path"].as_str().unwrap());
        assert!(index_path.exists());
        assert_eq!(
            status["index_sha256"].as_str().unwrap(),
            digest(&index_path).unwrap()
        );
    }

    #[test]
    fn export_index_tsv_preserves_order_case_collisions_escaping_and_clean_resume() {
        // 1. Escape helper handles tabs, CR/LF, backslashes, spaces, and Unicode losslessly.
        assert_eq!(
            escape_tsv_field("Ldemo/Tab\tName\nLine\rEnd\\Slash Ω;"),
            "Ldemo/Tab\\tName\\nLine\\rEnd\\\\Slash Ω;"
        );

        // 2. Case-colliding classes + unusual DEX name with tab/newline/backslash/Unicode.
        let make_class = |desc: &str| crate::native_dex::DexClass {
            symbols: Arc::new(crate::native_dex::DexSymbols::default()),
            descriptor: desc.into(),
            superclass: Some("Ljava/lang/Object;".into()),
            interfaces: vec![],
            access_flags: 1,
            annotations_offset: 0,
            static_values_offset: 0,
            static_values: vec![],
            fields: vec![],
            methods: vec![],
        };
        let weird_desc = "Ldemo/Weird\tName\nLine\\Ω;";
        let weird_name = "demo.Weird\tName\nLine\\Ω";
        let classes = std::collections::BTreeMap::from([
            ("demo.Foo".into(), make_class("Ldemo/Foo;")),
            ("demo.foo".into(), make_class("Ldemo/foo;")),
            (weird_name.into(), make_class(weird_desc)),
        ]);
        let names: Vec<String> = classes.keys().cloned().collect();
        let mut engine = NativeEngine::from_test_classes(classes);
        let project = Project {
            classes: names,
            resources: vec![],
        };
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("export_cases");
        let args = json!({"out_path": out, "package_prefix": "demo"});
        let cancel = AtomicBool::new(false);

        // Interrupt after 1 class, inject duplicate/corrupt tail into index.tsv, then resume.
        let mut session = Session::open(&engine, &project, &args, "synthetic-hash").unwrap();
        let visits = AtomicUsize::new(0);
        let interrupted = session.run(&mut engine, &project, &cancel, None, || {
            if visits.fetch_add(1, Ordering::Relaxed) == 1 {
                cancel.store(true, Ordering::Relaxed);
                bail!("CANCELLED");
            }
            Ok(())
        });
        session.finish(interrupted, &cancel, None);
        assert_eq!(session.state["status"], "cancelled");
        assert_eq!(session.state["next_class"], 1);
        assert_eq!(session.state["index_path"], json!(out.join("index.tsv")));
        drop(session);

        // Corrupt index.tsv with stale/duplicate rows and a partial manifest tail before resuming.
        OpenOptions::new()
            .append(true)
            .open(out.join("index.tsv"))
            .unwrap()
            .write_all(b"Ldemo/Foo;\tdemo.Foo\tclass-00000000.txt\nLstale/Bogus;\tstale.Bogus\tclass-00009999.txt\n")
            .unwrap();
        OpenOptions::new()
            .append(true)
            .open(out.join("manifest.jsonl"))
            .unwrap()
            .write_all(b"{uncommitted tail")
            .unwrap();

        let mut resume = args.clone();
        resume["resume"] = json!(true);
        let mut resumed = Session::open(&engine, &project, &resume, "synthetic-hash").unwrap();
        let cancel2 = AtomicBool::new(false);
        let finished = resumed.run(&mut engine, &project, &cancel2, None, || Ok(()));
        resumed.finish(finished, &cancel2, None);
        assert_eq!(resumed.state["status"], "complete", "{}", resumed.state);

        // Check completion.json and export-status.json both carry index_path and index_sha256.
        let index_path = out.join("index.tsv");
        let expected_sha = digest(&index_path).unwrap();
        assert_eq!(resumed.state["index_path"], json!(&index_path));
        assert_eq!(resumed.state["index_sha256"], json!(&expected_sha));
        let completion: Value =
            serde_json::from_slice(&fs::read(out.join("completion.json")).unwrap()).unwrap();
        assert_eq!(completion["index_path"], json!(&index_path));
        assert_eq!(completion["index_sha256"], json!(&expected_sha));

        // Verify exact TSV header, deterministic order matching manifest.jsonl,
        // relative numbered filenames for case collisions, and escaped weird DEX name.
        let manifest_rows: Vec<Value> = fs::read_to_string(out.join("manifest.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let tsv = fs::read_to_string(&index_path).unwrap();
        let tsv_lines: Vec<&str> = tsv.lines().collect();
        assert_eq!(tsv_lines[0], "descriptor\truntime_binary_name\tfile");
        assert_eq!(tsv_lines.len(), manifest_rows.len() + 1);
        assert_eq!(manifest_rows.len(), 3);

        let mut seen_files = std::collections::HashSet::new();
        for (idx, (row, tsv_line)) in manifest_rows.iter().zip(&tsv_lines[1..]).enumerate() {
            let cols: Vec<&str> = tsv_line.split('\t').collect();
            assert_eq!(cols.len(), 3, "row {idx} broke 3-column TSV: {tsv_line:?}");
            assert_eq!(
                cols[0],
                escape_tsv_field(row["descriptor"].as_str().unwrap())
            );
            assert_eq!(
                cols[1],
                escape_tsv_field(row["runtime_binary_name"].as_str().unwrap())
            );
            let expected_rel = format!("class-{idx:08}.txt");
            assert_eq!(cols[2], expected_rel);
            assert!(
                !cols[2].contains('/') && !cols[2].contains('\\'),
                "filename must be relative: {}",
                cols[2]
            );
            assert!(seen_files.insert(cols[2].to_owned()));
            assert!(out.join(cols[2]).exists());
        }
        assert!(tsv.contains("Ldemo/Foo;\tdemo.Foo\t"));
        assert!(tsv.contains("Ldemo/foo;\tdemo.foo\t"));
        assert!(tsv.contains("Ldemo/Weird\\tName\\nLine\\\\Ω;\tdemo.Weird\\tName\\nLine\\\\Ω\t"));
        assert!(!tsv.contains("stale.Bogus"));
    }
}
