//! Local authenticated GUI service and stdio MCP gateway.
use crate::engine::{DecompilerEngine, NativeEngine, Project};
use crate::load_limits::LoadLimits;
use crate::project_snapshot::ProjectSnapshot;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
#[path = "mcp_chooser.rs"]
mod chooser;
#[path = "mcp_discovery.rs"]
mod discovery;
#[path = "mcp_exports.rs"]
mod exports;
pub use exports::export_directory;
#[path = "mcp_budget.rs"]
mod budget;
#[path = "mcp_dex_summary.rs"]
mod dex_summary;
#[path = "mcp_feedback.rs"]
mod feedback;
#[path = "mcp_instance_discovery.rs"]
mod instance_discovery;
#[path = "mcp_registry.rs"]
mod instance_registry;
#[path = "mcp_literals.rs"]
mod literals;
#[path = "mcp_method_search.rs"]
mod method_search;
#[path = "mcp_navigation.rs"]
mod navigation;
#[path = "mcp_review.rs"]
mod review;
#[path = "mcp_scan.rs"]
mod scan;
#[path = "mcp_socket.rs"]
mod socket;
#[path = "mcp_source_jobs.rs"]
mod source_jobs;
#[path = "mcp_source_search.rs"]
mod source_search;
#[path = "mcp_xml.rs"]
mod xml_discovery;

const MAX_FRAME: u64 = 8 * 1024 * 1024;

fn random_id() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("Random source: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn digest(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut bytes = [0u8; 65536];
    loop {
        let n = file.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}
fn registry() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("HOME"))
        .context("Cannot locate user directory")?;
    let dir = PathBuf::from(base).join(".rdx/mcp");
    fs::create_dir_all(&dir)?;
    ensure!(
        !fs::symlink_metadata(&dir)?.file_type().is_symlink(),
        "Registry must not be a symlink"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}
fn private_write(path: &Path, value: &Value) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    serde_json::to_writer(&mut file, value)?;
    file.flush()?;
    Ok(())
}
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum InstanceMode {
    Gui,
    Headless,
    #[default]
    Unknown,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Registration {
    instance_id: String,
    address: SocketAddr,
    token: String,
    #[serde(default)]
    owner_pid: Option<u32>,
    #[serde(default)]
    apk_path: Option<PathBuf>,
    #[serde(default)]
    registered_at_unix_ms: Option<u64>,
    #[serde(default)]
    instance_mode: InstanceMode,
}
#[derive(Default, Clone)]
pub struct Status {
    pub load_profile: LoadLimits,
    pub state: String,
    pub project_id: String,
    pub apk_sha256: String,
    pub package_selection: String,
    pub package_name: String,
    pub requests: u64,
    pub active: String,
    pub last_error: String,
    pub last_error_tool: String,
    pub last_error_class_id: String,
    pub active_requests: usize,
    pub literal_index: Value,
}
struct RequestWatch {
    stream: TcpStream,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    parsed: Arc<AtomicBool>,
    started: Instant,
}
struct LoadedProject {
    engine: Mutex<NativeEngine>,
    analysis_snapshot: Arc<NativeEngine>,
    project: Arc<Project>,
    path: PathBuf,
    hash: String,
    project_id: String,
    metadata: fs::Metadata,
    package_name: String,
    package_selection: String,
    literals: literals::Controller,
    exports: exports::Controller,
    source_jobs: Arc<source_jobs::Controller>,
    plugins: Arc<crate::plugin_analysis::Controller>,
}
impl LoadedProject {
    fn from_snapshot(snapshot: ProjectSnapshot, stop: Arc<AtomicBool>) -> Result<Self> {
        let ProjectSnapshot {
            engine,
            project,
            identity,
        } = snapshot;
        let package_name = engine
            .read_resource_with_metadata("AndroidManifest.xml")
            .ok()
            .and_then(|r| crate::manifest_summary::package_name(&r.source).ok())
            .unwrap_or_default();
        let package_selection = engine
            .prepared_container()
            .and_then(|source| source.selection_summary().map(str::to_owned))
            .unwrap_or_default();
        let analysis_snapshot = Arc::new(engine.clone());
        let literals = literals::Controller::new(analysis_snapshot.clone(), project.clone(), stop);
        Ok(Self {
            engine: Mutex::new(engine),
            analysis_snapshot,
            project,
            path: identity.path.clone(),
            hash: identity.hash.clone(),
            metadata: identity.metadata.clone(),
            project_id: random_id()?,
            package_name,
            package_selection,
            literals,
            exports: exports::Controller::default(),
            source_jobs: Arc::default(),
            plugins: Arc::default(),
        })
    }
}
struct CompletedRequest(Arc<AtomicBool>);
impl Drop for CompletedRequest {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
struct WorkSlot {
    slots: Arc<AtomicUsize>,
    status: Arc<Mutex<Status>>,
}
impl Drop for WorkSlot {
    fn drop(&mut self) {
        self.slots.fetch_sub(1, Ordering::Relaxed);
        let mut status = self.status.lock().unwrap();
        status.active_requests = status.active_requests.saturating_sub(1);
        status.active = if status.active_requests == 0 {
            String::new()
        } else {
            format!("{} active requests", status.active_requests)
        };
    }
}
pub struct Server {
    pub plugins: Arc<crate::plugin_analysis::Controller>,
    pub instance_id: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RequestWatch>>>,
    literals: Arc<Mutex<Option<literals::Controller>>>,
    source_jobs: Arc<source_jobs::Controller>,
    status: Arc<Mutex<Status>>,
    registration: PathBuf,
}
impl Server {
    pub fn start(path: PathBuf) -> Result<Self> {
        let instance_id = std::env::var("RDX_MCP_INSTANCE")
            .ok()
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or(random_id()?);
        Self::start_in(path, registry()?, instance_id)
    }
    /// Serve the GUI's immutable loaded project without parsing another copy.
    pub fn start_shared(snapshot: ProjectSnapshot) -> Result<Self> {
        let instance_id = std::env::var("RDX_MCP_INSTANCE")
            .ok()
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or(random_id()?);
        Self::start_shared_in(snapshot, registry()?, instance_id)
    }
    pub fn start_shared_plugins(
        snapshot: ProjectSnapshot,
        plugins: Arc<crate::plugin_analysis::Controller>,
    ) -> Result<Self> {
        Self::start_source(
            snapshot.identity.path.clone(),
            registry()?,
            random_id()?,
            snapshot.engine().load_limits(),
            Some(snapshot),
            plugins,
        )
    }
    fn start_shared_in(
        snapshot: ProjectSnapshot,
        directory: PathBuf,
        instance_id: String,
    ) -> Result<Self> {
        Self::start_source(
            snapshot.identity.path.clone(),
            directory,
            instance_id,
            snapshot.engine().load_limits(),
            Some(snapshot),
            Arc::default(),
        )
    }
    fn start_in(path: PathBuf, directory: PathBuf, instance_id: String) -> Result<Self> {
        Self::start_with_limits_in(path, directory, instance_id, LoadLimits::Standard)
    }
    fn start_with_limits_in(
        path: PathBuf,
        directory: PathBuf,
        instance_id: String,
        limits: LoadLimits,
    ) -> Result<Self> {
        Self::start_source(path, directory, instance_id, limits, None, Arc::default())
    }
    fn start_source(
        path: PathBuf,
        directory: PathBuf,
        instance_id: String,
        limits: LoadLimits,
        snapshot: Option<ProjectSnapshot>,
        plugins: Arc<crate::plugin_analysis::Controller>,
    ) -> Result<Self> {
        let path = path.canonicalize().context("Cannot resolve APK path")?;
        let build = build_identity();
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let registration = directory.join(format!("{instance_id}.json"));
        let instance_mode = if snapshot.is_some() {
            InstanceMode::Gui
        } else {
            InstanceMode::Headless
        };
        let entry = Registration {
            instance_id: instance_id.clone(),
            address: listener.local_addr()?,
            token: random_id()?,
            owner_pid: Some(std::process::id()),
            apk_path: Some(path.clone()),
            registered_at_unix_ms: Some(unix_ms()),
            instance_mode,
        };
        private_write(&registration, &serde_json::to_value(&entry)?)?;
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::<RequestWatch>::new()));
        let index = Arc::new(Mutex::new(None::<literals::Controller>));
        let source_jobs = Arc::new(source_jobs::Controller::default());
        let loaded_source_jobs = source_jobs.clone();
        let status = Arc::new(Mutex::new(Status {
            state: "Loading".into(),
            load_profile: limits,
            ..Default::default()
        }));
        let (stopped, shared, watched, index_handle) = (
            stop.clone(),
            status.clone(),
            requests.clone(),
            index.clone(),
        );
        let loaded_plugins = plugins.clone();
        thread::spawn(move || {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let loading_path = path.clone();
            let loading_stop = stopped.clone();
            thread::spawn(move || {
                let loaded = (|| -> Result<_> {
                    let snapshot = match snapshot {
                        Some(snapshot) => {
                            snapshot.verify_current()?;
                            snapshot
                        }
                        None => ProjectSnapshot::open_with_limits(&loading_path, limits)?,
                    };
                    let mut loaded = LoadedProject::from_snapshot(snapshot, loading_stop)?;
                    loaded.plugins = loaded_plugins;
                    loaded.source_jobs = loaded_source_jobs;
                    Ok(Arc::new(loaded))
                })();
                let _ = tx.send(loaded);
            });
            let mut loaded: Option<Arc<LoadedProject>> = None;
            let slots = Arc::new(AtomicUsize::new(0));
            let entry = Arc::new(entry);
            while !stopped.load(Ordering::Relaxed) {
                if let Ok(result) = rx.try_recv() {
                    match result {
                        Ok(data) => {
                            let mut status = shared.lock().unwrap();
                            status.state = "Running".into();
                            status.package_name = data.package_name.clone();
                            status.project_id = data.project_id.clone();
                            status.apk_sha256 = data.hash.clone();
                            status.package_selection = data.package_selection.clone();
                            *index_handle.lock().unwrap() = Some(data.literals.clone());
                            loaded = Some(data);
                        }
                        Err(error) => {
                            let mut status = shared.lock().unwrap();
                            status.state = "Failed".into();
                            status.last_error = format!("{error:#}");
                        }
                    }
                }
                poll_requests(&watched);
                if let Some(project) = &loaded {
                    shared.lock().unwrap().literal_index = project.literals.status();
                }
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => break,
                };
                // Parsing also runs outside the listener: a partial frame cannot
                // prevent health traffic from reaching its reserved fast path.
                if watched.lock().unwrap().len() >= 32 {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    continue;
                }
                let peer = match stream.try_clone() {
                    Ok(peer) => peer,
                    Err(_) => continue,
                };
                let (cancel, done, parsed) = (
                    Arc::new(AtomicBool::new(false)),
                    Arc::new(AtomicBool::new(false)),
                    Arc::new(AtomicBool::new(false)),
                );
                watched.lock().unwrap().push(RequestWatch {
                    stream: peer,
                    cancel: cancel.clone(),
                    done: done.clone(),
                    parsed: parsed.clone(),
                    started: Instant::now(),
                });
                let (entry, loaded, status, stop, slots, build, path) = (
                    entry.clone(),
                    loaded.clone(),
                    shared.clone(),
                    stopped.clone(),
                    slots.clone(),
                    build.clone(),
                    path.clone(),
                );
                thread::spawn(move || {
                    let _completed = CompletedRequest(done);
                    let mut context = None;
                    let response = (|| -> Result<Value> {
                        configure_stream(&stream)?;
                        let request = read_frame(&mut BufReader::new(&mut stream))?
                            .context("Empty request")?;
                        ensure!(
                            request["token"].as_str() == Some(&entry.token),
                            "Unauthorized"
                        );
                        ensure!(
                            request["instance_id"].as_str() == Some(&entry.instance_id),
                            "INSTANCE_NOT_FOUND"
                        );
                        parsed.store(true, Ordering::Relaxed);
                        ensure!(
                            !stop.load(Ordering::Relaxed) && !cancel.load(Ordering::Relaxed),
                            "CANCELLED"
                        );
                        let name = request["name"].as_str().context("Missing tool")?;
                        if name == "get_instance_info" {
                            let s = status.lock().unwrap();
                            return Ok(
                                json!({"instance_id":entry.instance_id,"project_id":s.project_id,"state":s.state,
                                "instance_mode":entry.instance_mode,"apk_path":path,"load_profile":s.load_profile.name(),"retained_dex_limit_bytes":s.load_profile.retained_bytes(),"apk_sha256":s.apk_sha256,"package_selection":s.package_selection,"package_name":s.package_name,
                                "invoke_index":loaded.as_ref().map(|project|project.analysis_snapshot.invoke_index.status()),
                                "source_search_jobs":loaded.as_ref().map(|project|project.source_jobs.summaries()),
                                "literal_index":loaded.as_ref().map(|project| project.literals.status()).unwrap_or_else(|| s.literal_index.clone()),"active_requests":s.active_requests,
                                "error":if s.state == "Failed" {s.last_error.as_str()} else {""},
                                "last_request_error":if s.last_error.is_empty() || s.state == "Failed" {Value::Null} else {json!({"message":s.last_error,"tool":s.last_error_tool,"requested_class_id":s.last_error_class_id})},"build":build}),
                            );
                        }
                        let project = loaded.as_ref().context("PROJECT_NOT_READY")?;
                        let args = &request["arguments"];
                        context = Some((
                            name.to_owned(),
                            args["class_id"]
                                .as_str()
                                .or_else(|| args["class_name"].as_str())
                                .unwrap_or("")
                                .to_owned(),
                        ));
                        ensure!(
                            args["project_id"].as_str() == Some(&project.project_id),
                            "PROJECT_CHANGED"
                        );
                        validate(name, args)?;
                        // Job controls cannot be starved by eight long-running work requests.
                        if source_jobs::is_control(name) {
                            let result = project_request(project, name, args, &cancel);
                            if stop.load(Ordering::Relaxed) {
                                cancel_project_work(project, entry.instance_mode);
                                bail!("CANCELLED");
                            }
                            let data = result?;
                            return Ok(
                                json!({"identity":{"instance_id":entry.instance_id,"project_id":project.project_id,"apk_path":project.path,
                                "apk_sha256":project.hash,"package_selection":project.package_selection},"data":data}),
                            );
                        }
                        let mut active = slots.load(Ordering::Relaxed);
                        loop {
                            ensure!(
                                active < 8,
                                "INSTANCE_BUSY: 8 active operations; retry the query"
                            );
                            match slots.compare_exchange_weak(
                                active,
                                active + 1,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => break,
                                Err(current) => active = current,
                            }
                        }
                        {
                            let mut s = status.lock().unwrap();
                            s.active_requests += 1;
                            s.active = name.into();
                            s.requests += 1;
                        }
                        let _slot = WorkSlot {
                            slots,
                            status: status.clone(),
                        };
                        let result = project_request(project, name, args, &cancel);
                        // A request admitted just before close may have started
                        // a background job after the initial cancellation pass.
                        if stop.load(Ordering::Relaxed) {
                            cancel_project_work(project, entry.instance_mode);
                            bail!("CANCELLED");
                        }
                        let data = result?;
                        ensure!(
                            !stop.load(Ordering::Relaxed) && !cancel.load(Ordering::Relaxed),
                            "CANCELLED"
                        );
                        Ok(
                            json!({"identity":{"instance_id":entry.instance_id,"project_id":project.project_id,"apk_path":project.path,
                            "apk_sha256":project.hash,"package_selection":project.package_selection},"data":data}),
                        )
                    })();
                    {
                        let mut status = status.lock().unwrap();
                        if let Err(error) = &response {
                            status.last_error = format!("{error:#}");
                            let (tool, class) = context.clone().unwrap_or_default();
                            status.last_error_tool = tool;
                            status.last_error_class_id = class;
                        } else if context.is_some() {
                            status.last_error.clear();
                            status.last_error_tool.clear();
                            status.last_error_class_id.clear();
                        }
                    }
                    let response = match response {
                        Ok(result) => json!({"result":result}),
                        Err(error) => {
                            let mut frame = json!({"error":format!("{error:#}")});
                            if let Some(empty) = error.downcast_ref::<exports::NoClasses>() {
                                frame["error_details"] =
                                    json!({"code":"NO_CLASSES","details":empty.details});
                            }
                            frame
                        }
                    };
                    if let Err(error) = write_response(&mut stream, &response) {
                        status.lock().unwrap().last_error = format!("Transport write: {error:#}");
                    }
                });
            }
            for request in watched.lock().unwrap().iter() {
                request.cancel.store(true, Ordering::Relaxed);
            }
            if let Some(project) = loaded {
                cancel_project_work(&project, entry.instance_mode);
            }
        });
        Ok(Self {
            plugins,
            instance_id,
            stop,
            requests,
            literals: index,
            source_jobs,
            status,
            registration,
        })
    }
    pub fn cancel_request(&self) {
        for request in self.requests.lock().unwrap().iter() {
            request.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(index) = self.literals.lock().unwrap().as_ref() {
            index.cancel();
        }
    }
    pub fn status(&self) -> Status {
        self.status.lock().unwrap().clone()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.source_jobs.cancel_all();
        for request in self.requests.lock().unwrap().iter() {
            request.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(index) = self.literals.lock().unwrap().as_ref() {
            index.cancel();
        }
        let _ = fs::remove_file(&self.registration);
    }
}
fn cancel_project_work(project: &LoadedProject, mode: InstanceMode) {
    project.literals.cancel();
    project.exports.cancel_all();
    project.source_jobs.cancel_all();
    if mode == InstanceMode::Headless {
        project.plugins.cancel_all();
    }
}

fn poll_requests(requests: &Mutex<Vec<RequestWatch>>) {
    requests.lock().unwrap().retain(|request| {
        if request.done.load(Ordering::Relaxed) {
            return false;
        }
        if request.started.elapsed() >= Duration::from_secs(120) {
            request.cancel.store(true, Ordering::Relaxed);
        }
        if request.parsed.load(Ordering::Relaxed) {
            // Never wait for an idle peer on the listener thread. Cloned
            // sockets retain blocking mode so response writes can finish.
            match socket::readable(&request.stream) {
                Ok(false) => return true,
                Ok(true) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => return true,
                Err(_) => {
                    request.cancel.store(true, Ordering::Relaxed);
                    return true;
                }
            }
            let mut byte = [0];
            match request.stream.peek(&mut byte) {
                Ok(0) => request.cancel.store(true, Ordering::Relaxed),
                Err(error)
                    if !matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    request.cancel.store(true, Ordering::Relaxed)
                }
                _ => {}
            }
        }
        true
    });
}

fn project_request(
    project: &LoadedProject,
    name: &str,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    let normalized = feedback::aliases(name, args)?;
    let args = &normalized;
    if name == "list_analysis_plugins" {
        if args["refresh"] == true {
            project.plugins.refresh();
        }
        return Ok(project.plugins.list());
    }
    if name == "run_plugin_analysis" {
        check_project_file(project)?;
        return project.plugins.start_with_class(
            ProjectSnapshot {
                engine: project.analysis_snapshot.as_ref().clone(),
                project: project.project.clone(),
                identity: Arc::new(crate::project_snapshot::InputIdentity {
                    path: project.path.clone(),
                    hash: project.hash.clone(),
                    metadata: project.metadata.clone(),
                }),
            },
            required(args, "plugin_id")?,
            args.get("arguments").cloned().unwrap_or_else(|| json!({})),
            args["class_id"].as_str(),
        );
    }
    if matches!(name, "get_plugin_analysis" | "cancel_plugin_analysis") {
        check_project_file(project)?;
        return project.plugins.get(
            required(args, "analysis_id")?,
            &project.hash,
            args["offset"].as_u64().unwrap_or(0) as usize,
            args["limit"].as_u64().unwrap_or(25) as usize,
            name == "cancel_plugin_analysis",
        );
    }
    match name {
        "start_source_search" => {
            ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
            check_project_file(project)?;
            return project.source_jobs.start(project, args);
        }
        "get_source_search_status" | "cancel_source_search" => {
            return project
                .source_jobs
                .status(required(args, "job_id")?, name == "cancel_source_search");
        }
        "get_source_search_results" => {
            return project.source_jobs.results(required(args, "job_id")?, args);
        }
        "release_source_search" => return project.source_jobs.release(required(args, "job_id")?),
        _ => {}
    }
    if name == "get_export_status" || name == "cancel_export" {
        return project
            .exports
            .status(required(args, "job_id")?, name == "cancel_export");
    }
    let _interactive = project.analysis_snapshot.search_index().begin_interactive();
    if name == "export_package_source" {
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        check_project_file(project)?;
        let wait = (args["background"] == false).then_some(cancel);
        return project.exports.start(project, args, wait);
    }
    if matches!(
        name,
        "get_android_manifest"
            | "export_source"
            | "get_resource_file"
            | "get_manifest_summary"
            | "get_manifest_components"
            | "find_string_references"
            | "find_field_references"
            | "get_lambda_branch"
            | "resolve_switch_case_callers"
            | "find_network_stacks"
            | "find_config_key_consumers"
            | "find_instantiations"
            | "find_integer_references"
            | "find_annotation_usages"
            | "get_resource_value"
            | "find_type_references"
            | "search_kotlin_metadata"
            | "search_resource_xml"
            | "list_nav_deeplinks"
            | "find_layout_references"
            | "find_webview_chooser_flows"
            | "search_resources"
    ) {
        check_project_file(project)?;
    }
    if name == "find_string_references" {
        if args["search_mode"] == "streaming" {
            let result = scan::literals(&project.analysis_snapshot, &project.project, args, cancel);
            check_project_file(project)?;
            return result;
        }
        let result = project.literals.search(args, cancel);
        check_project_file(project)?;
        return result;
    }
    if name == "search_code" && args["mode"] == "identifiers" {
        check_project_file(project)?;
        let mut result = project.analysis_snapshot.search_identifiers(args, cancel)?;
        feedback::class_literal_hint(&mut result, args);
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        check_project_file(project)?;
        return Ok(result);
    }
    // DEX and request-local source queries bypass the interactive engine mutex.
    if matches!(
        name,
        "search_code"
            | "search_method_source"
            | "search_class_source"
            | "get_call_graph"
            | "get_call_graph_batch"
            | "get_hook_targets"
            | "get_guard_summary"
            | "resolve_reference"
            | "find_field_references"
            | "get_lambda_branch"
            | "resolve_switch_case_callers"
            | "find_network_stacks"
            | "find_config_key_consumers"
            | "find_instantiations"
            | "find_integer_references"
            | "find_annotation_usages"
            | "get_resource_value"
            | "find_type_references"
            | "search_kotlin_metadata"
            | "search_resource_xml"
            | "list_nav_deeplinks"
            | "find_layout_references"
            | "find_webview_chooser_flows"
            | "search_resources"
            | "find_implementations"
            | "find_direct_subclasses"
            | "get_class_hierarchy"
    ) {
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        check_project_file(project)?;
        let mut snapshot = project.analysis_snapshot.as_ref().clone();
        let result = dispatch(&mut snapshot, &project.project, name, args, cancel)?;
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        check_project_file(project)?;
        return Ok(result);
    }
    let mut engine = loop {
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        match project.engine.try_lock() {
            Ok(engine) => break engine,
            Err(std::sync::TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(5)),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                bail!("ENGINE_UNAVAILABLE: restart the server")
            }
        }
    };
    if name == "export_source" {
        let result = review::export(
            &mut engine,
            &project.project,
            args,
            cancel,
            Some(json!({"apk_path":project.path,"apk_sha256":project.hash})),
        )?;
        check_project_file(project)?;
        return Ok(result);
    }
    if name == "get_manifest_components" {
        let result = manifest_components(&mut engine, args, cancel)?;
        check_project_file(project)?;
        Ok(result)
    } else if name == "get_manifest_summary" {
        let xml = engine
            .read_resource_with_metadata("AndroidManifest.xml")?
            .source;
        let mut result = if manifest_filtered(args) {
            let mut records =
                crate::manifest_summary::query_resolved(&xml, args, engine.resource_table(), false)
                    .map_err(anyhow::Error::msg)?;
            if args.get("exported_state").is_some() {
                records.retain(|record| {
                    record["record_type"] == "component"
                        && crate::manifest_summary::exported_matches(record, args)
                });
            }
            crate::manifest_summary::project_records(&mut records, args);
            let hash = crate::engine::source_identity(&serde_json::to_string(&records)?);
            let mut result = if args["format"] == "counts" {
                crate::manifest_summary::record_counts(&records)
            } else {
                let mut result = page(records, args)?;
                result["format"] = json!("records");
                result["offset_unit"] = json!("matching records");
                result
            };
            result["source_hash"] = json!(hash);
            result
        } else {
            let mut summary = crate::manifest_summary::render(
                &xml,
                &project.path,
                &project.hash,
                engine.resource_table(),
            )
            .map_err(anyhow::Error::msg)?;
            if args["format"] == "exposure" {
                summary =
                    crate::manifest_summary::exposure(&xml, engine.resource_table(), &summary)
                        .map_err(anyhow::Error::msg)?;
            }
            text_page(
                summary,
                args,
                if args["format"] == "exposure" {
                    "exposure"
                } else {
                    "markdown"
                },
            )?
        };
        result["analysis"] = json!(
            "Manifest declarations only; exported does not establish runtime callback reachability or authorization."
        );
        let resolved = crate::manifest_summary::resolved_xml(&xml, engine.resource_table())
            .map_err(anyhow::Error::msg)?
            .0;
        result["coverage"] =
            crate::manifest_summary::component_coverage(&resolved).map_err(anyhow::Error::msg)?;
        feedback::route_hints(&mut result, &resolved, args, false, cancel)?;
        result["coverage"]["excludes_non_exported"] = json!(false);
        result["coverage"]["filters"] = component_filters(args);
        Ok(result)
    } else {
        dispatch(&mut engine, &project.project, name, args, cancel)
    }
}
fn component_filters(args: &Value) -> Value {
    let mut filters = serde_json::Map::new();
    for key in [
        "class_name",
        "exported_state",
        "match_mode",
        "route_match_mode",
        "component",
        "component_type",
        "permission",
        "query",
        "host",
        "scheme",
        "path",
    ] {
        if let Some(value) = args.get(key) {
            filters.insert(key.into(), value.clone());
        }
    }
    filters.insert(
        "effective_matching".into(),
        crate::manifest_summary::effective_matching(args),
    );
    Value::Object(filters)
}

fn check_project_file(project: &LoadedProject) -> Result<()> {
    let identity = fs::metadata(&project.path).and_then(|current| {
        Ok(current.len() == project.metadata.len()
            && current.modified()? == project.metadata.modified()?)
    });
    match identity {
        Ok(true) => Ok(()),
        Ok(false) => {
            project.literals.invalidate();
            bail!("PROJECT_CHANGED: APK changed on disk; restart the server");
        }
        Err(error) => {
            project.literals.invalidate();
            bail!(
                "PROJECT_CHANGED: APK identity is unavailable on disk; restart the server: {error}"
            );
        }
    }
}

fn configure_stream(stream: &TcpStream) -> Result<()> {
    // BSD sockets can inherit the listener's nonblocking mode. Framed I/O uses
    // blocking reads/writes with deadlines, including responses larger than the
    // socket send buffer.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(())
}
fn read_frame(reader: &mut impl BufRead) -> Result<Option<Value>> {
    let mut line = String::new();
    let n = reader.take(MAX_FRAME + 1).read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    ensure!(
        n as u64 <= MAX_FRAME && line.ends_with('\n'),
        "Invalid or oversized frame: received {n} bytes (limit {MAX_FRAME}), newline terminated: {}",
        line.ends_with('\n')
    );
    Ok(Some(serde_json::from_str(&line)?))
}
fn write_frame(writer: &mut impl Write, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() as u64 > MAX_FRAME {
        bail!("Response exceeds 8 MiB; request a smaller page");
    }
    writer.write_all(&bytes)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}
/// Keep both GUI and stdio transports alive when a result is too large.
fn write_response(writer: &mut impl Write, value: &Value) -> Result<()> {
    if serde_json::to_vec(value)?.len() as u64 + 1 > MAX_FRAME {
        let message = "RESPONSE_TOO_LARGE: request a smaller page or narrower filter";
        let error = if value.get("jsonrpc").is_some() {
            json!({"jsonrpc":"2.0","id":value["id"],"result":{
                "content":[{"type":"text","text":message}],"isError":true}})
        } else {
            json!({"error":message})
        };
        return write_frame(writer, &error);
    }
    write_frame(writer, value)
}

fn required<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("Missing {k}"))
}
fn package_prefix_schema() -> Value {
    json!({"type":["string","array"],"items":{"type":"string","minLength":1},"maxItems":64,
        "description":"Package or class prefix matched at '.' boundaries, an array of such prefixes combined with OR, or the pseudo-prefix \"obfuscated-root\" (default-package classes and classes whose package segments are all at most three characters, such as wr.b$a or tk.a). Trailing dots are ignored."})
}
fn page(items: Vec<Value>, args: &Value) -> Result<Value> {
    let offset = args["offset"].as_u64().unwrap_or(0) as usize;
    let limit = args["limit"].as_u64().unwrap_or(100) as usize;
    ensure!((1..=500).contains(&limit), "limit must be 1..500");
    ensure!(offset <= items.len(), "Invalid offset");
    let end = offset.saturating_add(limit).min(items.len());
    Ok(
        json!({"items":items[offset..end],"total":items.len(),"next_offset":(end<items.len()).then_some(end)}),
    )
}
const MAX_TEXT_PAGE_CHARS: usize = 128000;

fn text_page(text: String, args: &Value, format: &str) -> Result<Value> {
    if args.get("line_start").is_some() || args.get("line_end").is_some() {
        return text_line_range(text, args, format);
    }
    let start = args["offset"].as_u64().unwrap_or(0) as usize;
    let limit = args["limit"].as_u64().unwrap_or(32000) as usize;
    ensure!(
        (1..=MAX_TEXT_PAGE_CHARS).contains(&limit),
        "Text limit must be 1..128000 characters"
    );
    let total = text.chars().count();
    ensure!(start <= total, "Invalid offset");
    let end = start.saturating_add(limit).min(total);
    let hash = crate::engine::source_identity(&text);
    check_source_hash(args, &hash)?;
    Ok(
        json!({"text":text.chars().skip(start).take(limit).collect::<String>(),"format":format,"source_hash":hash,"offset":start,"total_chars":total,"next_offset":(end<total).then_some(end),
            "returned_chars":end-start,"page_end":end,"has_more":end<total,"full_text_in_response":start==0 && end==total,
            "offset_unit":"Unicode scalar characters","pagination_note":if start!=0 || end<total {Some(SLICE_NOTE)} else {None}}),
    )
}

fn text_line_range(text: String, args: &Value, format: &str) -> Result<Value> {
    let hash = crate::engine::source_identity(&text);
    check_source_hash(args, &hash)?;
    let total_chars = text.chars().count();
    let total_lines = method_search::logical_lines(&text).count();
    let req_start = usize::try_from(args["line_start"].as_u64().unwrap_or(1))?;
    let req_end = args["line_end"].as_u64().map(usize::try_from).transpose()?;
    ensure!(req_start >= 1, "line_start must be one-based (>= 1)");
    if let Some(end) = req_end {
        ensure!(
            end >= req_start,
            "INVALID_LINE_RANGE: line_end ({end}) must be >= line_start ({req_start})"
        );
    }
    ensure!(
        req_start <= total_lines,
        "INVALID_LINE_RANGE: line_start {req_start} exceeds document length ({total_lines} lines)"
    );
    let effective_end = req_end.map_or(total_lines, |end| end.min(total_lines));
    let mut lines = method_search::logical_lines(&text);
    let start_char: usize = lines
        .by_ref()
        .take(req_start - 1)
        .map(|line| line.chars().count())
        .sum();
    let mut slice = String::new();
    let mut chars_taken = 0usize;
    let mut actual_end_line = req_start;
    let mut line_truncated = false;
    for (idx, raw) in lines.take(effective_end - req_start + 1).enumerate() {
        let line_chars = raw.chars().count();
        if chars_taken + line_chars > MAX_TEXT_PAGE_CHARS {
            if chars_taken == 0 {
                slice.extend(raw.chars().take(MAX_TEXT_PAGE_CHARS));
                chars_taken = MAX_TEXT_PAGE_CHARS;
                actual_end_line = req_start;
                line_truncated = true;
            }
            break;
        }
        slice.push_str(raw);
        chars_taken += line_chars;
        actual_end_line = req_start + idx;
    }
    let end_char = start_char + chars_taken;
    let full = req_start == 1 && actual_end_line == total_lines && !line_truncated;
    let range_truncated = actual_end_line < effective_end || line_truncated;
    let next_line_start =
        (!line_truncated && actual_end_line < total_lines).then_some(actual_end_line + 1);
    Ok(json!({
        "text": slice,
        "format": format,
        "source_hash": hash,
        "line_start": req_start,
        "line_end": actual_end_line,
        "requested_line_end": req_end,
        "total_lines": total_lines,
        "range_truncated": range_truncated,
        "next_line_start": next_line_start,
        "line_base": "one-based inclusive",
        "offset": start_char,
        "page_end": end_char,
        "returned_chars": chars_taken,
        "total_chars": total_chars,
        "next_offset": (end_char < total_chars).then_some(end_char),
        "has_more": line_truncated || next_line_start.is_some(),
        "full_text_in_response": full,
        "offset_unit": "Unicode scalar characters",
        "pagination_note": if line_truncated {
            Some("Oversized line. Continue with offset=next_offset and source_hash, omitting line_start and line_end.")
        } else if next_line_start.is_some() {
            Some("For later lines use line_start=next_line_start and source_hash. Omit line_end or set a new end.")
        } else { None },
    }))
}
const SLICE_NOTE: &str = "This is a source slice. Request the next page with the same selector and offset=next_offset. source_hash identifies the complete document; pass it back as the optional source_hash argument so a changed document fails with SOURCE_CHANGED instead of paging inconsistently. Absence from this page does not establish absence from the document.";
/// Optional caller-supplied hash of the complete document being paged.
fn check_source_hash(args: &Value, hash: &str) -> Result<()> {
    if let Some(expected) = args["source_hash"].as_str() {
        ensure!(
            expected == hash,
            "SOURCE_CHANGED: the current document hashes to {hash}, not the supplied source_hash {expected}; restart paging from offset 0"
        );
    }
    Ok(())
}
/// Pin executable identity before an on-disk application update can replace it.
pub fn capture_build_identity() {
    let _ = build_identity();
}
fn build_identity() -> Value {
    static BUILD: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    BUILD.get_or_init(|| {
        let executable = std::env::current_exe().ok();
        json!({"version": env!("CARGO_PKG_VERSION"), "pid":std::process::id(),
            "executable":executable,"executable_sha256":executable.as_deref().and_then(|p|digest(p).ok())})
    }).clone()
}

fn manifest_filtered(args: &Value) -> bool {
    args["format"] == "records"
        || args["format"] == "counts"
        || [
            "component_type",
            "exported_state",
            "component",
            "host",
            "scheme",
            "path",
            "permission",
            "query",
        ]
        .iter()
        .any(|k| args.get(*k).is_some())
}
fn instance_matches(info: &Value, args: &Value) -> bool {
    if ["apk_sha256", "package_name"].iter().any(|key| {
        args[*key]
            .as_str()
            .is_some_and(|filter| info[*key].as_str() != Some(filter))
    }) {
        return false;
    }
    let Some(filter) = args["apk_path"].as_str() else {
        return true;
    };
    let Some(value) = info["apk_path"].as_str() else {
        return false;
    };
    let requested = Path::new(filter);
    let registered = Path::new(value);
    // Bare names retain the documented substring search. Paths use identity.
    if requested.components().count() == 1 && !requested.is_absolute() {
        return registered
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains(filter));
    }
    if let (Ok(a), Ok(b)) = (requested.canonicalize(), registered.canonicalize()) {
        return a == b;
    }
    if requested.is_absolute() && registered.is_absolute() {
        return requested == registered;
    }
    // Legacy registrations may contain only a basename. Require an exact hash too.
    requested.is_absolute()
        && registered.components().count() == 1
        && requested.file_name() == registered.file_name()
        && args["apk_sha256"]
            .as_str()
            .is_some_and(|h| !h.is_empty() && info["apk_sha256"] == h)
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

#[cfg(test)]
fn discover(entries: &[Registration], args: &Value) -> Result<Value> {
    discover_snapshot(entries, args, true)
}

fn discover_snapshot(
    entries: &[Registration],
    args: &Value,
    registry_complete: bool,
) -> Result<Value> {
    let start = args["registration_offset"].as_u64().unwrap_or(0) as usize;
    ensure!(start <= entries.len(), "Invalid registration_offset");
    let end = start.saturating_add(16).min(entries.len());
    let mut scan = instance_discovery::Scan::new(args);
    for entry in &entries[start..end] {
        scan.record(entry, remote(entry, "get_instance_info", &json!({})), false);
    }
    let complete = registry_complete && end == entries.len();
    let mut selection = feedback::selection(&scan.items, args, start == 0 && complete);
    selection["recommendation_scope"] = json!({
        "kind":"registration_batch", "registration_offset":start,
        "checked_registrations":end-start, "before_result_pagination":true
    });
    let mut result = page(std::mem::take(&mut scan.items), args)?;
    scan.attach_diagnostics(&mut result);
    result["discovery_complete"] = json!(complete);
    result["registry_scan_complete"] = json!(registry_complete);
    result["next_registration_offset"] = json!((end < entries.len()).then_some(end));
    result["registered_instances"] = json!(entries.len());
    result["selection"] = selection;
    Ok(result)
}

fn normalize_instance_info(mut info: Value) -> Value {
    // Older GUI builds put a failed class selection into the project error.
    // Preserve the diagnosis while keeping a usable project's health explicit.
    if info["state"] == "Running"
        && let Some(message) = info["error"].as_str()
        && let Some(class_id) = message.strip_prefix("Unknown class: ")
    {
        info["selection_diagnostic"] = json!({
            "requested_class_id":class_id,"message":message,
            "source":"legacy_gui","action":"Reload the GUI with the current RDX build to reset its stale selection."
        });
        info["error"] = json!("");
    }
    info
}

fn search_code(
    engine: &mut NativeEngine,
    project: &Project,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    if args["mode"] == "identifiers" {
        let mut result = engine.search_identifiers(args, cancel)?;
        feedback::class_literal_hint(&mut result, args);
        return Ok(result);
    }
    source_search::search_hits(engine, project, args, cancel)
}

pub(crate) fn resolve_class_id<'a>(project: &'a Project, requested: &str) -> Result<&'a str> {
    let canonical = requested
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .map(|s| s.replace('/', "."));
    let requested = canonical.as_deref().unwrap_or(requested);
    if let Some(exact) = project.classes.iter().find(|c| c.as_str() == requested) {
        return Ok(exact);
    }
    if !requested.contains('.') {
        let mut matches = project
            .classes
            .iter()
            .filter(|c| c.rsplit('.').next() == Some(requested));
        if let Some(found) = matches.next() {
            ensure!(
                matches.next().is_none(),
                "AMBIGUOUS_CLASS: requested_class_id={requested}; use a fully qualified class_id"
            );
            return Ok(found);
        }
    }
    // Suggestions are declaration-backed and never change exact FQCN lookup.
    // Prioritize exact simple-name matches in other packages first (ranked by
    // shared package segments), then case-insensitive simple-name matches, then
    // nested inner-class simple-name matches before mentioning dynamic loading.
    let simple = requested.rsplit('.').next().unwrap_or(requested);
    let req_pkg_segs: Vec<&str> = requested
        .rsplit_once('.')
        .map_or(Vec::new(), |(pkg, _)| pkg.split('.').collect());
    let pkg_overlap = |candidate: &str| -> usize {
        let cand_segs: Vec<&str> = candidate
            .rsplit_once('.')
            .map_or(Vec::new(), |(pkg, _)| pkg.split('.').collect());
        req_pkg_segs
            .iter()
            .filter(|seg| cand_segs.contains(seg))
            .count()
    };
    let mut ranked: Vec<(u8, std::cmp::Reverse<usize>, &String)> = Vec::new();
    for c in &project.classes {
        let c_simple = c.rsplit('.').next().unwrap_or(c);
        let tier = if c_simple == simple {
            Some(0u8)
        } else if c_simple.eq_ignore_ascii_case(simple) {
            Some(1u8)
        } else if !simple.contains('$') && c_simple.rsplit('$').next() == Some(simple) {
            Some(2u8)
        } else if !simple.contains('$')
            && c_simple
                .rsplit('$')
                .next()
                .is_some_and(|inner| inner.eq_ignore_ascii_case(simple))
        {
            Some(3u8)
        } else {
            None
        };
        if let Some(tier) = tier {
            ranked.push((tier, std::cmp::Reverse(pkg_overlap(c)), c));
        }
    }
    ranked.sort_unstable_by_key(|&(tier, overlap, id)| (tier, overlap, id.as_str()));
    let total = ranked.len();
    let mut bytes = 0usize;
    let suggestions: Vec<&String> = ranked
        .into_iter()
        .map(|(_, _, id)| id)
        .take(20)
        .take_while(|id| {
            bytes += id.len();
            bytes <= 16384
        })
        .collect();
    if !suggestions.is_empty() {
        let list_preview = suggestions
            .iter()
            .take(5)
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let detail = json!({
            "candidates": suggestions,
            "candidate_count": total,
            "candidates_truncated": suggestions.len() < total,
            "hint": "Found loaded class(es) with matching simple name in other package(s); retry with an exact candidate class_id. (If none match, inspect get_all_classes; obfuscation or dynamic loading is also possible.)",
            "scope": "loaded classes ranked by exact simple name in other packages, case-insensitive simple name, and nested inner name",
        });
        bail!(
            "SYMBOL_NOT_FOUND: requested_class_id={requested} (same-simple-name candidates in other packages: {list_preview}); {detail}"
        );
    }
    let detail = json!({
        "candidates": suggestions,
        "candidate_count": total,
        "candidates_truncated": total > 0,
        "hint": "No loaded class shares this simple name; inspect get_all_classes or search_classes_by_keyword (obfuscation or dynamic loading is also possible).",
        "scope": "loaded classes with matching simple name",
    });
    bail!("SYMBOL_NOT_FOUND: requested_class_id={requested}; {detail}")
}
// Hierarchy roots may be external, but only exact app-declared type edges qualify.
fn resolve_hierarchy_class(
    engine: &NativeEngine,
    project: &Project,
    requested: &str,
) -> Result<String> {
    let canonical = requested
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .map(|s| s.replace('/', "."));
    let name = canonical.as_deref().unwrap_or(requested);
    if project.classes.iter().any(|loaded| loaded == name)
        || engine.references_supertype(name)
        || engine.references_type(name)
    {
        return Ok(name.to_owned());
    }
    if !name.contains('.') && canonical.is_none() {
        let candidates = engine.hierarchy_name_candidates(name);
        if candidates.len() == 1 {
            return Ok(candidates[0].clone());
        }
        ensure!(
            candidates.is_empty(),
            "AMBIGUOUS_CLASS: {requested}; use an exact FQCN or descriptor; candidates={:?}",
            &candidates[..candidates.len().min(20)]
        );
    }
    resolve_class_id(project, name).map(str::to_owned).with_context(|| format!(
        "Hierarchy root unavailable: {requested}; framework definitions may be absent from the APK. Use the exact FQCN or DEX descriptor of a superclass/interface declared by an app class; inspect get_all_classes for loaded definitions"
    ))
}
pub(super) struct ResolvedMethodTarget {
    pub parameter: &'static str,
    pub requested_method_id: String,
    pub method_id: String,
    pub exact: bool,
    pub descriptor_corrected: bool,
    pub owner_qualified: bool,
    pub requested_class_name: String,
    pub requested_owner: String,
    pub requested_selector: Value,
}

impl ResolvedMethodTarget {
    pub(super) fn attach(
        &self,
        result: &mut Value,
        include_scope: bool,
        include_member_resolution: bool,
    ) -> Result<()> {
        let status = if self.exact {
            "exact"
        } else {
            "unique_candidate"
        };
        if self.parameter == "method_id" {
            result["requested_method_id"] = json!(self.requested_method_id);
            result["resolved_method_id"] = json!(self.method_id);
            result["resolution_status"] = json!(status);
        }
        let mut sel = json!({
            "parameter": self.parameter,
            "requested_method_id": self.requested_method_id,
            "resolved_method_id": self.method_id,
            "method_id": self.method_id,
            "status": status,
            "owner_qualified": self.owner_qualified,
        });
        if include_scope {
            sel["scope"] = json!(crate::method_lookup::SELECTION_SCOPE);
        }
        if self.descriptor_corrected {
            let msg = format!(
                "Supplied descriptor '{}' did not match any declaration; resolved to unique candidate '{}' via resolve=\"unique_candidate\".",
                self.requested_method_id, self.method_id
            );
            sel["descriptor_corrected"] = json!(true);
            sel["warning"] = json!(msg);
            let warning_obj = json!({
                "code": "METHOD_DESCRIPTOR_CORRECTED",
                "requested_method_id": self.requested_method_id,
                "resolved_method_id": self.method_id,
                "message": msg,
            });
            match result.get_mut("warnings").and_then(Value::as_array_mut) {
                Some(arr) => arr.push(warning_obj),
                None => result["warnings"] = json!([warning_obj]),
            }
        }
        result["method_selection"] = sel;
        if include_member_resolution {
            method_resolution(
                result,
                self.requested_selector.clone(),
                &self.requested_class_name,
                &self.requested_owner,
                &self.method_id,
            )?;
        }
        Ok(())
    }
}

pub(super) fn resolve_method_target(
    engine: &NativeEngine,
    project: &Project,
    args: &Value,
    external_allowed: bool,
    cancel: &AtomicBool,
) -> Result<ResolvedMethodTarget> {
    let unique_fallback = args["resolve"].as_str() == Some("unique_candidate");
    if args.get("method_id").is_some() {
        let requested = required(args, "method_id")?.to_owned();
        let chosen = select_method_with_mode(
            engine,
            project,
            &requested,
            external_allowed,
            unique_fallback,
            cancel,
        )?;
        let requested_norm = crate::method_lookup::normalize(&requested)?;
        let requested_class = crate::method_lookup::owner(&requested_norm)?.to_owned();
        return Ok(ResolvedMethodTarget {
            parameter: "method_id",
            requested_method_id: requested.clone(),
            method_id: chosen.method_id,
            exact: chosen.exact,
            descriptor_corrected: chosen.descriptor_corrected,
            owner_qualified: chosen.owner_qualified,
            requested_class_name: requested_class,
            requested_owner: chosen.requested_owner,
            requested_selector: json!({"method_id": requested}),
        });
    }
    let class_name = required(args, "class_name")?;
    let method_name = required(args, "method_name")?;
    let descriptor = args["descriptor"].as_str();
    crate::method_lookup::validate_named_method(method_name, descriptor)?;
    let owner = resolve_class_id(project, class_name)?;
    let mut selector = json!({"class_name": class_name, "method_name": method_name});
    if let Some(d) = descriptor {
        selector["descriptor"] = json!(d);
    }
    let requested_method_id = match descriptor {
        Some(d) => format!("{class_name}.{method_name}{d}"),
        None => format!("{class_name}.{method_name}"),
    };
    match review::named_member(
        engine,
        owner,
        method_name,
        descriptor,
        if external_allowed {
            review::MemberLookup::Graph
        } else {
            review::MemberLookup::Method
        },
    ) {
        Ok(found) => {
            let method_id = crate::method_lookup::normalize(&found)?;
            Ok(ResolvedMethodTarget {
                parameter: "method_id",
                requested_method_id,
                method_id,
                exact: descriptor.is_some(),
                descriptor_corrected: false,
                owner_qualified: owner != class_name,
                requested_class_name: class_name.to_owned(),
                requested_owner: owner.to_owned(),
                requested_selector: selector,
            })
        }
        Err(err) => {
            if unique_fallback && let Some(desc) = descriptor {
                let qualified = format!("{owner}.{method_name}{desc}");
                let sel = crate::method_lookup::select_with_mode(
                    &qualified,
                    true,
                    |cand| external_allowed && engine.call_graph_root_resolves(cand, cancel),
                    |n| engine.dex_class(n),
                )?;
                return Ok(ResolvedMethodTarget {
                    parameter: "method_id",
                    requested_method_id,
                    method_id: sel.method_id,
                    exact: sel.exact,
                    descriptor_corrected: sel.descriptor_corrected,
                    owner_qualified: owner != class_name,
                    requested_class_name: class_name.to_owned(),
                    requested_owner: owner.to_owned(),
                    requested_selector: selector,
                });
            }
            Err(err)
        }
    }
}

fn dispatch(
    engine: &mut NativeEngine,
    project: &Project,
    name: &str,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    let mut normalized = feedback::aliases(name, args)?;
    if name == "get_call_graph" {
        validate_graph_root(&normalized)?;
    }
    let method_text = matches!(name, "get_method_source" | "search_method_source");
    let resolved_target = if name == "export_source" {
        // review::export resolves the method selector itself so live server and
        // direct dispatch execute the exact same resolution and sidecar logic.
        None
    } else if method_text || name == "get_call_graph" {
        let target = resolve_method_target(
            engine,
            project,
            &normalized,
            name == "get_call_graph",
            cancel,
        )?;
        let was_named = normalized.get("method_id").is_none();
        let object = normalized.as_object_mut().unwrap();
        if was_named {
            for key in ["class_name", "method_name", "descriptor"] {
                object.remove(key);
            }
        }
        object.insert("method_id".into(), json!(target.method_id));
        Some(target)
    } else if let Some(key) = method_selector(name)
        && let Some(requested) = normalized[key].as_str().map(str::to_owned)
    {
        let chosen = select_method(engine, project, &requested, false)?;
        normalized[key] = json!(chosen.method_id);
        let requested_norm = crate::method_lookup::normalize(&requested)?;
        let requested_class = crate::method_lookup::owner(&requested_norm)?.to_owned();
        Some(ResolvedMethodTarget {
            parameter: key,
            requested_method_id: requested.clone(),
            method_id: chosen.method_id,
            exact: chosen.exact,
            descriptor_corrected: false,
            owner_qualified: chosen.owner_qualified,
            requested_class_name: requested_class,
            requested_owner: chosen.requested_owner,
            requested_selector: json!({key: requested}),
        })
    } else {
        None
    };
    if name == "get_call_graph" {
        let object = normalized.as_object_mut().unwrap();
        if let Some(filter) = object.remove("neighbor_class_name") {
            object.insert("class_name".into(), filter);
        }
    }
    if class_scoped(name)
        && (name != "find_instantiations"
            || args.get("class_id").is_some()
            || args.get("class_name").is_some())
    {
        let requested = args["class_id"].as_str().or_else(|| args["class_name"].as_str())
            .context("Missing class selector: accepted parameters are class_id or class_name (FQCN or unique short name)")?;
        let hierarchy = matches!(
            name,
            "find_implementations" | "find_direct_subclasses" | "get_class_hierarchy"
        );
        let resolve = |selector: &str| -> Result<String> {
            if name == "find_instantiations" {
                crate::allocation_references::resolve_target(engine, project, selector, cancel)
            } else if hierarchy {
                resolve_hierarchy_class(engine, project, selector)
            } else {
                resolve_class_id(project, selector).map(str::to_owned)
            }
        };
        let resolved = resolve(requested)?;
        if let Some(alias) = args["class_name"].as_str() {
            ensure!(
                resolve(alias)? == resolved,
                "CONFLICTING_CLASS_SELECTORS: class_id and class_name resolve to different classes"
            );
        }
        normalized["class_id"] = json!(resolved);
    }
    let mut result = dispatch_resolved(engine, project, name, &normalized, cancel)?;
    let compact_graph = name == "get_call_graph" && normalized["projection"] == "compact";
    if name == "get_call_graph"
        && !compact_graph
        && let Some(rows) = result["call_sites"].as_array_mut()
    {
        let offset = args["offset"].as_u64().unwrap_or(0);
        for (i, row) in rows.iter_mut().enumerate() {
            row["result_offset"] = json!(offset + i as u64);
        }
    }
    let argument_filter = name == "get_call_graph" && args.get("argument_literal").is_some();
    if name == "get_call_graph" && (args["include_const_args"] == true || argument_filter) {
        review::call_arguments(engine, &mut result, cancel)?;
    }
    if argument_filter {
        review::argument_filter(&mut result, &normalized)?;
    }
    if name == "get_call_graph" {
        navigation::enrich(engine, &mut result, &normalized, cancel)?;
        if !compact_graph {
            feedback::caller_status(&mut result);
        }
    }
    if class_scoped(name) {
        result["class_id"] = normalized["class_id"].clone();
        result["requested_class_id"] = args
            .get("class_id")
            .or_else(|| args.get("class_name"))
            .cloned()
            .unwrap_or(Value::Null);
    }
    if let Some(target) = resolved_target {
        if target.parameter == "method_id" && (method_text || name == "get_call_graph") {
            result["method_id"] = json!(target.method_id);
        }
        let include_member_res = method_text
            || (name == "get_call_graph" && target.requested_selector.get("class_name").is_some());
        target.attach(&mut result, !compact_graph, include_member_res)?;
        if name == "get_call_graph" && !compact_graph {
            result["method_selection"]["scope"] = json!(crate::method_lookup::GRAPH_SCOPE);
        }
    }
    if name == "get_call_graph" {
        budget::call_graph(&mut result, args)?;
    }
    Ok(result)
}

fn method_resolution(
    result: &mut Value,
    selector: Value,
    requested_class_name: &str,
    requested_class_id: &str,
    method_id: &str,
) -> Result<()> {
    let declaring_class_id = crate::method_lookup::owner(method_id)?;
    result["requested_selector"] = selector;
    result["requested_class_name"] = json!(requested_class_name);
    result["requested_class_id"] = json!(requested_class_id);
    result["declaring_class_id"] = json!(declaring_class_id);
    result["inherited"] = json!(declaring_class_id != requested_class_id);
    Ok(())
}

fn validate_graph_root(args: &Value) -> Result<()> {
    if args.get("method_id").is_some() {
        ensure!(
            args.get("method_name").is_none() && args.get("descriptor").is_none(),
            "CONFLICTING_METHOD_SELECTORS: use method_id or class_name plus method_name and optional descriptor"
        );
        if let (Some(class), Some(neighbor)) =
            (args.get("class_name"), args.get("neighbor_class_name"))
        {
            ensure!(
                class == neighbor,
                "CONFLICTING_ARGUMENTS: class_name and neighbor_class_name must agree when method_id selects the root"
            );
        }
    } else {
        required(args, "class_name")
            .context("Select the root with method_id or class_name plus method_name")?;
        required(args, "method_name")
            .context("Select the root with method_id or class_name plus method_name")?;
    }
    Ok(())
}
/// Parameters that name one method and accept short owners or incomplete
/// selectors.
fn method_selector(name: &str) -> Option<&'static str> {
    match name {
        "get_method_source"
        | "search_method_source"
        | "get_call_graph"
        | "export_source"
        | "resolve_reference"
        | "resolve_switch_case_callers" => Some("method_id"),
        "get_lambda_branch" => Some("caller_method_id"),
        "find_instantiations" => Some("allocating_method_id"),
        _ => None,
    }
}
struct MethodSelection {
    method_id: String,
    exact: bool,
    descriptor_corrected: bool,
    owner_qualified: bool,
    requested_owner: String,
}
/// A short or unloaded owner resolves like a class selector before overload
/// selection. Complete signatures of unloaded owners stay exact only where the
/// tool accepts targets outside the loaded DEX set.
fn select_method(
    engine: &NativeEngine,
    project: &Project,
    requested: &str,
    external_allowed: bool,
) -> Result<MethodSelection> {
    select_method_with_mode(
        engine,
        project,
        requested,
        external_allowed,
        false,
        &AtomicBool::new(false),
    )
}

fn select_method_with_mode(
    engine: &NativeEngine,
    project: &Project,
    requested: &str,
    external_allowed: bool,
    unique_fallback: bool,
    cancel: &AtomicBool,
) -> Result<MethodSelection> {
    let id = crate::method_lookup::normalize(requested)?;
    let owner = crate::method_lookup::owner(&id)?.to_owned();
    let qualified = if engine.dex_class(&owner).is_some() {
        id.clone()
    } else {
        match resolve_class_id(project, &owner) {
            Ok(resolved) => format!("{resolved}{}", &id[owner.len()..]),
            Err(_) if external_allowed && crate::method_lookup::complete(&id) => id.clone(),
            Err(error) if crate::method_lookup::complete(&id) => return Err(error),
            Err(error) => bail!(
                "{error:#}; an incomplete method selector needs a loaded declaring class to list overloads; otherwise supply the exact DEX signature, e.g. {} or {}, with parameter descriptors in parentheses and a return descriptor after ')' (V for void)",
                crate::method_lookup::EXAMPLE,
                crate::method_lookup::SMALI_EXAMPLE
            ),
        }
    };
    let selection = if external_allowed && !crate::method_lookup::complete(&qualified) {
        crate::method_lookup::select_graph_short(&qualified, |name| engine.dex_class(name))?
    } else {
        crate::method_lookup::select_with_mode(
            &qualified,
            unique_fallback,
            |cand| external_allowed && engine.call_graph_root_resolves(cand, cancel),
            |name| engine.dex_class(name),
        )?
    };
    Ok(MethodSelection {
        owner_qualified: qualified != id,
        method_id: selection.method_id,
        exact: selection.exact,
        descriptor_corrected: selection.descriptor_corrected,
        requested_owner: crate::method_lookup::owner(&qualified)?.to_owned(),
    })
}
fn class_scoped(name: &str) -> bool {
    matches!(
        name,
        "resolve_reference"
            | "get_class_source"
            | "search_class_source"
            | "get_class_disassembly"
            | "get_methods_of_class"
            | "get_fields_of_class"
            | "find_implementations"
            | "find_direct_subclasses"
            | "get_class_hierarchy"
            | "get_dex_strings"
            | "find_instantiations"
            | "resolve_switch_case_callers"
    )
}
fn method_source_page(text: String, args: &Value, format: &str) -> Result<Value> {
    let mut result = text_page(text, args, format)?;
    result["export_hint"] = json!(
        "Use export_source with the same method selector and a new absolute out_path directory for the full method and coverage metadata"
    );
    Ok(result)
}

fn dispatch_resolved(
    engine: &mut NativeEngine,
    project: &Project,
    name: &str,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    let query = args["query"].as_str().unwrap_or("");
    if name == "get_strings" {
        ensure!(
            engine.resource_error().is_none(),
            "Resource table unavailable: {}",
            engine.resource_error().unwrap_or("")
        );
    }
    match name {
        "find_annotation_usages" => review::annotations(engine,project,args,cancel),
        "get_resource_value" => review::resources(engine,args,false,cancel),
        "search_resources" if args["scope"] == "assets" => scan::assets(engine,project,args,cancel),
        "search_resources" => review::resources(engine,args,true,cancel),
        "export_source" => review::export(engine,project,args,cancel,None),
        "find_integer_references" => crate::integer_references::search(engine, project, args, cancel),
        "find_instantiations" => {
            let allocating_class = args["allocating_class"].as_str().map(|n| resolve_class_id(project,n)).transpose()?;
            let allocating_method = args["allocating_method_id"].as_str().map(|id| review::member_selector(engine,project,&json!({"method_id":id}),true)).transpose()?;
            if let (Some(owner),Some(method)) = (allocating_class,allocating_method.as_deref()) {
                ensure!(crate::method_lookup::owner(method)? == owner,"Allocating method does not belong to allocating_class");
            }
            let mut result = crate::allocation_references::search_filtered(engine, project, args["class_id"].as_str(), allocating_class, allocating_method.as_deref(),
                args["offset"].as_u64().unwrap_or(0) as usize,args["limit"].as_u64().unwrap_or(100) as usize,cancel)?;
            result["allocating_class"]=json!(allocating_class);
            result["allocating_method_id"]=json!(allocating_method);
            Ok(result)
        },
        "get_class_hierarchy" => {
            let name = required(args,"class_id")?;
            let class = engine.dex_class(name);
            let entry = |descriptor: &str| {
                let id = crate::native_engine::disassembly::type_name(descriptor);
                json!({"class_id":id,"descriptor":descriptor,"definition_available":engine.dex_class(&id).is_some()})
            };
            Ok(json!({"descriptor":format!("L{};",name.replace('.',"/")),"definition_available":class.is_some(),
                "superclass":class.and_then(|c|c.superclass.as_deref()).map(entry),
                "interfaces":class.map(|c|c.interfaces.iter().map(|d|entry(d)).collect::<Vec<_>>()),
                "scope":"Immediate DEX declarations; missing external definitions have unknown parents/interfaces"}))
        },
        "find_config_key_consumers" => crate::config_consumers::search(engine,project,required(args,"key")?,args["offset"].as_u64().unwrap_or(0) as usize,args["limit"].as_u64().unwrap_or(20) as usize,cancel),
        "find_field_references" => crate::field_references::search(
            engine, project, &review::member_selector(engine,project,args,false)?,
            args["access"].as_str().unwrap_or("all"),
            args["offset"].as_u64().unwrap_or(0) as usize,
            args["limit"].as_u64().unwrap_or(100) as usize, cancel),
        "resolve_switch_case_callers" => crate::lambda_case_callers::search(engine, project, args, cancel),
        "find_network_stacks" => engine.network_stacks(project, args, cancel),
        "get_lambda_branch" => {
            let classes: Vec<_> = project.classes.iter().filter_map(|name| engine.dex_class(name)).collect();
            ensure!(classes.len() == project.classes.len(), "INCOMPLETE_PROJECT: missing DEX classes");
            let result = crate::lambda_branch::analyze(&classes,
                required(args, "caller_method_id")?,
                args["call_site_offset"].as_u64().context("Missing call_site_offset (DEX code units)")? as usize,
                &|| cancel.load(Ordering::Relaxed));
            ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
            Ok(result)
        },
        "get_call_graph" => engine.call_graph_query_by_id(required(args,"method_id")?,args,cancel),
        "get_call_graph_batch" => navigation::batch(engine,project,args,cancel),
        "get_hook_targets" => engine.hook_targets(args,cancel),
        "get_guard_summary" => crate::guard_summary::query(engine,args,cancel),
        "resolve_reference" => navigation::resolve(engine,project,args,cancel),
        "get_method_source" => {
            let requested = review::member_selector(engine,project,args,true)?;
            let id = crate::method_lookup::normalize(&requested)?;
            let requested_format = crate::engine::MethodSourceFormat::parse(
                match args.get("format") {
                    None => "auto",
                    Some(value) => value.as_str().context("format must be a string")?,
                },
            )?;
            let report = engine.method_source(&id, requested_format, cancel)?;
            let call_sites = (args["include_call_sites"] == true)
                .then(|| navigation::call_site_table(engine, &id, requested_format == crate::engine::MethodSourceFormat::Dex, &report, cancel))
                .transpose()?;
            let mut result = method_source_page(report.code.source, args, report.format)?;
            let owner = crate::method_lookup::owner(&id)?;
            let class = engine.dex_class(owner).context("SYMBOL_NOT_FOUND")?;
            result["class_identity"] = review::class_identity(class);
            if let Some(call_sites) = call_sites {
                result["call_sites"] = call_sites;
                ensure!(
                    serde_json::to_vec(&result)?.len() < MAX_FRAME as usize - 65536,
                    "METHOD_SOURCE_TOO_LARGE: page the text with explicit limit and offset, or omit include_call_sites"
                );
            }
            result["method_id"] = json!(id);
            result["requested_method_id"] = json!(requested);
            result["offset_unit"] = json!("Unicode scalar characters relative to this method source");
            result["requested_format"] = json!(requested_format.as_str());
            result["reconstruction_attempted"] = json!(report.reconstruction_attempted);
            result["fallback_reason"] = json!(report.fallback_reason);
            if args["include_dex_summary"] == true {
                result["dex_summary"] = match dex_summary::summarize(engine,&id,cancel) {
                    Ok(summary) => summary,
                    Err(error) => {
                        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
                        json!({"status":"unavailable","complete":false,"reason":format!("{error:#}")})
                    }
                };
            }
            result["scope"] = json!("Selected method; enclosing imports and generated class helpers are available from get_class_source");
            Ok(result)
        },
        "search_code" => search_code(engine, project, args, cancel),
        "search_method_source" => method_search::query(engine,project,args,cancel),
        "search_class_source" => method_search::query_class(engine,args,cancel),
        "get_all_classes" | "search_classes_by_keyword" => discovery::classes(project,args),
        "find_type_references" => discovery::types(engine,project,args,cancel),
        "search_kotlin_metadata" => discovery::metadata(engine,project,args,cancel),
        "export_package_source" => discovery::export_package(engine,project,args,cancel),
        "search_resource_xml" | "list_nav_deeplinks" | "find_layout_references" => xml_discovery::search(engine,project,name,args,cancel),
        "get_manifest_components" => manifest_components(engine, args, cancel),
        "find_webview_chooser_flows" => chooser::search(engine,project,args,cancel),
        "get_class_source" => review::class_source(engine,args,cancel),
        "get_class_disassembly"=> {
            let name=required(args,"class_id")?;
            let class=engine.dex_class(name).context("SYMBOL_NOT_FOUND")?;
            let mut result = text_page(crate::native_engine::disassembly::render(name,class).source,args,"rdx-dex")?;
            result["class_identity"] = review::class_identity(class);
            Ok(result)
        },
        "get_methods_of_class"|"get_fields_of_class"=>{
            let owner=required(args,"class_id")?;
            let class=engine.dex_class(owner).context("SYMBOL_NOT_FOUND")?;
            metadata(class,owner,args,name=="get_fields_of_class")
        },
        "find_implementations"=> {
            let root = required(args,"class_id")?;
            let selector = args["declares_method"].as_str().map(review::declaration_filter).transpose()?;
            let candidates = engine.implementation_names(root,cancel)?;
            let (items, filter_coverage) = review::implementation_items(engine,candidates,selector,cancel)?;
            let mut result = page(items,args)?;
            let mut external = std::collections::BTreeSet::new();
            for name in &project.classes {
                ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
                if let Some(class) = engine.dex_class(name) {
                    for parent in class.superclass.iter().chain(&class.interfaces) {
                        let name = crate::native_engine::disassembly::type_name(parent);
                        if name != "java.lang.Object" && engine.dex_class(&name).is_none() { external.insert(name); }
                    }
                }
            }
            result["root_class_id"] = json!(root);
            result["definition_available"] = json!(engine.dex_class(root).is_some());
            result["referenced_type"] = json!(engine.references_type(root));
            result["declared_hierarchy_edge"] = json!(engine.references_supertype(root));
            result["coverage"] = json!({"loaded_classes_scanned":project.classes.len(),"declared_edge_scan_complete":true,"external_ancestry_complete":external.is_empty(),"unavailable_parent_definitions":external.len(),"scope":"Known DEX superclass/interface edges. Zero results means zero known implementations; references in signatures or instructions alone do not establish inheritance. External and dynamically loaded ancestry may be unavailable."});
            if let Some(filter_coverage) = filter_coverage {
                result["coverage"]["declares_method"] = filter_coverage;
                result["coverage"]["scope"] = json!("Known DEX superclass/interface edges with exact own-method declarations. Zero results means zero matching known implementations. External and dynamically loaded ancestry may be unavailable.");
            }
            Ok(result)
        },
        "find_direct_subclasses"=>page(engine.direct_subclass_names(required(args,"class_id")?).iter().map(|c|json!({"class_id":c})).collect(),args),
        "get_all_resource_file_names"=>page(project.resources.iter().filter(|r|r.contains(query)).map(|r|json!({"path":r})).collect(),args),
        "get_android_manifest"=>text_page(engine.read_resource_with_metadata("AndroidManifest.xml")?.source,args,"xml"),
        "get_resource_file"=> {let path=required(args,"resource_path")?; ensure!(project.resources.iter().any(|r|r==path),"RESOURCE_NOT_FOUND"); text_page(engine.read_resource_with_metadata(path)?.source,args,"resource")},
        "get_strings"=>page(engine.resource_table().entries.values().filter(|r|r.kind=="string").flat_map(|r|r.variants.iter().filter(move |v|r.name.contains(query)||v.value.contains(query)).map(move |v|json!({"id":format!("0x{:08x}",r.id),"name":r.name,"configuration":v.configuration,"value":v.value}))).collect(),args),
        "get_dex_strings"=>{let class=engine.dex_class(required(args,"class_id")?).context("SYMBOL_NOT_FOUND")?; page(class.symbols.strings.iter().enumerate().filter(|(_,s)|s.contains(query)).map(|(i,s)|json!({"string_index":i,"value":s})).collect(),args)},
        _=>bail!("Unknown tool: {name}"),
    }
}
fn manifest_components(
    engine: &mut NativeEngine,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    let xml = engine
        .read_resource_with_metadata("AndroidManifest.xml")?
        .source;
    let records =
        crate::manifest_summary::query_resolved(&xml, args, engine.resource_table(), true)
            .map_err(anyhow::Error::msg)?;
    let mut result = feedback::component_page(records, args)?;
    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
    result["format"] = json!("records");
    result["offset_unit"] = json!("matching component records");
    let resolved = crate::manifest_summary::resolved_xml(&xml, engine.resource_table())
        .map_err(anyhow::Error::msg)?
        .0;
    result["coverage"] =
        crate::manifest_summary::component_coverage(&resolved).map_err(anyhow::Error::msg)?;
    feedback::route_hints(&mut result, &resolved, args, true, cancel)?;
    result["coverage"]["excludes_non_exported"] = json!(false);
    result["coverage"]["filters"] = component_filters(args);
    result["coverage"]["matching_components"] = result["total"].clone();
    result["coverage"]["page_complete"] = json!(result["next_offset"].is_null());
    result["analysis"] = json!(
        "Decoded manifest declarations; exported state and intent filters describe configuration, not runtime authorization or callback reachability."
    );
    Ok(result)
}

fn metadata(
    class: &crate::native_dex::DexClass,
    _owner: &str,
    args: &Value,
    fields: bool,
) -> Result<Value> {
    if fields {
        page(
            class
                .fields
                .iter()
                .map(|f| json!({"field_id":format!("{}.{}:{}", _owner, f.name, f.field_type),"name":f.name.as_ref(),"type":f.field_type.as_ref(),"access_flags":f.access_flags}))
                .collect(),
            args,
        )
    } else {
        page(class.methods.iter().map(|m|json!({"method_id":crate::native_engine::disassembly::method_id(m),"name":m.name.as_ref(),"access_flags":m.access_flags})).collect(),args)
    }
}

fn registrations() -> Result<Vec<Registration>> {
    registrations_in(&registry()?)
}
fn registrations_in(directory: &Path) -> Result<Vec<Registration>> {
    registration_snapshot(directory).map(|(entries, _)| entries)
}
fn registration_snapshot(directory: &Path) -> Result<(Vec<Registration>, bool)> {
    let mut out = Vec::new();
    let mut complete = true;
    for (index, entry) in fs::read_dir(directory)?.take(1025).enumerate() {
        if index == 1024 {
            complete = false;
            break;
        }
        let path = entry?.path();
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        if let Ok(file) = File::open(&path)
            && file.metadata().is_ok_and(|m| m.len() <= 8192)
        {
            let mut bytes = Vec::new();
            if file.take(8193).read_to_end(&mut bytes).is_ok()
                && let Ok(record) = serde_json::from_slice::<Registration>(&bytes)
                && record.address.ip().is_loopback()
                && !instance_registry::prune_if_dead(&path, &bytes, record.owner_pid)
            {
                out.push(record);
            }
        }
    }
    out.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
    Ok((out, complete))
}
fn forget_instance_in(directory: &Path, id: &str) -> Result<Value> {
    ensure!(
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Expected exact 64-character instance_id from discovery"
    );
    let path = directory.join(format!("{id}.json"));
    let metadata = fs::symlink_metadata(&path).context("INSTANCE_NOT_FOUND")?;
    ensure!(
        metadata.file_type().is_file() && metadata.len() <= 8192,
        "Invalid registration file"
    );
    let bytes = fs::read(&path)?;
    let entry: Registration = serde_json::from_slice(&bytes)?;
    ensure!(
        entry.instance_id == id && entry.address.ip().is_loopback(),
        "Registration identity mismatch"
    );
    ensure!(
        remote(&entry, "get_instance_info", &json!({"instance_id":id})).is_err(),
        "INSTANCE_REACHABLE: keep the live registration; stop its MCP server in the GUI first"
    );
    instance_registry::forget(&path, &bytes)?;
    Ok(json!({"instance_id":id,"forgotten":true,"scope":"discovery registration only"}))
}
fn remote(entry: &Registration, name: &str, args: &Value) -> Result<Value> {
    remote_controlled(entry, name, args, None)
}

#[derive(Debug)]
struct InstanceToolUnavailable {
    tool: String,
    instance_id: String,
    gui_error: String,
}
impl std::fmt::Display for InstanceToolUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The gateway advertises {}, but GUI instance {} rejected it: {}. Check get_health for gateway and GUI build identities, then reopen the GUI and reconnect the MCP client using the same RDX build.",
            self.tool, self.instance_id, self.gui_error
        )
    }
}
impl std::error::Error for InstanceToolUnavailable {}

fn remote_controlled(
    entry: &Registration,
    name: &str,
    args: &Value,
    control: Option<&gateway::RequestControl>,
) -> Result<Value> {
    let mut stream = TcpStream::connect_timeout(&entry.address, Duration::from_millis(300))
        .context("INSTANCE_UNAVAILABLE: cannot connect to registered GUI; check GUI MCP status")?;
    stream.set_read_timeout(Some(Duration::from_secs(if name == "get_instance_info" {
        2
    } else {
        120
    })))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    if let Some(control) = control {
        control.attach(&stream)?;
    }
    write_frame(
        &mut stream,
        &json!({"token":entry.token,"instance_id":entry.instance_id,"name":name,"arguments":args}),
    )?;
    let reply = match control {
        Some(control) => control.read_response(stream),
        None => read_frame(&mut BufReader::new(stream)),
    }
    .context("INSTANCE_TRANSPORT_ERROR: GUI read failed; retry the read-only query")?
    .context("INSTANCE_DISCONNECTED: GUI closed the connection; rediscover instances")?;
    if let Some(error) = reply["error"].as_str() {
        if name == "export_package_source"
            && error.starts_with("NO_CLASSES:")
            && reply["error_details"]["code"] == "NO_CLASSES"
            && let Some(details) = reply["error_details"]["details"].as_object()
        {
            return Err(exports::NoClasses {
                details: json!(details),
            }
            .into());
        }
        if (error == "Unknown tool" || error == format!("Unknown tool: {name}"))
            && tools_list()["tools"]
                .as_array()
                .is_some_and(|tools| tools.iter().any(|tool| tool["name"] == name))
        {
            return Err(InstanceToolUnavailable {
                tool: name.to_owned(),
                instance_id: entry.instance_id.clone(),
                gui_error: error.to_owned(),
            }
            .into());
        }
        bail!("{error}")
    }
    Ok(if name == "get_instance_info" {
        normalize_instance_info(reply["result"].clone())
    } else {
        reply["result"].clone()
    })
}
pub fn client_config() -> Result<String> {
    Ok(serde_json::to_string_pretty(
        &json!({"mcpServers":{"rdx":{"command":std::env::current_exe()?,"args":["mcp"]}}}),
    )?)
}
fn tools_list() -> Value {
    let definitions = [
        (
            "list_analysis_plugins",
            "List all bundled and manually registered plugins with descriptions, input schemas, defaults and examples. Discovery is automatic in GUI and headless sessions and executes no code. refresh=true rescans the installation plugin directory. No enablement is required.",
            vec![],
            true,
        ),
        (
            "run_plugin_analysis",
            "Run a discovered or manually registered plugin against the pinned loaded project; GUI enablement is not required. Read list_analysis_plugins for per-plugin arguments and examples. Source plugins additionally require class_id. Returns analysis_id; poll get_plugin_analysis. Executes local plugin code with user permissions.",
            vec!["plugin_id"],
            true,
        ),
        (
            "get_plugin_analysis",
            "Read plugin status, evidence, coverage and paginated result items. Retains the last four session analyses.",
            vec!["analysis_id"],
            true,
        ),
        (
            "cancel_plugin_analysis",
            "Cancel a project plugin analysis; poll get_plugin_analysis for terminal status.",
            vec!["analysis_id"],
            true,
        ),
        (
            "find_type_references",
            "Page original DEX type operands, declaration types, and explicit class/field/method/parameter annotations. Use projection=\"compact\" to omit raw words and decoded values, or projection=\"compact\" with group_by=\"owner_and_kind\" for compact per-owner reference counts and an example site. Full projection includes raw evidence and decoded values. Annotation references follow identifier references. XML references use find_layout_references.",
            vec!["class_name"],
            true,
        ),
        (
            "search_kotlin_metadata",
            "Search kotlin.Metadata d2 evidence, preserving string-table index and owning DEX class. Matches are metadata strings, not verified original declaration aliases.",
            vec!["query"],
            true,
        ),
        (
            "search_resource_xml",
            "Search decoded XML resource lines across archive files, with stable occurrence paging and decode-error coverage. Case-sensitive by default.",
            vec!["query"],
            true,
        ),
        (
            "list_nav_deeplinks",
            "Inventory navigation XML deep links and Hotwire destination URI annotations. Includes destination arguments, graph includes, resource configurations, and bounded ordered class-array evidence. Opt in with include_compose=true to include supported DEX type-safe Compose registrations and argument evidence. Static rows do not establish external reachability.",
            vec![],
            true,
        ),
        (
            "find_layout_references",
            "Find declarative layout class references. Possible inflation sites, distinct from DEX allocations; returns archive path, element and class name.",
            vec!["class_name"],
            true,
        ),
        (
            "get_export_status",
            "Poll a project-owned source export job by job_id. Progress is also persisted in export-status.json; after a restart use export_package_source with resume=true and the original out_path/package_prefix.",
            vec!["job_id"],
            true,
        ),
        (
            "cancel_export",
            "Request cooperative cancellation of an export job. Poll until status is terminal; files and durable checkpoints remain available for continuation.",
            vec!["job_id"],
            true,
        ),
        (
            "export_package_source",
            "Start a source export for one package_prefix or a union of up to 64 prefixes (\"\" selects all classes; unmatched scope returns NO_CLASSES with candidates). Writes numbered class files, lightweight index.tsv (descriptor, runtime_binary_name, file), and manifest.jsonl in deterministic order. Poll get_export_status; cancel with cancel_export. Durable export-status.json and completion.json support resume=true with the same out_path, APK, renderer and scope. background=false waits synchronously within the transport deadline.",
            vec!["out_path", "package_prefix"],
            true,
        ),
        (
            "find_webview_chooser_flows",
            "Find static WebView chooser candidates and activity-result URI-to-ValueCallback flows. Returns DEX evidence, callback-field associations, validation calls and explicit unresolved interprocedural boundaries. Candidates require runtime validation.",
            vec![],
            true,
        ),
        (
            "find_annotation_usages",
            "Find explicit DEX annotation usages on classes, fields, methods and parameters, with decoded values and original IDs. annotation_type accepts FQCN or descriptor; match_mode selects exact_descriptor (default), simple_name (GET matches retrofit2.http.GET and a relocated ff.a.GET) or prefix (retrofit2.http matches every Retrofit HTTP annotation). Items report their actual annotation_type and the response lists matched_types. Returns requested_type_present and an ANNOTATION_TYPE_ABSENT warning when the type is absent from loaded DEX tables; zero matches do not exclude obfuscated equivalents. Pagination counts matching annotations; parameter_index excludes receiver.",
            vec!["annotation_type"],
            true,
        ),
        (
            "get_resource_value",
            "Read decoded ARSC resource variants by resource_id (decimal/hex string) or resource_name ([package:]type/name). config filters exact stored configuration; no device best-match selection. Scalar references include resolution status.",
            vec![],
            true,
        ),
        (
            "search_resources",
            "Search decoded resource names and values across configurations with a case-sensitive substring query and optional exact stored config. scope=assets searches UTF-8 asset contents and paths. Pass queries instead of query to search up to 16 literals in one asset scan per page, with grouped results and shared coverage. Batch offset and limit count matching asset-query pairs ordered by archive path, then input query index.",
            vec!["query"],
            true,
        ),
        (
            "export_source",
            "Export complete class or method source plus coverage.json into a NEW absolute directory out_path (ideal for large documents exceeding inline slice limits; never overwrites existing paths). Set create_parents=true to create parent directories. Select class_name/class_id, method_id (including short selectors like Class.method when unique), or class_name plus method_name/descriptor; optional resolve=\"unique_candidate\" falls back to a sole same-owner declaration if a complete descriptor mismatches. format=dex is available for methods.",
            vec!["out_path"],
            true,
        ),
        (
            "get_health",
            "Check this gateway and registered GUI connections, including executable identity and reconnect guidance. A closed client transport requires client-side reconnection before this tool can run.",
            vec![],
            false,
        ),
        (
            "find_string_references",
            "Search DEX literal owners without Java decompilation. Index memory overflow automatically uses a complete bounded streaming scan; search_mode=streaming bypasses construction. Includes const-string/jumbo instructions, encoded static values and annotation values. Excludes unreferenced strings and dynamically constructed values. Returns exact class/member IDs and code-unit offsets; literal previews are capped at 4096 characters. Pagination is by matching occurrences. The first query shares a cancellable background build; get_instance_info.literal_index reports progress. Failed or cancelled builds retry on the next query.",
            vec!["query"],
            true,
        ),
        (
            "find_field_references",
            "Find DEX iget/iput/sget/sput accesses by field_id or field (owner.name:descriptor or Lowner;->name:descriptor), or class_name plus field_name and optional descriptor. A subclass owner is resolved to its declaring field when provable; returns requested_field_id and resolved_field_id, preserving shadowing and unresolved status. Includes inherited operand aliases. access=all/read/write; returns method IDs, opcodes, read/write counts and code-unit offsets. Scans original DEX without decompilation; complete=false identifies unresolved relevant hierarchy accesses. No inference about reflection/native consumers. Pagination limit <=500.",
            vec!["field_id"],
            true,
        ),
        (
            "resolve_switch_case_callers",
            "Find known constructor call sites selecting a merged lambda discriminator case. Supply class_name, signed integer case, optional exact dispatcher method_id. Uses get_lambda_branch proofs; reports unresolved sites separately. limit counts candidate constructor sites (default 25, max 100); resume next_cursor as resume_cursor with unchanged selectors. Original DEX offsets and possible default-case selection remain explicit.",
            vec!["class_id", "case"],
            true,
        ),
        (
            "find_network_stacks",
            "Find networking evidence owned by package_prefix (dependencies may be outside it): exact OkHttp calls/contracts, structural maps, and Retrofit service methods including conservatively recovered renamed annotations. Obfuscated builds often declare Retrofit service interfaces and SDK endpoints in renamed top-level packages, so omit package_prefix for an app-wide inventory; a RETROFIT_SERVICES_OUTSIDE_PREFIX warning counts Retrofit-annotated classes the prefix excluded. Service records retain original annotation descriptors, decoded explicit values, HTTP verb/path or dynamic URL, and header/query parameter indices when proven. Same-method builder/baseUrl/build/create links require one tracked object and a literal URL. Unsupported flows remain unresolved. kind distinguishes api_usage, retrofit_service_method and structural_stack. @Url/@HeaderMap identify argument-supplied values, not external control. Runtime activity and external control are not inferred. Offset/limit page records, max 100.",
            vec![],
            true,
        ),
        (
            "get_lambda_branch",
            "Resolve an R8 merged lambda constructor call site to its discriminator switch branches. Supply exact caller_method_id and call_site_offset in 16-bit DEX code units at invoke-direct. Returns proven discriminator, dispatcher method IDs, reachable DEX blocks including shared continuations and exception edges, and helper call IDs. Unsupported or ambiguous dataflow returns unresolved.",
            vec!["caller_method_id"],
            true,
        ),
        (
            "list_instances",
            "Discover GUI and headless projects; instance_mode distinguishes gui/headless/unknown. owned_by_this_connection and can_close_project identify this gateway's headless projects. Reuse an existing matching project before opening another. Bare APK names use filename substring; full paths use canonical identity. Legacy basename registrations require apk_sha256 with a full-path query. Includes connection diagnostics. Discovery scans fixed batches of 16 registrations. First exhaust next_offset within a batch, then use next_registration_offset with offset=0. Diagnostics distinguish unreachable registrations; total counts matches in the current batch. selection.reachable_exact_match_count counts ready exact-filter matches in the inspected batch. selection.recommended_pin identifies a sole such match and is provisional when discovery is incomplete; selected and exact_match_unique retain their strict coverage requirements.",
            vec![],
            false,
        ),
        (
            "resolve_instance",
            "Resolve one running local project by exact package_name and APK SHA-256 across registration batches. Reports reachable candidates and whether the registration snapshot was fully checked. Incomplete scans and ambiguous matches leave selected empty. No project is opened or selected automatically.",
            vec!["package_name", "apk_sha256"],
            false,
        ),
        (
            "get_instance_info",
            "Read instance state, project identity and literal_index build state/progress. Available while literal indexing and other work slots are busy.",
            vec!["instance_id"],
            false,
        ),
        (
            "open_apk",
            "Open a local APK, XAPK, or APKS in a new RDX GUI instance, or headless=true in this gateway until close_project or connection shutdown. Poll get_instance_info for readiness and pin the returned project_id. Required request_key identifies one launch within this gateway connection: reuse it to retry the same canonical path; use a new unique key for another window.",
            vec!["path", "request_key"],
            false,
        ),
        (
            "close_project",
            "Close one headless project opened by this MCP connection. Cancels its requests and background analyses, releases retained results and unregisters it; source APK/export files remain. Supply the pinned project_id for a ready project; omit only while Loading/Failed without an assigned project_id. Refuses GUI windows and projects owned by other connections. Call after finishing with a headless project. Its request_key may then be reused for a fresh launch.",
            vec!["instance_id"],
            false,
        ),
        (
            "forget_instance",
            "Remove one unreachable instance registration by exact instance_id. Refuses reachable instances. Removes discovery metadata only; does not stop a GUI or delete project files. Use for legacy stale records without owner process metadata.",
            vec!["instance_id"],
            false,
        ),
        (
            "get_call_graph_batch",
            "Query 1..16 methods against a shared project-owned invoke index. Defaults to callers/call_sites/depth 1. projection=compact returns one short edge per relationship and root_summaries for processed, pending, earlier and errored inputs. Use each result's next_offset with get_call_graph to page one root, or next_method_offset to page the original method_ids batch. Per-method lookup errors are counted in failed_queries. Batch complete means inputs were processed; check root_resolution_complete and scan_complete before interpreting zero matches. Cancellation stops the batch; get_instance_info.invoke_index reports build and active-batch progress.",
            vec!["method_ids"],
            true,
        ),
        (
            "resolve_reference",
            "Resolve linked source tokens to exact DEX target IDs. Requires class_id/class_name and source_hash from current source; source_offset is a Unicode scalar offset, or line/column are one-based. Line without column lists all references on that line. Optional method_id selects the method-local get_method_source document (format auto/dex). Includes verified static-forwarder metadata and separately labelled cross-namespace calls in small static helpers; never infers semantic ownership from package names.",
            vec!["class_id", "source_hash"],
            true,
        ),
        (
            "get_call_graph",
            "Query static DEX calls. Select the root by method_id (exact dotted/smali signature, or short selector like Class.method or Class.method(I) when unique) or by class_name + method_name + optional descriptor; optional resolve=\"unique_candidate\" corrects a mismatched complete descriptor when one same-owner declaration exists. Use neighbor_class_name to filter neighbors of a named root. Check root_resolution_complete and scan_complete before interpreting zero matches. Direction: callers, callees (default), or both; direct_only selects depth 1. projection=\"compact\" returns short edges; projection=\"call_sites\" adds raw DEX evidence, optional source locations, constant arguments and forwarders (both page via next_offset). Default graph caps at 5000 nodes/20000 edges.",
            vec!["method_id"],
            true,
        ),
        (
            "get_all_classes",
            "List class names and IDs, optionally filtered by query and package_prefix (one prefix, an array, or obfuscated-root for short R8-style roots such as wr.b$a).",
            vec![],
            true,
        ),
        (
            "get_hook_targets",
            "Expand one exact virtual DEX method_id into deduplicated declaration hook targets for possible loaded receiver classes. projection=receivers pages every matched receiver and its declaration or unresolved status. Targets include a bounded receiver preview and identify bridge methods. Optional package_prefix restricts receivers. No runtime receiver is inferred or hook installed.",
            vec!["method_id"],
            true,
        ),
        (
            "get_guard_summary",
            "Summarize a small pure String/boolean DEX helper by exact method_id, or supply caller_method_id and call_site_offset to prove one static invoke and its arguments. Reports comparison direction, boolean and null cases, exact DEX locations and evidence hashes. Unsupported semantics remain unknown. The result describes comparison behavior.",
            vec![],
            true,
        ),
        (
            "search_classes_by_keyword",
            "Search class names by literal substring (not method bodies). package_prefix scopes the search to one prefix, an array of prefixes, or obfuscated-root (default-package classes and short R8-style roots such as wr.b$a or tk.a).",
            vec!["query"],
            true,
        ),
        (
            "search_code",
            "mode=identifiers searches original DEX identifiers without decompilation. Method-reference queries use a direct per-DEX method-table filter without building the global index. search_mode=scan and compact projections return bounded resumable pages: pass next_cursor as resume_cursor with unchanged filters; total is null until coverage_complete. projection=summary returns counts and callers returns unique enclosing methods. Package-scoped queries stream only matching classes; global index overflow automatically uses a complete bounded streaming scan. coverage_complete describes requested-scope coverage independently of index_complete. Offset-based index/streaming pages use next_offset; resumable scan pages use next_cursor and expose progressive counts. query matches class/method/field names or full IDs, with exact/contains, case_sensitive, symbol_kind and occurrence filters. Full projection retains instruction evidence. Excludes generated names, locals, comments, strings and runtime dispatch. mode=source (default) searches generated Java and mixed DEX with case-sensitive literal matching, optional regex=true and case_sensitive=false. scope=resources or all opts into resource text and decoded XML; resource_prefix filters archive paths independently of package_prefix. GUI and MCP share bounded session source renders and parallel workers. Cold source searches reconstruct classes; warm queries reuse cached renders. Follow next_cursor as resume_cursor, or both legacy continuation offsets. Default pagination=hits returns only matching occurrences, scanning across classes until limit matches (default 100, max 500) or a 20-second between-class time budget; prefer next_cursor as resume_cursor, with both next_offset AND next_source_offset supported for legacy clients. pagination=classes scans limit classes per page (default 25, max 500) with at most 100 matches per response. package_prefix takes one prefix, an array of prefixes, or the pseudo-prefix obfuscated-root (default-package classes and classes whose package segments are all at most three characters, such as wr.b$a or tk.a). Keep the pinned instance/project and all source filters unchanged across every continuation; completion follows the all-page coverage contract above. Cold generated-source searches require reconstruction; warm searches reuse the session index. Prefer mode=identifiers for class/method/field names and find_string_references for DEX string literals.",
            vec!["query"],
            true,
        ),
        (
            "start_source_search",
            "Start an on-demand background source-text search that automatically follows every source cursor. Prefer this for broad generated-source sweeps; search_code stays synchronous and identifiers stay explicit. Accepts source filters and existing resume_cursor/legacy offsets. Reuses the parsed project and shared source-render index; opening a project does no eager source search. One active job per project; at most four retained jobs. Private disk-backed hits default to 16 MiB (max 64 MiB including result offsets); storage_limit stops before the first unpublished page and returns an exact replay continuation. Poll status, page results while running, then explicitly release. scan_complete and coverage_complete are independent; retain all error/truncation counts. Resumed suffixes require earlier coverage evidence for a whole-scope negative.",
            vec!["query"],
            true,
        ),
        (
            "get_source_search_status",
            "Poll live background source progress and cumulative coverage diagnostics. Committed coverage is separate from approximate live page preparation. worker_finished is separate from scan_complete; a clean final page cannot erase earlier errors. storage_limit/cancelled/failed jobs retain results and an exact first-unpublished-page continuation. Poll about once per second; explicit release cleans files.",
            vec!["job_id"],
            true,
        ),
        (
            "get_source_search_results",
            "Page committed background source hits in scan order, including while running, using result offsets. Default 100/max 500 hits, max_output_bytes default 65536/max1048576. next_offset may equal offset while waiting for committed hits; poll about once per second. results_exhausted describes retained output only and never proves scan_complete or coverage_complete. Status reports cumulative errors and any scan continuation.",
            vec!["job_id"],
            true,
        ),
        (
            "cancel_source_search",
            "Cancel without discarding committed source results. Poll worker_finished; continuation replays the entire first unpublished page. Only the pinned project can access this job.",
            vec!["job_id"],
            true,
        ),
        (
            "release_source_search",
            "Release one source job and its retained results. Cancels an active worker; files disappear after the worker and in-flight readers drop their handles. A released worker retains active admission until it stops. Project/service shutdown cancels and cleans every job.",
            vec!["job_id"],
            true,
        ),
        (
            "get_manifest_summary",
            "Read manifest Markdown (character offsets), or format=records for structured components and permissions (record offsets, limit <=500). Any filter selects records. component and permission are literal substrings; component_type is exact. route_match_mode selects exact/contains literal matching for host/scheme/path; omitted mode preserves exact host/scheme and substring path matching. Effective modes and bounded zero-result hints are returned. Route filters must match the same intent-filter. query is a case-insensitive substring. Declarations do not prove runtime reachability.",
            vec![],
            true,
        ),
        (
            "get_manifest_components",
            "Look up components in the decoded manifest. Use projection=\"compact\" for concise component records, fields=\"name,exported_state,...\" to select specific columns, and max_bytes to bound page payload size. class_name uses match_mode=contains (default) or exact (relative/simple names normalized against manifest package). Includes matching aliases, declared/effective exported state, permissions and intent filters. component_type is exact; permission is a substring; query is case-insensitive. route_match_mode controls host/scheme/path matching (default exact host/scheme, substring path within one intent-filter). Paginated matching records, limit <=500.",
            vec![],
            true,
        ),
        (
            "get_method_source",
            "Read a method selected by method_id (exact pkg.Class.method(desc)ret / Lpkg/Class;->method(desc)ret, or short selector like Class.method or Class.method(params) when unique), or class_name + method_name + optional descriptor; optional resolve=\"unique_candidate\" falls back to a sole same-owner declaration if a complete descriptor mismatches. Use one-based inclusive line_start/line_end for targeted line slices, search_method_source for regex within a method, limit/offset for character paging, or export_source for very large methods. format=auto (default) attempts Java with labelled DEX fallback; format=dex returns native RDX DEX disassembly.",
            vec!["method_id"],
            true,
        ),
        (
            "search_method_source",
            "Search one selected method's rendered Java or DEX text with a line-oriented regex (context_lines 0..20, separate windows by default). Accepts exact or unique short method_id selectors, class_name + method_name, and optional resolve=\"unique_candidate\". Follow next_cursor as resume_cursor; check coverage_complete and source_status before interpreting zero matches.",
            vec!["query"],
            true,
        ),
        (
            "search_class_source",
            "Search one class's rendered Java/mixed-DEX or format=dex text with a line-oriented regex (context_lines 0..20, overlapping windows merged by default). Accepts class_id or class_name (FQCN, DEX descriptor or unique short name). Preserves Java/DEX fallback coverage, source_hash and stable next_cursor/resume_cursor pagination; pair matching line numbers with get_class_source(line_start, line_end).",
            vec!["class_id", "query"],
            true,
        ),
        (
            "get_class_source",
            "Read Java or mixed Java/DEX class source with per-method decompiled/dex-fallback/omitted coverage. Accepts class_id or class_name (FQCN, DEX descriptor or unique short name). Use one-based inclusive line_start/line_end to read specific lines, search_class_source for regex within this class, method_name (+ optional descriptor) to anchor near a declaration, limit/max_chars + offset for character paging, or export_source / export_package_source for very large classes.",
            vec!["class_id"],
            true,
        ),
        (
            "get_class_disassembly",
            "Read native RDX DEX disassembly, not assemblable Smali. Class, field, method and parameter annotations are emitted as .annotation <build|runtime|system> <Type> blocks with name = value lines (.end annotation); parameter annotations sit under .param <zero-based index> inside the method. Retrofit @GET/@Url/@Path values, Kotlin metadata and dalvik system annotations are therefore visible at DEX level regardless of obfuscated interface names.",
            vec!["class_id"],
            true,
        ),
        (
            "get_methods_of_class",
            "List methods with exact DEX signatures.",
            vec!["class_id"],
            true,
        ),
        (
            "get_fields_of_class",
            "List fields and their types.",
            vec!["class_id"],
            true,
        ),
        (
            "find_integer_references",
            "Find exact DEX constant loads for 1..64 values in a single scan. values accepts signed decimal integers or decimal/hex strings; bit_width is 32 (default) or 64. Positive hex is a raw bit pattern, e.g. 0xffffffff equals -1 at 32 bits. Returns paginated method IDs, DEX files, instruction offsets, raw words and per-value totals. Decimal strings preserve 64-bit precision. Raw bits may encode integer, float, double or null values; no type/usage inference. Excludes computed values, arithmetic literals, field initializers and payloads. Supports cancellation.",
            vec!["values"],
            true,
        ),
        (
            "find_instantiations",
            "Find exact new-instance DEX instructions allocating class_id or class_name. For reverse lookup supply allocating_class or allocating_method_id to list the types constructed there; an optional allocated class selector intersects that scope. Accepts loaded or referenced FQCNs/descriptors and unique short names. Returns paginated owning method IDs, DEX files, allocation offsets, destination registers, raw type indices/instruction words and exact allocated descriptors. Scans all loaded classes without Java reconstruction. Counts allocation instructions, including unreachable code; arrays, reflection and native allocations are excluded. Construction success is not inferred.",
            vec!["class_id"],
            true,
        ),
        (
            "find_config_key_consumers",
            "Find exact literal config-key consumer candidates without Java reconstruction. Returns key/default retrieval calls, packaged default JSON, JSON-pointer array paths and DEX-proven String/regex uses through bounded static/direct helpers. Reader contract is inferred; dynamic keys, field flows and runtime overrides remain unknown. Pagination is by candidate method; limit <=100. Unresolved uses and partial analysis are explicit.",
            vec!["key"],
            true,
        ),
        (
            "get_class_hierarchy",
            "Read immediate superclass and interfaces with exact FQCNs, DEX descriptors and definition availability. Accepts FQCN, Lpackage/Class; or a unique short hierarchy name, including referenced external parents. Ambiguous names list candidates.",
            vec!["class_id"],
            true,
        ),
        (
            "find_implementations",
            "List concrete implementations, including transitive app-declared superclass/interface edges. class_id or class_name accepts loaded classes or FQCN/DEX descriptors or unique short names of referenced external supertypes; framework definitions need not be bundled. Optional declares_method filters each candidate's own DEX declarations by exact method name, parameters and return type before pagination.",
            vec!["class_id"],
            true,
        ),
        (
            "find_direct_subclasses",
            "List immediate superclass children from app DEX declarations, including abstract children. class_id or class_name accepts loaded classes or FQCN/DEX descriptors or unique short names of referenced external supertypes. Interface implementors use find_implementations.",
            vec!["class_id"],
            true,
        ),
        (
            "get_all_resource_file_names",
            "List Android package resource paths, including selected split paths.",
            vec![],
            true,
        ),
        (
            "get_android_manifest",
            "Read decoded AndroidManifest.xml.",
            vec![],
            true,
        ),
        (
            "get_resource_file",
            "Read a decoded text resource by archive path.",
            vec!["resource_path"],
            true,
        ),
        (
            "get_strings",
            "List resource string values and configurations.",
            vec![],
            true,
        ),
        (
            "get_dex_strings",
            "List strings in the DEX containing the supplied class.",
            vec!["class_id"],
            true,
        ),
    ];
    json!({"tools":definitions.into_iter().map(|(name,description,mut required,scoped)|{
        if scoped{required.extend(["instance_id","project_id"])}
        let mut properties=serde_json::Map::new();
        for key in &required{properties.insert((*key).into(),json!({"type":"string","minLength":1}));}
        if class_scoped(name) {
            required.retain(|key| *key != "class_id");
            properties.insert("class_name".into(),json!({"type":"string","minLength":1,"description":"Alias for class_id: exact FQCN, DEX descriptor or unique short name"}));
        }
        if name=="list_analysis_plugins" { properties.insert("refresh".into(),json!({"type":"boolean","default":false})); }
        if name=="run_plugin_analysis" {
            properties.insert("arguments".into(),json!({"type":"object","description":"Plugin-specific options; see its input_schema and examples in list_analysis_plugins."}));
            properties.insert("class_id".into(),json!({"type":"string","minLength":1,"description":"Required only for protocol-1 source plugins; loaded class FQCN, DEX descriptor or unique short name."}));
        }
        if matches!(name,"get_plugin_analysis"|"cancel_plugin_analysis") { properties.insert("limit".into(),json!({"type":"integer","minimum":1,"maximum":100})); }
        if name=="export_package_source" {
            properties.insert("background".into(),json!({"type":"boolean","default":true}));
            properties.insert("resume".into(),json!({"type":"boolean","default":false}));
            properties.insert("package_prefix".into(),json!({"type":["string","array"],"minLength":0,"minItems":1,"maxItems":64,"items":{"type":"string","minLength":1},"description":"One dotted package/class prefix or the union of up to 64 prefixes, matched at package boundaries. A normalized list must fit in 16 KiB of JSON. An empty string selects all classes. Trailing dots, order and repeated prefixes do not affect resume identity."}));
        }
        if name=="export_source" {
            properties.insert("create_parents".into(),json!({"type":"boolean","default":false,"description":"Create missing parent directories after resolving and rendering the requested source. out_path must still name a new directory."}));
        }
        if name=="get_class_source" {
            properties.insert("method_name".into(),json!({"type":"string","minLength":1,"description":"Anchor an initial Unicode text window near this class's own method declaration. Incompatible with line_start/line_end."}));
            properties.insert("descriptor".into(),json!({"type":"string","minLength":1,"description":"With method_name, select a full DEX descriptor, e.g. (I)I. Ambiguous names return candidate IDs."}));
        }
        if ["get_class_source","get_method_source"].contains(&name) {
            properties.insert("line_start".into(),json!({"type":"integer","minimum":1,"description":"One-based inclusive starting line (defaults to 1 when line_end is set). Incompatible with character offset/limit/max_chars and method_name anchoring."}));
            properties.insert("line_end".into(),json!({"type":"integer","minimum":1,"description":"One-based inclusive ending line (clamped to total_lines). Incompatible with character offset/limit/max_chars and method_name anchoring."}));
        }
        if name=="find_implementations" {
            properties.insert("declares_method".into(),json!({"type":"string","minLength":1,"description":"Exact own declaration selector with method name, parameter and return descriptors, e.g. draw(Landroid/graphics/Canvas;)V. Includes matching bridge declarations and excludes inherited-only methods."}));
        }
        if name=="close_project" { properties.insert("project_id".into(),json!({"type":"string","minLength":1,"description":"Pinned project_id from get_instance_info. Required whenever the project has an assigned identity."})); }
        if name=="open_apk" {
            properties.insert("load_profile".into(),json!({"type":"string","enum":["standard","large"],"default":"standard","description":"Headless only. Explicit bounded loader profile; standard is the default. large uses the existing higher limits for this project only. Profile changes require a new request_key, including after failure. The effective profile is returned in launch and instance info."}));
            properties.insert("headless".into(),json!({"type":"boolean","default":false,"description":"Host the project in this MCP gateway without a GUI. Use close_project when finished. Closing the gateway also stops this service and cancels work. Poll get_instance_info for Running and project_id."}));
            properties.insert("request_key".into(),json!({"type":"string","minLength":1,"description":"Unique launch key within this gateway connection, e.g. review-temu-1. Reuse for retries of the same canonical path; a new key opens another window. Reusing it for a different path, launch mode or load_profile is rejected; use a new key for an explicit larger-profile retry."}));
        }
        if ["get_method_source","search_method_source","get_call_graph","find_field_references","export_source"].contains(&name) {
            let id = if name=="find_field_references" {"field_id"} else {"method_id"};
            let member = if name=="find_field_references" {"field_name"} else {"method_name"};
            required.retain(|k| *k!=id);
            for key in [id,"class_name",member,"descriptor"] { properties.insert(key.into(),json!({"type":"string","minLength":1})); }
            if id == "method_id" {
                properties["method_id"]["description"] = json!("Method selector: exact pkg.Class.method(params)ret or Lpkg/Class;->method(params)ret, or short selector like Class.method or pkg.Class.method(params) when unique");
            }
        }
        if ["get_method_source","search_method_source","get_call_graph","export_source"].contains(&name) {
            properties.insert("resolve".into(),json!({"type":"string","enum":["strict","unique_candidate"],"default":"strict","description":"strict (default) requires supplied complete descriptors to match exactly; unique_candidate falls back to a sole same-owner, same-name declaration with an explicit warning when a complete descriptor mismatches"}));
        }
        if ["find_type_references","search_kotlin_metadata","find_webview_chooser_flows","find_network_stacks","list_nav_deeplinks"].contains(&name) { properties.insert("package_prefix".into(),json!({"type":"string"})); }
        if name=="find_type_references" {
            properties.insert("projection".into(),json!({"type":"string","enum":["full","compact"],"default":"full","description":"Compact keeps target and enclosing owner IDs, reference kind and site locator. Full keeps raw instruction and decoded annotation evidence."}));
            properties.insert("group_by".into(),json!({"type":"string","enum":["none","owner_and_kind"],"default":"none","description":"Compact only: owner_and_kind pages groups with exact occurrence_count and an example site. Offsets count groups; occurrence_total counts all individual sites."}));
        }
        if ["get_all_classes","search_classes_by_keyword","search_kotlin_metadata","search_resource_xml"].contains(&name) { properties.insert("case_sensitive".into(),json!({"type":"boolean","default":true})); }
        if ["search_resource_xml","list_nav_deeplinks","find_layout_references"].contains(&name) { properties.insert("resource_prefix".into(),json!({"type":"string"})); }
        if name=="list_nav_deeplinks" {
            properties.insert("include_compose".into(),json!({"type":"boolean","default":false,"description":"Append supported type-safe Compose DEX registrations when resource_prefix is absent or empty. Reports separate static coverage."}));
        }
        if name=="find_annotation_usages" {
            properties.insert("element".into(),json!({"type":"string","enum":["all","class","field","method","parameter"],"default":"all"}));
            properties.insert("package_prefix".into(),json!({"type":"string"}));
            properties.insert("match_mode".into(),json!({"type":"string","enum":["exact_descriptor","simple_name","prefix"],"default":"exact_descriptor",
                "description":"exact_descriptor compares the complete descriptor; simple_name compares the class name after the last package separator, so GET matches retrofit2.http.GET and relocated copies; prefix matches a literal FQCN or package prefix such as retrofit2.http on the internal name"}));
        }
        if name=="search_resources" {
            required.retain(|key| *key != "query");
            properties.insert("queries".into(),json!({"type":"array","minItems":1,"maxItems":scan::MAX_ASSET_QUERIES,
                "items":{"type":"string","minLength":1,"maxLength":scan::MAX_ASSET_QUERY_BYTES},
                "description":"scope=assets only. Alternative to query. Each literal is limited to 4096 UTF-8 bytes and the batch to 16 KiB. Input order and duplicates are retained."}));
            properties.insert("include_skipped_details".into(),json!({"type":"boolean","default":false,"description":"For scope=assets, include up to 100 skipped-file reasons. Counts and diagnostics_id are always returned."}));
            properties.insert("scope".into(),json!({"type":"string","enum":["resource_table","assets"],"default":"resource_table","description":"assets searches UTF-8 asset contents and paths, one paginated record per matching file; skipped binary/oversized files are explicit"}));
            properties.insert("asset_prefix".into(),json!({"type":"string"}));
            properties.insert("case_sensitive".into(),json!({"type":"boolean","default":true}));
        }
        if ["get_resource_value","search_resources"].contains(&name) {
            properties.insert("config".into(),json!({"type":"string","minLength":1}));
            if name=="get_resource_value" {for key in ["resource_id","resource_name"] {properties.insert(key.into(),json!({"type":"string","minLength":1}));}}
        }
        if ["get_method_source","search_method_source","search_class_source","export_source"].contains(&name) {
            properties.insert("format".into(),json!({"type":"string","enum":["auto","dex"],"default":"auto","description":"auto attempts Java with explicit DEX fallback; dex requests native RDX DEX disassembly directly"}));
        }
        if name=="get_method_source" {
            properties.insert("include_dex_summary".into(),json!({"type":"boolean","default":false,"description":"Add physical p-register aliases and up to 32 Bundle getString/getBoolean key/result-register records with bounded constant proof"}));
            properties.insert("include_call_sites".into(),json!({"type":"boolean","default":false,"description":"Add call_sites: every invoke of this method with its DEX offset, callee, argument registers with proven constants, and the position in this text when the callee is referenced once (rdx-dex text maps every offset)"}));
        }
        if ["search_method_source","search_class_source"].contains(&name) {
            properties.insert("regex".into(),json!({"type":"boolean","default":true,"description":"Interpret query as a regular expression (default true); set false for literal matching"}));
            properties.insert("case_sensitive".into(),json!({"type":"boolean","default":true}));
            properties.insert("context_lines".into(),json!({"type":"integer","minimum":0,"maximum":method_search::MAX_CONTEXT_LINES,"default":2,"description":"Context lines before and after each matching line (0..20)"}));
            properties.insert("merge_windows".into(),json!({"type":"boolean","default":name=="search_class_source","description":"Store overlapping context on the first hit. Other hits reference its line via merged_into_line."}));
            properties.insert("start_line".into(),json!({"type":"integer","minimum":1,"description":"One-based line to start a suffix search. Omit when resuming."}));
            properties.insert("resume_cursor".into(),json!({"type":"string","minLength":1,"description":"Opaque next_cursor from a previous page. Preserve selector, query, case sensitivity and format."}));
        }
        if name=="find_field_references" {
            properties.insert("field".into(),json!({"type":"string","minLength":1,"description":"Alias for field_id; accepts Lpkg/Class;->name:type and pkg.Class.name:type"}));
            properties.insert("access".into(),json!({"type":"string","enum":["all","read","write"],"default":"all"}));
        }
        if name=="resolve_switch_case_callers" {
            properties.insert("case".into(),json!({"type":"integer","minimum":-2147483648i64,"maximum":2147483647}));
            properties.insert("method_id".into(),json!({"type":"string","minLength":1}));
            properties.insert("resume_cursor".into(),json!({"type":"string","minLength":1}));
        }
        if name=="get_lambda_branch" {
            required.push("call_site_offset");
            properties.insert("call_site_offset".into(),json!({"type":"integer","minimum":0,"description":"Offset of invoke-direct in caller, in 16-bit DEX code units"}));
        }
        if (scoped && !["get_lambda_branch","export_source","export_package_source"].contains(&name))||["list_instances","get_health"].contains(&name){
            properties.insert("offset".into(),json!({"type":"integer","minimum":0}));
            properties.insert("limit".into(),json!({"type":"integer","minimum":1,"maximum":if ["get_method_source","get_class_source","get_class_disassembly","get_android_manifest","get_resource_file","get_manifest_summary"].contains(&name){128000}else{500}}));
        }
        if ["list_instances","get_health"].contains(&name) {
            properties.insert("registration_offset".into(),json!({"type":"integer","minimum":0}));
            for key in ["apk_path", "apk_sha256", "package_name"] { properties.insert(key.into(),json!({"type":"string","minLength":1})); }
        }
        if ["list_instances","get_health","resolve_instance"].contains(&name) {
            properties.insert("diagnostics".into(),json!({"type":"string","enum":["related","all"],"default":"related","description":"Show unknown or related diagnostics by default. Use all to include known-unrelated detail. Counts always include every checked registration."}));
        }
        if name=="resolve_switch_case_callers" { properties["limit"]["maximum"] = json!(100); properties.remove("offset"); }
        if name=="find_network_stacks" {
            properties["limit"]["maximum"] = json!(100);
            properties.insert("projection".into(),json!({"type":"string","enum":["all","services","hook_maps"],"default":"all","description":"services pages Retrofit service-method rows. hook_maps pages cached static OkHttp role evidence."}));
            properties.insert("include_observer".into(),json!({"type":"boolean","default":false,"description":"hook_maps only. Include a local observer template when the install declaration and capture roles are proven."}));
        }
        if name=="get_hook_targets" {
            properties["limit"]["maximum"] = json!(100);
            properties.insert("package_prefix".into(),package_prefix_schema());
            properties.insert("projection".into(),json!({"type":"string","enum":["targets","receivers"],"default":"targets","description":"targets pages deduplicated declaring methods; receivers pages exact loaded receiver-to-declaration evidence"}));
        }
        if name=="get_guard_summary" {
            for key in ["method_id","caller_method_id"] {
                properties.insert(key.into(),json!({"type":"string","minLength":1}));
            }
            properties.insert("call_site_offset".into(),json!({"type":"integer","minimum":0,"maximum":32767,"description":"Original invoke offset in 16-bit DEX code units"}));
            properties.remove("offset");
            properties.remove("limit");
        }
        if name=="find_instantiations" { for key in ["allocating_class","allocating_method_id"] { properties.insert(key.into(),json!({"type":"string","minLength":1})); } }
        if name=="find_integer_references" {
            properties.insert("values".into(),json!({"type":"array","minItems":1,"maxItems":64,"items":{"anyOf":[{"type":"integer"},{"type":"string","minLength":1,"maxLength":32}]},"description":"Signed decimals or decimal/0x hex strings. Hex patterns are interpreted at bit_width; duplicate normalized values are merged. Prefer strings for 64-bit precision."}));
            properties.insert("bit_width".into(),json!({"type":"integer","enum":[32,64],"minimum":32,"maximum":64,"default":32}));
            properties.insert("limit".into(),json!({"type":"integer","minimum":1,"maximum":500,"default":100}));
        }
        if name=="find_config_key_consumers" {
            properties.insert("limit".into(),json!({"type":"integer","minimum":1,"maximum":100,"default":20}));
        }
        if name=="get_manifest_summary" {
            for key in ["component", "host", "scheme", "path", "permission", "query"] { properties.insert(key.into(),json!({"type":"string","minLength":1})); }
            properties.insert("component_type".into(),json!({"type":"string","enum":["activity","activity-alias","service","receiver","provider"]}));
            properties.insert("format".into(),json!({"type":"string","enum":["markdown","records","exposure","counts"],"description":"markdown (default) pages the GUI summary; records, or any filter, returns structured component and permission records; exposure summarizes an unfiltered manifest; counts returns one unpaged object of matching component totals per type and effective exported state"}));
        }
        if ["get_manifest_summary", "get_manifest_components"].contains(&name) {
            properties.insert("exported_only".into(),json!({"type":"boolean","default":false,"description":"Convenience alias: true sets exported_state=\"true\"; false adds no restriction and preserves an explicit exported_state. true conflicts with exported_state=\"false\" or \"unresolved\"."}));
            properties.insert("exported_state".into(),json!({"type":"string","enum":["true","false","unresolved"],"description":"Effective resolved android:exported state; selects component records only, so permission records are excluded"}));
            properties.insert("route_match_mode".into(),json!({"type":"string","enum":["exact","contains"],"description":"Case-sensitive literal matching for host, scheme and declared path attributes. If omitted, host/scheme are exact and path uses contains. This searches declarations, not Android runtime URI matching."}));
            properties.insert("projection".into(),json!({"type":"string","enum":["full","compact"],"default":"full","description":"compact omits raw attribute/filter detail for low-overhead component listing; full retains complete decoded declarations"}));
            properties.insert("fields".into(),json!({"type":"string","minLength":1,"description":"Comma-separated record field names; overrides projection. Activity launch fields preserve declared/default/inherited/unresolved state; unknown fields return allowed_fields.","x-allowed-fields":crate::manifest_summary::RECORD_FIELDS}));
        }
        if name=="get_manifest_components" {
            properties.insert("max_bytes".into(),json!({"type":"integer","minimum":1024,"maximum":1048576,"default":32768,"description":"Maximum serialized items bytes; pagination preserves complete records. Metadata is additional."}));
            for key in ["class_name", "host", "scheme", "path", "permission", "query"] { properties.insert(key.into(),json!({"type":"string","minLength":1})); }
            properties.insert("match_mode".into(),json!({"type":"string","enum":["exact","contains"],"default":"contains","description":"Applies to class_name only; use route_match_mode for host, scheme and path"}));
            properties.insert("component_type".into(),json!({"type":"string","enum":["activity","activity-alias","service","receiver","provider"]}));
        }
        if name=="find_string_references" {
            properties.insert("search_mode".into(),json!({"type":"string","enum":["auto","streaming"],"default":"auto","description":"auto builds/reuses an index and falls back to streaming on its memory limit; streaming scans directly with bounded retained results"}));
            properties.insert("match_mode".into(),json!({"type":"string","enum":["exact","contains"],"default":"contains"}));
            properties.insert("package_prefix".into(),json!({"type":"string"}));
        }
        if name=="search_code" || name=="start_source_search" {
            properties.insert("search_mode".into(),json!({"type":"string","enum":["auto","index","scan"],"default":"auto","description":"Identifiers only: auto directly scans method references; scan supports bounded cursor pages for every identifier kind; index explicitly requests the historical index path"}));
            properties.insert("projection".into(),json!({"type":"string","enum":["full","summary","callers"],"default":"full","description":"Identifiers only: summary returns cumulative counts; callers pages unique enclosing methods; full retains instruction evidence"}));
            properties.insert("resume_cursor".into(),json!({"type":"string","description":"Opaque next_cursor from a previous scan. Keep pinned instance_id/project_id and query filters unchanged; omit offset and source_offset. Follow every source page through exhausted=true with no continuation, accumulating coverage diagnostics across every page."}));
            properties.insert("mode".into(),json!({"type":"string","enum":["source","identifiers"],"default":"source"}));
            properties.insert("match_mode".into(),json!({"type":"string","enum":["exact","contains"],"default":"contains","description":"Identifier mode only"}));
            properties.insert("case_sensitive".into(),json!({"type":"boolean","default":true,"description":"Literal/regex source and identifier matching; defaults true"}));
            properties.insert("regex".into(),json!({"type":"boolean","default":false,"description":"Source only: regular expression instead of literal text"}));
            properties.insert("scope".into(),json!({"type":"string","enum":["code","resources","all"],"default":"code","description":"Source only: include resource text and decoded XML explicitly"}));
            properties.insert("resource_prefix".into(),json!({"type":"string","maxLength":4096,"description":"Source only: independent archive path prefix for resource scope"}));
            properties.insert("symbol_kind".into(),json!({"type":"string","enum":["all","class","method","field"],"default":"all","description":"Identifier mode only"}));
            properties.insert("occurrence".into(),json!({"type":"string","enum":["all","declaration","reference"],"default":"all","description":"Identifier mode only"}));

            properties.insert("pagination".into(),json!({"type":"string","enum":["classes","hits"],"default":"hits","description":"hits (default) returns only matching source occurrences across classes until limit matches or a 20-second budget; classes scans limit classes per page. Identifier mode accepts only hits."}));
            properties.insert("source_offset".into(),json!({"type":"integer","minimum":0}));
        }
        if ["search_code","start_source_search","get_all_classes","search_classes_by_keyword"].contains(&name) {
            properties.insert("package_prefix".into(),package_prefix_schema());
        }
        if name=="start_source_search" {
            for key in ["match_mode","symbol_kind","occurrence","projection","search_mode"] { properties.remove(key); }
            properties["mode"]["enum"]=json!(["source"]);
            properties["limit"]["maximum"]=json!(500);
            properties.insert("disk_budget_bytes".into(),json!({"type":"integer","minimum":16384,"maximum":source_jobs::MAX_DISK_BYTES,"default":source_jobs::DEFAULT_DISK_BYTES,"description":"Result data plus disk offset index budget. Whole pages commit atomically; storage_limit returns an exact replay continuation for the first unpublished page."}));
        }
        if name=="get_source_search_results" {
            properties["limit"]["maximum"]=json!(500);
            properties.insert("max_output_bytes".into(),json!({"type":"integer","minimum":16384,"maximum":1048576,"default":65536}));
        }
        if ["get_source_search_status","cancel_source_search","release_source_search"].contains(&name) { properties.remove("offset"); properties.remove("limit"); }
        if ["search_method_source","search_class_source"].contains(&name) {
            properties.remove("offset");
            properties.insert("limit".into(),json!({"type":"integer","minimum":1,"maximum":100,"default":50,"description":"Maximum matching lines on this page. Each record reports the first match on that line."}));
        }
        if ["get_method_source","search_method_source","search_class_source","get_class_source","get_class_disassembly","get_android_manifest","get_resource_file","get_manifest_summary"].contains(&name) {
            properties.insert("source_hash".into(),json!({"type":"string","minLength":1,"description":"Optional source_hash from an earlier page of the same document; the request fails with SOURCE_CHANGED when the current text hashes differently"}));
        }
        if ["get_call_graph","get_call_graph_batch"].contains(&name) {
            properties.insert("dispatch_through_superclasses".into(),json!({"type":"boolean","default":false,"description":"Direct callers with call_sites or compact: include virtual invokes to overridden superclass declarations as possible dispatch with separate counts; call_sites shows the raw target"}));
            properties.insert("dispatch_through_interfaces".into(),json!({"type":"boolean","default":false,"description":"Direct callers with call_sites or compact: include interface-typed invokes as possible dispatch with separate counts; call_sites shows the raw target"}));
            properties.insert("semantic_edges".into(),json!({"type":"boolean","default":false,"description":"Caller queries only. Add labelled inferred callback entry points and possible virtual or interface dispatch. Includes interfaces introduced by subclasses inheriting this implementation. Check semantic_edges.complete. Omit dispatch_through_* options."}));
            properties.insert("semantic_method_limit".into(),json!({"type":"integer","minimum":1,"maximum":5000,"default":2048,"description":"With semantic_edges=true, maximum methods to expand per root. If budget_skips is positive, rerun from offset 0 with retry_with_semantic_method_limit."}));
            for key in ["include_source_locations","include_forwarders"] {properties.insert(key.into(),json!({"type":"boolean","default":false,"description":"call_sites only: optional bounded source mapping or verified static-forwarder metadata"}));}
            properties.insert("include_const_args".into(),json!({"type":"boolean","default":false,"description":"call_sites only: conservative CFG constant argument analysis for the returned page; unresolved values are explicit"}));
            if name=="get_call_graph" {
                properties.insert("argument_index".into(),json!({"type":"integer","minimum":0,"maximum":255,"description":"call_sites only, with argument_literal: zero-based parameter position (receiver excluded) that must be proven equal to argument_literal; implies include_const_args"}));
                properties.insert("argument_literal".into(),json!({"type":["string","integer"],"description":"call_sites only, with argument_index: exact string literal or signed 32-bit integer the argument must be proven to carry; call_sites keeps proven matches, excluded_call_sites and unresolved_call_sites bound the negative coverage per page"}));
            }
            properties.insert("direct_only".into(),json!({"type":"boolean","default":false}));
            properties.insert("projection".into(),json!({"type":"string","enum":["graph","call_sites","compact"],"default":"graph","description":"graph returns grouped nodes and edges; call_sites returns paged DEX evidence; compact returns one short edge per selected relationship"}));
            for key in ["package_prefix", "class_name", "annotation"] { properties.insert(key.into(),json!({"type":"string","minLength":1})); }
            if name=="get_call_graph" {
                properties["class_name"]["description"]=json!("Root owner when method_name is present; exact neighbor class filter when method_id is present");
                properties["descriptor"]["description"]=json!("Optional DEX descriptor when selecting the root by class_name and method_name, e.g. (I)I");
                properties.insert("neighbor_class_name".into(),json!({"type":"string","minLength":1,"description":"Exact neighboring class filter after traversal. With method_id, class_name is a legacy alias for this filter."}));
            }
            properties.insert("component_type".into(),json!({"type":"string","enum":["activity","service","receiver","provider"]}));
            properties.insert("depth".into(),json!({"type":"integer","minimum":1,"maximum":100,"description":"Defaults to 1 for call_sites and compact, and to 20 for graph; explicit values include transitive sites"}));
            properties.insert("direction".into(),json!({"type":"string","enum":["callers","callees","both"],"default":"callees"}));
        }
        if matches!(name,"get_call_graph"|"get_call_graph_batch") {
            properties.insert("max_output_bytes".into(),json!({"type":"integer","minimum":if name=="get_call_graph_batch" {32768} else {16384},"maximum":1048576,"default":65536,"description":"Serialized result-data budget. call_sites and compact pages continue with next_offset; clipped graphs include a continuation query for paged call sites."}));
        }
        if name=="get_call_graph_batch" {
            properties.insert("method_ids".into(),json!({"type":"array","minItems":1,"maxItems":16,"items":{"type":"string","minLength":1}}));
            properties.insert("method_offset".into(),json!({"type":"integer","minimum":0,"maximum":16}));
            properties["projection"]["default"]=json!("call_sites");
            properties["direction"]["default"]=json!("callers");
        }
        if name=="resolve_reference" {
            for key in ["line","column"] {properties.insert(key.into(),json!({"type":"integer","minimum":1}));}
            properties.insert("source_offset".into(),json!({"type":"integer","minimum":0}));
            properties.insert("method_id".into(),json!({"type":"string","minLength":1}));
            properties.insert("format".into(),json!({"type":"string","enum":["auto","dex"]}));
            properties.remove("offset");properties.remove("limit");
        }
        if ["get_all_classes","get_all_resource_file_names","get_strings","get_dex_strings"].contains(&name){properties.insert("query".into(),json!({"type":"string"}));}
        for (canonical, names) in feedback::argument_aliases(name) {
            for alias in names {
                let property = match canonical {
                    "limit" => {
                        let mut property = properties[canonical].clone();
                        property["description"] = json!("Alias for limit; counts Unicode characters, and conflicting values are rejected");
                        property
                    },
                    "start_line" => {
                        let mut property = properties[canonical].clone();
                        property["description"] = json!("Alias for start_line; one-based starting line, and conflicting values are rejected");
                        property
                    },
                    "values" => json!({"anyOf":[{"type":"integer"},{"type":"string","minLength":1,"maxLength":32},{"type":"array","minItems":1,"maxItems":64,"items":{"anyOf":[{"type":"integer"},{"type":"string","minLength":1,"maxLength":32}]}}],"description":"Alias for values; one value or a list"}),
                    "method_ids" => json!({"type":["string","array"],"description":"Alias for method_ids; one method selector or a list"}),
                    _ => json!({"type":"string","minLength":1,"description":format!("Alias for {canonical}; conflicting values are rejected")}),
                };
                properties.insert((*alias).into(),property);
            }
        }
        if matches!(name,"get_plugin_analysis"|"cancel_plugin_analysis") { properties["limit"]["maximum"] = json!(100); }
        let mut schema = json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
        if class_scoped(name) { schema["anyOf"] = json!([{"required":["class_id"]},{"required":["class_name"]}]); }
        if name=="find_instantiations" { schema["anyOf"]=json!([{"required":["class_id"]},{"required":["class_name"]},{"required":["allocating_class"]},{"required":["allocating_method_id"]}]); }
        if ["get_method_source","search_method_source","get_call_graph","find_field_references"].contains(&name) {
            let (id,member)=if name=="find_field_references" {("field_id","field_name")}else{("method_id","method_name")};
            schema["anyOf"]=json!([{"required":[id]},{"required":["class_name",member]}]);
        }
        if name=="find_field_references" { schema["anyOf"].as_array_mut().unwrap().push(json!({"required":["field"]})); }
        if name=="export_source" {schema["anyOf"]=json!([{"required":["class_name"]},{"required":["method_id"]}]);}
        if name=="get_guard_summary" {schema["anyOf"]=json!([{"required":["method_id"]},{"required":["caller_method_id","call_site_offset"]}]);}
        if name=="get_resource_value" {schema["anyOf"]=json!([{"required":["resource_id"]},{"required":["resource_name"]}]);}
        if name=="search_resources" {schema["anyOf"]=json!([{"required":["query"]},{"required":["queries","scope"],"properties":{"scope":{"const":"assets"}}}]);}
        for (canonical, names) in feedback::argument_aliases(name) {
            if schema["required"].as_array().unwrap().iter().any(|v| v==canonical) {
                schema["required"].as_array_mut().unwrap().retain(|v| v!=canonical);
                match schema["anyOf"].as_array_mut() {
                    None => schema["anyOf"]=json!([{"required":[canonical]}]),
                    Some(alternatives) => for option in alternatives { option["required"].as_array_mut().unwrap().push(json!(canonical)); },
                }
            }
            if let Some(alternatives)=schema["anyOf"].as_array_mut() {
                let originals=alternatives.clone();
                for option in originals { if option["required"].as_array().is_some_and(|a|a.iter().any(|v|v==canonical)) {
                    for alias in names { let mut variant=option.clone(); for key in variant["required"].as_array_mut().unwrap() { if key==canonical { *key=json!(*alias); } } alternatives.push(variant); }
                } }
            }
        }
        let description = if name == "search_code" {
            format!("{} {description} {}", source_search::COMPLETION_GUIDANCE, feedback::CLASS_LITERAL_GUIDANCE)
        } else if name == "start_source_search" {
            format!("{description} {}", feedback::CLASS_LITERAL_GUIDANCE)
        } else { description.to_owned() };
        json!({"name":name,"description":description,"inputSchema":schema,"annotations":{"readOnlyHint":!["open_apk","forget_instance","export_source","export_package_source","cancel_export","run_plugin_analysis","cancel_plugin_analysis","start_source_search","cancel_source_search","release_source_search"].contains(&name),"destructiveHint":name=="forget_instance","openWorldHint":false}})
    }).collect::<Vec<_>>()})
}
#[derive(Debug)]
pub(super) struct ArgumentError {
    pub(super) message: String,
    pub(super) details: Value,
}
impl std::fmt::Display for ArgumentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ArgumentError {}

fn arg_error(tool: &str, message: impl Into<String>, mut details: Value) -> anyhow::Error {
    if let Some(obj) = details.as_object_mut() {
        obj.entry("tool").or_insert_with(|| json!(tool));
    }
    ArgumentError {
        message: message.into(),
        details,
    }
    .into()
}

#[cfg(test)]
fn input_schema(name: &str) -> Option<Value> {
    tools_list()["tools"]
        .as_array()?
        .iter()
        .find(|t| t["name"] == name)
        .map(|t| t["inputSchema"].clone())
}

fn validate(name: &str, args: &Value) -> Result<()> {
    validate_arguments(name, args).map_err(|error| {
        if error.is::<ArgumentError>() {
            error
        } else {
            let msg = format!("{error:#}");
            ArgumentError {
                message: msg,
                details: json!({
                    "tool": name,
                    "hint": "Inspect tools/list for accepted parameters and selector combinations."
                }),
            }
            .into()
        }
    })
}

fn validate_arguments(name: &str, args: &Value) -> Result<()> {
    let provided = args;
    let Some(provided_obj) = provided.as_object() else {
        return Err(arg_error(
            name,
            "Arguments must be a JSON object",
            json!({"expected_type": "object", "received": feedback::bounded_received(provided)}),
        ));
    };
    let tools = tools_list();
    let Some(tool) = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
    else {
        return Err(arg_error(
            name,
            format!("Unknown tool: {name}"),
            json!({"hint": "Call tools/list to inspect available MCP tools."}),
        ));
    };
    let schema = &tool["inputSchema"];
    let properties = schema["properties"].as_object().unwrap();

    // Report unknown/misspelled parameters first (on raw input keys before alias rewriting)
    // with the closest valid parameter, expected type, enum choices, and numeric bounds.
    for key in provided_obj.keys() {
        if !properties.contains_key(key) {
            let (suggestion, custom_hint) = feedback::suggest_parameter(name, key, properties);
            let mut details = json!({
                "tool": name,
                "parameter": key,
            });
            let message = if let Some(sug) = &suggestion {
                details["suggestion"] = json!(sug);
                let sug_prop = &properties[sug];
                if let Some(exp) = feedback::property_expected_type(sug_prop) {
                    details["expected_type"] = json!(exp);
                }
                if let Some(choices) = sug_prop["enum"].as_array() {
                    details["allowed_values"] = json!(choices);
                }
                if let Some(min) = sug_prop.get("minimum") {
                    details["minimum"] = min.clone();
                }
                if let Some(max) = sug_prop.get("maximum") {
                    details["maximum"] = max.clone();
                }
                if let Some(hint) = custom_hint {
                    details["hint"] = json!(hint);
                }
                format!("Unknown parameter '{key}'. Did you mean '{sug}'?")
            } else {
                let aliases_set: std::collections::HashSet<&str> = feedback::argument_aliases(name)
                    .into_iter()
                    .flat_map(|(_, names)| names.iter().copied())
                    .collect();
                let valid_names: Vec<&str> = properties
                    .keys()
                    .map(String::as_str)
                    .filter(|k| !aliases_set.contains(k))
                    .take(12)
                    .collect();
                details["hint"] = json!(custom_hint.map_or_else(
                    || format!("Valid parameters include: {}", valid_names.join(", ")),
                    str::to_owned,
                ));
                format!("Unknown parameter '{key}'")
            };
            return Err(ArgumentError { message, details }.into());
        }
    }

    let normalized = feedback::aliases(name, args)?;
    let args = &normalized;
    let object = args.as_object().unwrap();

    let display_key = |canonical: &str| -> String {
        if provided_obj.contains_key(canonical) {
            return canonical.to_owned();
        }
        for (can, aliases) in feedback::argument_aliases(name) {
            if can == canonical {
                for al in aliases {
                    if provided_obj.contains_key(*al) {
                        return (*al).to_owned();
                    }
                }
            }
        }
        canonical.to_owned()
    };

    for key in schema["required"].as_array().unwrap() {
        let key = key.as_str().unwrap();
        if !object.contains_key(key) {
            let mut details = json!({"parameter": key});
            if let Some(exp) = feedback::property_expected_type(&properties[key]) {
                details["expected_type"] = json!(exp);
            }
            return Err(arg_error(name, format!("Missing {key}"), details));
        }
    }
    if class_scoped(name)
        && name != "find_instantiations"
        && !object.contains_key("class_id")
        && !object.contains_key("class_name")
    {
        return Err(arg_error(
            name,
            "Missing class selector: supply class_id or class_name (FQCN, DEX descriptor or unique short name)",
            json!({
                "parameter": "class_id",
                "expected_type": "string",
                "hint": "Supply class_id or class_name."
            }),
        ));
    }
    // Reject stringified JSON arrays early (before anyOf checks) so callers
    // passing e.g. queries="[\"a\",\"b\"]" get an exact type error rather than
    // a generic missing-selector error.
    for (key, value) in object {
        let property = &properties[key];
        if (property["type"] == "array" || property["type"] == json!(["string", "array"]))
            && feedback::is_stringified_json_array(value)
        {
            let reported_key = display_key(key);
            return Err(arg_error(
                name,
                format!(
                    "Invalid {reported_key}: expected array, received a stringified JSON array"
                ),
                json!({
                    "parameter": reported_key,
                    "received": feedback::bounded_received(value),
                    "expected_type": "array",
                    "hint": "Pass a native JSON array instead of a JSON-encoded string."
                }),
            ));
        }
    }
    if let Some(alternatives) = schema["anyOf"].as_array() {
        let satisfied = alternatives.iter().any(|a| {
            a["required"]
                .as_array()
                .unwrap()
                .iter()
                .all(|k| object.contains_key(k.as_str().unwrap()))
        });
        if !satisfied {
            let aliases_set: std::collections::HashSet<&str> = feedback::argument_aliases(name)
                .into_iter()
                .flat_map(|(_, names)| names.iter().copied())
                .collect();
            let combos: Vec<String> = alternatives
                .iter()
                .filter_map(|a| {
                    let reqs: Vec<&str> = a["required"]
                        .as_array()?
                        .iter()
                        .filter_map(Value::as_str)
                        .collect();
                    (!reqs.iter().any(|r| aliases_set.contains(r))).then(|| reqs.join(" + "))
                })
                .take(4)
                .collect();
            let primary = alternatives
                .first()
                .and_then(|a| a["required"].as_array())
                .and_then(|r| r.first())
                .and_then(Value::as_str)
                .unwrap_or("selector");
            return Err(arg_error(
                name,
                format!(
                    "Missing required selector; supply one of: {}",
                    combos.join(", or ")
                ),
                json!({
                    "parameter": primary,
                    "hint": format!("Accepted selector combinations: {}", combos.join(" | "))
                }),
            ));
        }
    }
    for (key, value) in object {
        let property = &properties[key];
        let reported_key = display_key(key);
        if name == "get_call_graph_batch" && key == "method_ids" {
            let Some(methods) = value.as_array() else {
                return Err(arg_error(
                    name,
                    format!("{reported_key} must be an array"),
                    json!({
                        "parameter": reported_key,
                        "received": feedback::bounded_received(value),
                        "expected_type": "array"
                    }),
                ));
            };
            if !(1..=16).contains(&methods.len())
                || !methods
                    .iter()
                    .all(|m| m.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 4096))
            {
                return Err(arg_error(
                    name,
                    "method_ids must contain 1..16 nonempty method selectors of at most 4096 bytes",
                    json!({
                        "parameter": reported_key,
                        "expected_type": "array",
                        "minimum": 1,
                        "maximum": 16
                    }),
                ));
            }
        } else if name == "search_resources" && key == "queries" {
            if let Err(err) = scan::asset_queries(args) {
                return Err(arg_error(
                    name,
                    format!("{err:#}"),
                    json!({
                        "parameter": "queries",
                        "received": feedback::bounded_received(value),
                        "expected_type": "array",
                        "minimum": 1,
                        "maximum": scan::MAX_ASSET_QUERIES
                    }),
                ));
            }
        } else if name == "find_integer_references" && key == "values" {
            if !value.is_array() {
                return Err(arg_error(
                    name,
                    format!("{reported_key} must be an array"),
                    json!({
                        "parameter": reported_key,
                        "received": feedback::bounded_received(value),
                        "expected_type": "array"
                    }),
                ));
            }
        } else if name == "get_call_graph" && key == "argument_literal" {
            if !(value
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 4096)
                || value.as_i64().is_some_and(|v| i32::try_from(v).is_ok()))
            {
                return Err(arg_error(
                    name,
                    "argument_literal must be a nonempty string of at most 4096 bytes or a signed 32-bit integer",
                    json!({
                        "parameter": "argument_literal",
                        "received": feedback::bounded_received(value),
                        "expected_type": "string | integer"
                    }),
                ));
            }
        } else if name == "resolve_switch_case_callers" && key == "case" {
            if value.as_i64().is_none_or(|v| i32::try_from(v).is_err()) {
                return Err(arg_error(
                    name,
                    "Invalid case: case must be a signed 32-bit integer",
                    json!({
                        "parameter": "case",
                        "received": feedback::bounded_received(value),
                        "expected_type": "integer",
                        "minimum": i32::MIN,
                        "maximum": i32::MAX
                    }),
                ));
            }
        } else if property["type"] == json!(["string", "array"]) {
            if !(value.is_string()
                || value
                    .as_array()
                    .is_some_and(|items| items.iter().all(Value::is_string)))
            {
                return Err(arg_error(
                    name,
                    format!("{reported_key} must be a string or an array of strings"),
                    json!({
                        "parameter": reported_key,
                        "received": feedback::bounded_received(value),
                        "expected_type": "string | array"
                    }),
                ));
            }
        } else if property["type"] == "string" {
            let Some(s) = value.as_str() else {
                let mut details = json!({
                    "parameter": reported_key,
                    "received": feedback::bounded_received(value),
                    "expected_type": "string",
                });
                if let Some(choices) = property["enum"].as_array() {
                    details["allowed_values"] = json!(choices);
                }
                return Err(arg_error(
                    name,
                    format!("{reported_key} must be a string"),
                    details,
                ));
            };
            if let Some(choices) = property["enum"].as_array()
                && !choices.contains(value)
            {
                let allowed_str = choices
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(arg_error(
                    name,
                    format!("Invalid {reported_key}: expected one of {allowed_str}"),
                    json!({
                        "parameter": reported_key,
                        "received": feedback::bounded_received(value),
                        "expected_type": "string",
                        "allowed_values": choices
                    }),
                ));
            }
            if property["minLength"] == 1 && s.is_empty() {
                return Err(arg_error(
                    name,
                    format!("{reported_key} must not be empty"),
                    json!({
                        "parameter": reported_key,
                        "received": "",
                        "expected_type": "string"
                    }),
                ));
            }
        } else if property["type"] == "object" {
            if !value.is_object() {
                return Err(arg_error(
                    name,
                    format!("{reported_key} must be an object"),
                    json!({
                        "parameter": reported_key,
                        "received": feedback::bounded_received(value),
                        "expected_type": "object"
                    }),
                ));
            }
        } else if property["type"] == "boolean" {
            if !value.is_boolean() {
                return Err(arg_error(
                    name,
                    format!("{reported_key} must be a boolean"),
                    json!({
                        "parameter": reported_key,
                        "received": feedback::bounded_received(value),
                        "expected_type": "boolean"
                    }),
                ));
            }
        } else {
            let minimum = property["minimum"].as_u64().unwrap_or(0);
            let maximum = property["maximum"].as_u64().unwrap_or(usize::MAX as u64);
            let enum_choices = property["enum"].as_array();
            let valid_int = value
                .as_u64()
                .is_some_and(|number| (minimum..=maximum).contains(&number))
                && enum_choices.is_none_or(|choices| choices.contains(value));
            if !valid_int {
                let mut details = json!({
                    "parameter": reported_key,
                    "received": feedback::bounded_received(value),
                    "expected_type": "integer",
                    "minimum": minimum,
                });
                if property.get("maximum").is_some() {
                    details["maximum"] = json!(maximum);
                }
                let message = if let Some(choices) = enum_choices {
                    details["allowed_values"] = json!(choices);
                    let list = choices
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    details["hint"] = json!(format!("Set {reported_key} to one of: {list}"));
                    format!("Invalid {reported_key}: expected one of {list}")
                } else if property.get("maximum").is_some() {
                    details["hint"] = json!(format!(
                        "Set {reported_key} to an integer between {minimum} and {maximum}"
                    ));
                    format!(
                        "Invalid {reported_key}: expected an integer from {minimum} to {maximum}"
                    )
                } else {
                    details["hint"] =
                        json!(format!("Set {reported_key} to an integer >= {minimum}"));
                    format!("Invalid {reported_key}: expected an integer >= {minimum}")
                };
                return Err(arg_error(name, message, details));
            }
        }
    }
    if name == "open_apk" {
        open_load_profile(args).map_err(|e| {
            arg_error(
                name,
                format!("{e:#}"),
                json!({
                    "parameter": "load_profile",
                    "allowed_values": ["standard", "large"],
                    "hint": "load_profile accepts \"standard\" or \"large\" and requires headless=true."
                }),
            )
        })?;
    }
    if name == "resolve_instance" {
        let hash = required(args, "apk_sha256")?;
        if !(hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())) {
            return Err(arg_error(
                name,
                "apk_sha256 must be the exact 64-character hexadecimal APK digest",
                json!({
                    "parameter": "apk_sha256",
                    "expected_type": "string",
                    "hint": "Pass the 64-character lowercase hex SHA-256 of the APK."
                }),
            ));
        }
    }
    if name == "search_method_source" {
        method_search::validate(args).map_err(|e| {
            let msg = format!("{e:#}");
            let param = if msg.contains("start_line") || msg.contains("resume_cursor") {
                "resume_cursor"
            } else if msg.contains("method_id") {
                "method_id"
            } else {
                "query"
            };
            arg_error(name, msg, json!({"parameter": param}))
        })?;
    }
    if name == "search_class_source" {
        method_search::validate_class(args).map_err(|e| {
            let msg = format!("{e:#}");
            let param = if msg.contains("start_line") || msg.contains("resume_cursor") {
                "resume_cursor"
            } else {
                "query"
            };
            arg_error(name, msg, json!({"parameter": param}))
        })?;
    }
    if ["get_class_source", "get_method_source"].contains(&name)
        && (args.get("line_start").is_some() || args.get("line_end").is_some())
    {
        if args.get("offset").is_some() || args.get("limit").is_some() {
            let offending = if provided_obj.contains_key("offset") {
                "offset"
            } else if provided_obj.contains_key("max_chars") {
                "max_chars"
            } else {
                "limit"
            };
            return Err(arg_error(
                name,
                format!(
                    "CONFLICTING_ARGUMENTS: {offending} cannot be combined with line_start/line_end"
                ),
                json!({
                    "parameter": offending,
                    "hint": "Use line_start/line_end for one-based inclusive line ranges, or offset/limit for Unicode character paging, not both."
                }),
            ));
        }
        if let (Some(start), Some(end)) = (args["line_start"].as_u64(), args["line_end"].as_u64())
            && end < start
        {
            return Err(arg_error(
                name,
                format!("INVALID_LINE_RANGE: line_end ({end}) must be >= line_start ({start})"),
                json!({
                    "parameter": "line_end",
                    "received": end,
                    "expected_type": "integer",
                    "minimum": start,
                    "hint": "Specify one-based inclusive line numbers with line_end >= line_start."
                }),
            ));
        }
    }
    if name == "get_class_source" {
        if (args.get("line_start").is_some() || args.get("line_end").is_some())
            && (args.get("method_name").is_some() || args.get("descriptor").is_some())
        {
            return Err(arg_error(
                name,
                "CONFLICTING_ARGUMENTS: method_name/descriptor anchoring cannot be combined with line_start/line_end",
                json!({
                    "parameter": "method_name",
                    "hint": "Use method_name to anchor near a declaration, or line_start/line_end to fetch a specific line range."
                }),
            ));
        }
        let descriptor = args["descriptor"].as_str();
        if let Some(method_name) = args["method_name"].as_str() {
            crate::method_lookup::validate_named_method(method_name, descriptor).map_err(|e| {
                arg_error(name, format!("{e:#}"), json!({"parameter": "method_name"}))
            })?;
        } else if descriptor.is_some() {
            return Err(arg_error(
                name,
                "descriptor requires method_name",
                json!({
                    "parameter": "descriptor",
                    "hint": "Supply method_name alongside descriptor, or omit descriptor."
                }),
            ));
        }
    }
    if name == "find_implementations"
        && let Some(selector) = args["declares_method"].as_str()
    {
        review::declaration_filter(selector).map_err(|e| {
            arg_error(
                name,
                format!("{e:#}"),
                json!({"parameter": "declares_method"}),
            )
        })?;
    }
    if name == "find_network_stacks"
        && args["include_observer"] == true
        && args["projection"] != "hook_maps"
    {
        return Err(arg_error(
            name,
            "include_observer requires projection=hook_maps",
            json!({
                "parameter": "include_observer",
                "hint": "Set projection=\"hook_maps\" when include_observer=true."
            }),
        ));
    }
    if name == "get_guard_summary" {
        let method = args.get("method_id").is_some();
        let caller = args.get("caller_method_id").is_some();
        let site = args.get("call_site_offset").is_some();
        if !if method {
            !caller && !site
        } else {
            caller && site
        } {
            return Err(arg_error(
                name,
                "Supply either exact method_id or caller_method_id and call_site_offset",
                json!({
                    "parameter": if method { "caller_method_id" } else { "call_site_offset" },
                    "hint": "Pass method_id alone, or pass caller_method_id + call_site_offset without method_id."
                }),
            ));
        }
    }
    if name == "get_call_graph_batch" {
        let mut query = args.clone();
        let object = query.as_object_mut().unwrap();
        let methods = object.remove("method_ids").unwrap();
        object.remove("method_offset");
        let len = methods.as_array().unwrap().len() as u64;
        if args["method_offset"].as_u64().unwrap_or(0) > len {
            return Err(arg_error(
                name,
                "method_offset exceeds method_ids length",
                json!({
                    "parameter": "method_offset",
                    "minimum": 0,
                    "maximum": len,
                    "expected_type": "integer"
                }),
            ));
        }
        object.entry("projection").or_insert(json!("call_sites"));
        object.entry("direction").or_insert(json!("callers"));
        for method in methods.as_array().unwrap() {
            query["method_id"] = method.clone();
            validate("get_call_graph", &query)?;
        }
    }
    if name == "resolve_reference" {
        if (args.get("source_offset").is_some()) == (args.get("line").is_some()) {
            return Err(arg_error(
                name,
                "Supply source_offset or line (optionally column)",
                json!({
                    "parameter": "line",
                    "hint": "Provide either source_offset (zero-based chars) or line (one-based, with optional column), not both."
                }),
            ));
        }
        if args.get("column").is_some() && args.get("line").is_none() {
            return Err(arg_error(
                name,
                "column requires line",
                json!({"parameter": "column", "hint": "Supply one-based line alongside column."}),
            ));
        }
        if args.get("format").is_some() && args.get("method_id").is_none() {
            return Err(arg_error(
                name,
                "format requires method_id",
                json!({"parameter": "format", "hint": "format applies only to method-scoped resolve_reference."}),
            ));
        }
    }
    if name == "get_call_graph"
        && (args["include_source_locations"] == true || args["include_forwarders"] == true)
        && args["projection"] != "call_sites"
    {
        let param = if args["include_source_locations"] == true {
            "include_source_locations"
        } else {
            "include_forwarders"
        };
        return Err(arg_error(
            name,
            "Source locations and forwarders require projection=call_sites",
            json!({"parameter": param, "hint": "Set projection=\"call_sites\"."}),
        ));
    }
    if name == "get_call_graph"
        && args["include_const_args"] == true
        && args["projection"] != "call_sites"
    {
        return Err(arg_error(
            name,
            "include_const_args requires projection=call_sites",
            json!({"parameter": "include_const_args", "hint": "Set projection=\"call_sites\"."}),
        ));
    }
    if name == "get_call_graph"
        && (args.get("argument_index").is_some() || args.get("argument_literal").is_some())
    {
        if !(args.get("argument_index").is_some() && args.get("argument_literal").is_some()) {
            let missing = if args.get("argument_index").is_none() {
                "argument_index"
            } else {
                "argument_literal"
            };
            return Err(arg_error(
                name,
                "argument_index and argument_literal must be supplied together",
                json!({"parameter": missing, "hint": "Pass both argument_index and argument_literal with projection=\"call_sites\"."}),
            ));
        }
        if args["projection"] != "call_sites" {
            return Err(arg_error(
                name,
                "argument_index/argument_literal require projection=call_sites",
                json!({"parameter": "argument_index", "hint": "Set projection=\"call_sites\"."}),
            ));
        }
    }
    if name == "find_integer_references" {
        crate::integer_references::validate(args)
            .map_err(|e| arg_error(name, format!("{e:#}"), json!({"parameter": "values"})))?;
    }
    if name == "find_type_references"
        && args["group_by"] == "owner_and_kind"
        && args["projection"] != "compact"
    {
        return Err(arg_error(
            name,
            "group_by=owner_and_kind requires projection=compact",
            json!({
                "parameter": "group_by",
                "hint": "Set projection=\"compact\" when group_by=\"owner_and_kind\"."
            }),
        ));
    }
    if name == "export_package_source" {
        crate::package_scope::PackageScope::for_export(&args["package_prefix"]).map_err(|e| {
            arg_error(
                name,
                format!("{e:#}"),
                json!({"parameter": "package_prefix"}),
            )
        })?;
    }
    if [
        "search_code",
        "get_all_classes",
        "search_classes_by_keyword",
        "get_hook_targets",
    ]
    .contains(&name)
    {
        crate::package_scope::PackageScope::from_args(args).map_err(|e| {
            arg_error(
                name,
                format!("{e:#}"),
                json!({"parameter": "package_prefix"}),
            )
        })?;
    }
    if name == "start_source_search" {
        source_jobs::validate_start(args)
            .map_err(|e| arg_error(name, format!("{e:#}"), json!({"parameter": "query"})))?;
    }
    if name == "search_code" {
        if args["mode"] == "identifiers" {
            if let Some(bad) = ["regex", "scope", "resource_prefix"]
                .into_iter()
                .find(|key| args.get(*key).is_some())
            {
                return Err(arg_error(
                    name,
                    "Source options require mode=source",
                    json!({
                        "parameter": bad,
                        "hint": "Omit regex, scope and resource_prefix when mode=\"identifiers\", or use mode=\"source\"."
                    }),
                ));
            }
            crate::identifier_search::validate(args)
                .map_err(|e| arg_error(name, format!("{e:#}"), json!({"parameter": "query"})))?;
        } else if let Some(bad) = [
            "match_mode",
            "symbol_kind",
            "occurrence",
            "projection",
            "search_mode",
        ]
        .into_iter()
        .find(|key| args.get(*key).is_some())
        {
            return Err(arg_error(
                name,
                "Identifier filters require mode=identifiers",
                json!({
                    "parameter": bad,
                    "hint": "Set mode=\"identifiers\" to use identifier filters, or omit them for source search."
                }),
            ));
        }
    }

    if ["get_manifest_summary", "get_manifest_components"].contains(&name) {
        if let Some(fields) = args["fields"].as_str() {
            let allowed = crate::manifest_summary::RECORD_FIELDS;
            let invalid: Vec<_> = fields
                .split(',')
                .map(str::trim)
                .filter(|field| !allowed.contains(field))
                .collect();
            if !invalid.is_empty() {
                return Err(ArgumentError {
                    message: format!("Unknown manifest record field(s): {}; allowed fields: {}", invalid.join(", "), allowed.join(", ")),
                    details: json!({"tool":name,"parameter":"fields","invalid_fields":invalid,"allowed_fields":allowed}),
                }.into());
            }
        }
        if name == "get_manifest_summary" {
            if args["format"] == "exposure" && manifest_filtered(args) {
                return Err(arg_error(
                    name,
                    "exposure format requires an unfiltered manifest query",
                    json!({"parameter": "format", "hint": "Omit manifest filters with format=\"exposure\", or use format=\"records\"."}),
                ));
            }
            if (args.get("projection").is_some() || args.get("fields").is_some())
                && !manifest_filtered(args)
            {
                let param = if args.get("projection").is_some() {
                    "projection"
                } else {
                    "fields"
                };
                return Err(arg_error(
                    name,
                    "projection and fields require records format or a manifest filter",
                    json!({"parameter": param, "hint": "Set format=\"records\" or supply a component filter, or call get_manifest_components."}),
                ));
            }
            if args["format"] == "counts"
                && let Some(bad) = ["projection", "fields", "offset", "limit"]
                    .into_iter()
                    .find(|key| args.get(*key).is_some())
            {
                return Err(arg_error(
                    name,
                    "counts format returns one unpaged object; projection, fields, offset and limit do not apply",
                    json!({"parameter": bad, "hint": "Omit projection, fields, offset and limit when format=\"counts\"."}),
                ));
            }
        }
    }
    if name == "get_manifest_summary"
        && manifest_filtered(args)
        && args["limit"].as_u64().unwrap_or(100) > 500
    {
        return Err(arg_error(
            name,
            "Filtered manifest record limit must be <=500",
            json!({
                "parameter": "limit",
                "received": args["limit"],
                "expected_type": "integer",
                "minimum": 1,
                "maximum": 500
            }),
        ));
    }
    if name == "get_call_graph" {
        validate_graph_root(args)
            .map_err(|e| arg_error(name, format!("{e:#}"), json!({"parameter": "method_id"})))?;
        if args["direct_only"] == true && args["depth"].as_u64().unwrap_or(1) != 1 {
            return Err(arg_error(
                name,
                "direct_only requires depth=1 when depth is supplied",
                json!({"parameter": "depth", "hint": "Omit depth or set depth=1 when direct_only=true."}),
            ));
        }
        if args.get("semantic_method_limit").is_some() && args["semantic_edges"] != true {
            return Err(arg_error(
                name,
                "semantic_method_limit requires semantic_edges=true",
                json!({"parameter":"semantic_method_limit","hint":"Set semantic_edges=true and direction=\"callers\"."}),
            ));
        }
        if args["semantic_edges"] == true {
            if args["direction"] != "callers" {
                return Err(arg_error(
                    name,
                    "semantic_edges requires direction=callers",
                    json!({"parameter": "semantic_edges", "hint": "Set direction=\"callers\" when semantic_edges=true."}),
                ));
            }
            if args["dispatch_through_interfaces"] == true
                || args["dispatch_through_superclasses"] == true
            {
                return Err(arg_error(
                    name,
                    "semantic_edges already includes transitive interface and virtual dispatch; omit dispatch_through_interfaces and dispatch_through_superclasses",
                    json!({"parameter": "semantic_edges", "hint": "Omit dispatch_through_interfaces and dispatch_through_superclasses when semantic_edges=true."}),
                ));
            }
        }
        if !matches!(args["projection"].as_str(), Some("call_sites" | "compact"))
            && (args.get("offset").is_some() || args.get("limit").is_some())
        {
            let param = if args.get("offset").is_some() {
                "offset"
            } else {
                "limit"
            };
            return Err(arg_error(
                name,
                "offset and limit require projection=call_sites or projection=compact",
                json!({"parameter": param, "hint": "Set projection=\"call_sites\" or projection=\"compact\" to paginate."}),
            ));
        }
    }
    Ok(())
}
struct OpenedInstance {
    path: PathBuf,
    id: String,
    // Own the headless service until the gateway closes; Drop cancels work and unregisters.
    server: Option<Server>,
    load_profile: LoadLimits,
}

impl Drop for OpenedInstance {
    fn drop(&mut self) {
        if let Some(server) = &self.server {
            // A headless gateway exits immediately after EOF. Drain source files
            // here rather than relying on listener threads running after main exits.
            server.stop.store(true, Ordering::Relaxed);
            server.cancel_request();
            server.plugins.cancel_all();
            server.source_jobs.shutdown_and_drain();
        }
    }
}

fn open_load_profile(args: &Value) -> Result<LoadLimits> {
    let profile = match args.get("load_profile") {
        None if args["headless"] != true => LoadLimits::Large,
        None => LoadLimits::Standard,
        Some(value) if value == "standard" => LoadLimits::Standard,
        Some(value) if value == "large" => LoadLimits::Large,
        Some(_) => bail!("Invalid load_profile: expected standard or large"),
    };
    ensure!(
        args.get("load_profile").is_none() || args["headless"] == true,
        "load_profile requires headless=true; GUI projects automatically use the large profile"
    );
    Ok(profile)
}

fn open_apk_request(
    args: &Value,
    opened: &mut std::collections::HashMap<String, OpenedInstance>,
    directory: PathBuf,
) -> Result<Value> {
    let path = PathBuf::from(required(args, "path")?).canonicalize()?;
    ensure!(
        path.is_file()
            && path.extension().is_some_and(|e| {
                ["apk", "xapk", "apks"]
                    .iter()
                    .any(|format| e.eq_ignore_ascii_case(format))
            }),
        "Expected a local APK, XAPK, or APKS file"
    );
    let key = required(args, "request_key")?;
    let headless = args["headless"].as_bool().unwrap_or(false);
    let profile = open_load_profile(args)?;
    if let Some(existing) = opened.get(key) {
        ensure!(
            existing.path == path && existing.server.is_some() == headless,
            "request_key belongs to a different package or launch mode; use a new request_key"
        );
        ensure!(
            existing.load_profile == profile,
            "REQUEST_KEY_CONFLICT: request_key already uses load_profile={}; use a new request_key for load_profile={}",
            existing.load_profile.name(),
            profile.name()
        );
        return Ok(
            json!({"instance_id":existing.id,"state":"launching","apk_path":path,"headless":headless,"load_profile":profile.name()}),
        );
    }
    let id = random_id()?;
    if headless {
        let server = Server::start_with_limits_in(path.clone(), directory, id.clone(), profile)?;
        opened.insert(
            key.into(),
            OpenedInstance {
                path: path.clone(),
                id: id.clone(),
                server: Some(server),
                load_profile: profile,
            },
        );
        return Ok(
            json!({"instance_id":id,"state":"launching","apk_path":path,"headless":true,"load_profile":profile.name(),"lifetime":"this MCP gateway connection","next_action":"Poll get_instance_info until Running, then pin its project_id"}),
        );
    }
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .arg(&path)
        .env("RDX_MCP_AUTO_START", "1")
        .env("RDX_MCP_INSTANCE", &id)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    thread::spawn(move || {
        let _ = child.wait();
    });
    opened.insert(
        key.into(),
        OpenedInstance {
            path: path.clone(),
            id: id.clone(),
            server: None,
            load_profile: profile,
        },
    );
    Ok(json!({"instance_id":id,"state":"launching","apk_path":path,"load_profile":profile.name()}))
}

/// Only the owning gateway can release an explicitly opened headless project.
fn close_project_request(
    args: &Value,
    opened: &mut std::collections::HashMap<String, OpenedInstance>,
) -> Result<Value> {
    let id = required(args, "instance_id")?;
    let key = opened.iter().find(|(_, value)| value.id == id)
        .map(|(key, _)| key.clone())
        .context("PROJECT_NOT_OWNED: close_project can only close headless projects opened by this MCP connection; GUI and other connections' projects are preserved")?;
    let instance = &opened[&key];
    let server = instance
        .server
        .as_ref()
        .context("GUI_PROJECT: close_project cannot close a GUI window")?;
    let status = server.status();
    ensure!(
        if status.project_id.is_empty() {
            args.get("project_id").is_none()
        } else {
            args["project_id"].as_str() == Some(status.project_id.as_str())
        },
        "PROJECT_CHANGED: supply the current project_id from get_instance_info before closing"
    );
    let instance = opened.remove(&key).expect("owned project checked above");
    drop(instance);
    Ok(
        json!({"instance_id":id,"project_id":status.project_id,"instance_mode":"headless",
        "closed":true,"cancellation_requested":true,
        "scope":"This connection's headless project; in-flight workers finish cooperative cancellation. APKs and exported files are preserved."}),
    )
}

fn describe_ownership(
    info: &mut Value,
    opened: &std::collections::HashMap<String, OpenedInstance>,
) {
    let owned = info["instance_id"]
        .as_str()
        .and_then(|id| opened.values().find(|instance| instance.id == id));
    if let Some(instance) = owned {
        info["instance_mode"] = json!(if instance.server.is_some() {
            "headless"
        } else {
            "gui"
        });
    } else if info.get("instance_mode").is_none() {
        info["instance_mode"] = json!("unknown");
    }
    info["owned_by_this_connection"] = json!(owned.is_some());
    info["can_close_project"] = json!(owned.is_some_and(|instance| instance.server.is_some()));
}

fn gateway_call(
    name: &str,
    args: &Value,
    opened: &mut std::collections::HashMap<String, OpenedInstance>,
) -> Result<Value> {
    validate(name, args)?;
    let normalized = feedback::aliases(name, args)?;
    let args = &normalized;
    if name == "close_project" {
        return close_project_request(args, opened);
    }
    if name == "forget_instance" {
        return forget_instance_in(&registry()?, required(args, "instance_id")?);
    }
    if name == "open_apk" {
        return open_apk_request(args, opened, registry()?);
    }
    if name == "list_instances" || name == "get_health" {
        let (entries, registry_complete) = registration_snapshot(&registry()?)?;
        let mut result = discover_snapshot(&entries, args, registry_complete)?;
        if let Some(items) = result["items"].as_array_mut() {
            for info in items {
                describe_ownership(info, opened);
            }
        }
        if name == "get_health" {
            result["gateway"] = build_identity();
            result["transport"] = json!("connected");
            result["guidance"] = json!(
                "No registrations: enable MCP in the GUI or use open_apk. Unreachable registration: check the GUI and retry discovery, or explicitly forget_instance for stale discovery metadata. Transport closed before a tool response: reconnect/restart the MCP connector; a running GUI does not imply a running gateway. Each GUI request opens a fresh local connection."
            );
        }
        return Ok(result);
    }
    let id = required(args, "instance_id")?;
    let entries = registrations()?;
    let entry = entries
        .iter()
        .find(|r| r.instance_id == id)
        .context("INSTANCE_NOT_FOUND")?;
    let mut result = remote(entry, name, args)?;
    if name == "get_instance_info" {
        describe_ownership(&mut result, opened);
    }
    Ok(result)
}
#[path = "mcp_gateway.rs"]
mod gateway;
/// Newline-delimited stdio MCP. May own explicitly opened headless services.
pub fn run_stdio() -> Result<()> {
    gateway::run()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn headless_close_is_owned_pinned_and_preserves_other_projects() {
        let dir = TestDir::new();
        let (first, record, args) = start(&dir, "hello.apk");
        let weak_jobs = Arc::downgrade(&first.source_jobs);
        let (second, second_record, _) = start(&dir, "hello.apk");
        let snapshot = ProjectSnapshot::open(&fixture("hello.apk")).unwrap();
        let gui = Server::start_shared_in(snapshot, dir.0.clone(), random_id().unwrap()).unwrap();
        let (gui_record, _) = wait_shared(&gui);
        assert_eq!(
            remote(&record, "get_instance_info", &json!({})).unwrap()["instance_mode"],
            "headless"
        );
        assert_eq!(
            remote(&gui_record, "get_instance_info", &json!({})).unwrap()["instance_mode"],
            "gui"
        );
        let mut opened = std::collections::HashMap::from([
            (
                "first".into(),
                OpenedInstance {
                    path: fixture("hello.apk"),
                    id: first.instance_id.clone(),
                    server: Some(first),
                    load_profile: LoadLimits::Standard,
                },
            ),
            (
                "second".into(),
                OpenedInstance {
                    path: fixture("hello.apk"),
                    id: second.instance_id.clone(),
                    server: Some(second),
                    load_profile: LoadLimits::Standard,
                },
            ),
            (
                "gui".into(),
                OpenedInstance {
                    path: fixture("hello.apk"),
                    id: gui.instance_id.clone(),
                    server: None,
                    load_profile: LoadLimits::Standard,
                },
            ),
        ]);
        let mut info = remote(&record, "get_instance_info", &json!({})).unwrap();
        describe_ownership(&mut info, &opened);
        assert_eq!(info["can_close_project"], true);
        assert_eq!(info["owned_by_this_connection"], true);
        assert!(
            close_project_request(&args, &mut Default::default())
                .unwrap_err()
                .to_string()
                .contains("PROJECT_NOT_OWNED")
        );
        assert!(
            close_project_request(&json!({"instance_id":gui.instance_id}), &mut opened)
                .unwrap_err()
                .to_string()
                .contains("GUI_PROJECT")
        );
        for invalid in [
            json!({"instance_id":record.instance_id}),
            json!({"instance_id":record.instance_id,"project_id":"wrong"}),
        ] {
            assert!(
                close_project_request(&invalid, &mut opened)
                    .unwrap_err()
                    .to_string()
                    .contains("PROJECT_CHANGED")
            );
        }
        assert_eq!(opened.len(), 3);
        // A retained background result must be released together with its project.
        let mut search = args.clone();
        search["query"] = json!("answer");
        let job = remote(&record, "start_source_search", &search).unwrap();
        assert!(job["data"]["job_id"].is_string());
        let reply = close_project_request(&args, &mut opened).unwrap();
        assert_eq!(reply["closed"], true);
        assert!(!dir.0.join(format!("{}.json", record.instance_id)).exists());
        assert!(!opened.contains_key("first"));
        assert!(fixture("hello.apk").is_file());
        assert_eq!(
            remote(&second_record, "get_instance_info", &json!({})).unwrap()["state"],
            "Running"
        );
        assert_eq!(
            remote(&gui_record, "get_instance_info", &json!({})).unwrap()["state"],
            "Running"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while weak_jobs.upgrade().is_some() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            weak_jobs.upgrade().is_none(),
            "closed project still retains its job controller"
        );
        assert!(
            close_project_request(&args, &mut opened)
                .unwrap_err()
                .to_string()
                .contains("PROJECT_NOT_OWNED")
        );
        let reopened = open_apk_request(
            &json!({"path":fixture("hello.apk"),"request_key":"first","headless":true}),
            &mut opened,
            dir.0.clone(),
        )
        .unwrap();
        assert_ne!(reopened["instance_id"], record.instance_id);
    }

    #[test]
    fn headless_close_supports_failed_loads_and_legacy_modes_are_unknown() {
        let dir = TestDir::new();
        let path = dir.0.join("invalid.apk");
        fs::write(&path, b"invalid").unwrap();
        let server = Server::start_in(path.clone(), dir.0.clone(), random_id().unwrap()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while server.status().state == "Loading" && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(server.status().state, "Failed");
        let id = server.instance_id.clone();
        let mut opened = std::collections::HashMap::from([(
            "failed".into(),
            OpenedInstance {
                path,
                id: id.clone(),
                server: Some(server),
                load_profile: LoadLimits::Standard,
            },
        )]);
        assert_eq!(
            close_project_request(&json!({"instance_id":id}), &mut opened).unwrap()["closed"],
            true
        );
        let legacy: Registration = serde_json::from_value(
            json!({"instance_id":"legacy","address":"127.0.0.1:1234","token":"test"}),
        )
        .unwrap();
        assert!(legacy.instance_mode == InstanceMode::Unknown);
        let mut info = json!({"instance_id":"legacy"});
        describe_ownership(&mut info, &opened);
        assert_eq!(info["instance_mode"], "unknown");
        assert_eq!(info["can_close_project"], false);
        validate("close_project", &json!({"instance_id":"id"})).unwrap();
        assert!(validate("close_project", &json!({})).is_err());
    }

    #[test]
    fn missing_fqcn_suggests_loaded_exact_simple_names_without_selecting() {
        let project = Project {
            classes: vec![
                "com.baogong.app_login.LoginActivity".into(),
                "other.LoginActivity".into(),
                "other.LoginActivities".into(),
            ],
            resources: vec![],
        };
        let error = resolve_class_id(&project, "com.baogong.app_login.activity.LoginActivity")
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("SYMBOL_NOT_FOUND:"));
        assert!(error.contains(
            "\"candidates\":[\"com.baogong.app_login.LoginActivity\",\"other.LoginActivity\"]"
        ));
        assert!(error.contains("\"candidate_count\":2"));
        assert!(!error.contains("LoginActivities"));
        assert!(
            resolve_class_id(&project, "LoginActivity")
                .unwrap_err()
                .to_string()
                .contains("AMBIGUOUS_CLASS")
        );
        assert_eq!(
            resolve_class_id(&project, "Lcom/baogong/app_login/LoginActivity;").unwrap(),
            "com.baogong.app_login.LoginActivity"
        );
        let descriptor_error =
            resolve_class_id(&project, "Lcom/baogong/app_login/activity/LoginActivity;")
                .unwrap_err()
                .to_string();
        assert!(descriptor_error.contains("\"candidate_count\":2"));
        assert!(
            resolve_class_id(&project, "missing.Unknown")
                .unwrap_err()
                .to_string()
                .contains("\"candidates\":[]")
        );
    }

    #[test]
    fn class_suggestions_are_sorted_bounded_and_keep_exact_and_unique_lookup() {
        let mut project = Project {
            classes: (0..30)
                .rev()
                .map(|i| format!("package{i:02}.LoginActivity"))
                .collect(),
            resources: vec![],
        };
        let error = resolve_class_id(&project, "stale.LoginActivity")
            .unwrap_err()
            .to_string();
        let detail: Value = serde_json::from_str(error.split_once("; ").unwrap().1).unwrap();
        assert_eq!(detail["candidate_count"], 30);
        assert_eq!(detail["candidates_truncated"], true);
        assert_eq!(detail["candidates"].as_array().unwrap().len(), 20);
        assert_eq!(detail["candidates"][0], "package00.LoginActivity");
        assert_eq!(
            resolve_class_id(&project, "package29.LoginActivity").unwrap(),
            "package29.LoginActivity"
        );
        project.classes = vec!["package.LoginActivity".into()];
        assert_eq!(
            resolve_class_id(&project, "LoginActivity").unwrap(),
            "package.LoginActivity"
        );
        project.classes = vec![format!("{}.LoginActivity", "x".repeat(16384))];
        let error = resolve_class_id(&project, "stale.LoginActivity")
            .unwrap_err()
            .to_string();
        assert!(error.contains("\"candidates\":[]"));
        assert!(error.contains("\"candidates_truncated\":true"));
    }
    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("rdx-mcp-{}", random_id().unwrap()));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }
    fn start_path(dir: &TestDir, path: PathBuf) -> (Server, Registration, Value) {
        let server = Server::start_in(path, dir.0.clone(), random_id().unwrap()).unwrap();
        let record: Registration =
            serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
        for _ in 0..6000 {
            let status = server.status();
            assert_ne!(status.state, "Failed", "{}", status.last_error);
            if status.state == "Running" {
                let args = json!({"instance_id":server.instance_id,"project_id":status.project_id});
                return (server, record, args);
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("Instance did not become ready")
    }
    fn start(dir: &TestDir, name: &str) -> (Server, Registration, Value) {
        start_path(dir, fixture(name))
    }

    fn wait_shared(server: &Server) -> (Registration, Value) {
        let record: Registration =
            serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
        for _ in 0..6000 {
            let status = server.status();
            assert_ne!(status.state, "Failed", "{}", status.last_error);
            if status.state == "Running" {
                return (
                    record,
                    json!({"instance_id": server.instance_id, "project_id": status.project_id}),
                );
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("Shared instance did not become ready")
    }

    #[test]
    fn shared_project_reuses_dex_resources_archive_and_releases_service_ownership() {
        let snapshot = ProjectSnapshot::open(&fixture("navigation.apk")).unwrap();
        let owner = Arc::downgrade(&snapshot.project);
        let loaded =
            LoadedProject::from_snapshot(snapshot.clone(), Arc::new(AtomicBool::new(false)))
                .unwrap();
        let gui = snapshot.engine();
        let service = loaded.engine.lock().unwrap();
        for class in &snapshot.project().classes {
            assert!(std::ptr::eq(
                gui.dex_class(class).unwrap(),
                service.dex_class(class).unwrap()
            ));
            assert!(std::ptr::eq(
                gui.dex_class(class).unwrap(),
                loaded.analysis_snapshot.dex_class(class).unwrap()
            ));
        }
        assert!(std::ptr::eq(gui.resource_table(), service.resource_table()));
        assert!(Arc::ptr_eq(
            &gui.prepared_container().unwrap(),
            &service.prepared_container().unwrap()
        ));
        assert!(Arc::ptr_eq(&snapshot.project, &loaded.project));
        drop(service);
        drop(loaded);
        assert!(owner.upgrade().is_some());
        drop(snapshot);
        assert!(owner.upgrade().is_none());
    }

    #[test]
    fn shared_project_service_restart_preserves_gui_and_rejects_stale_identity() {
        let dir = TestDir::new();
        let mut opens = 0;
        let path = fixture("navigation.apk");
        let snapshot = ProjectSnapshot::open_with(&path, |engine| {
            opens += 1;
            engine.open(&path)
        })
        .unwrap();
        let class = snapshot.project().classes[0].clone();
        let mut gui = snapshot.engine().clone();
        let expected = gui.decompile(&class).unwrap();
        let usage = gui.usage_index_handle().unwrap();
        let server =
            Server::start_shared_in(snapshot.clone(), dir.0.clone(), random_id().unwrap()).unwrap();
        let (record, mut args) = wait_shared(&server);
        args["class_id"] = json!(class);
        let source = remote(&record, "get_class_source", &args).unwrap();
        assert_eq!(source["data"]["text"], expected);
        server.cancel_request();
        drop(server);
        assert_eq!(gui.decompile(&class).unwrap(), expected);
        let restarted =
            Server::start_shared_in(snapshot.clone(), dir.0.clone(), record.instance_id.clone())
                .unwrap();
        let (record, fresh) = wait_shared(&restarted);
        assert_ne!(fresh["project_id"], args["project_id"]);
        assert!(
            remote(&record, "get_class_source", &args)
                .unwrap_err()
                .to_string()
                .contains("PROJECT_CHANGED")
        );
        assert!(remote(&record, "get_all_classes", &fresh).is_ok());
        for _ in 0..1000 {
            if usage.stats().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            usage.stats().is_some(),
            "Stopping MCP cancelled the GUI usage index"
        );
        assert!(!usage.stats().unwrap().fallback);
        drop(restarted);
        for _ in 0..1000 {
            if Arc::strong_count(&snapshot.project) == 1 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            Arc::strong_count(&snapshot.project),
            1,
            "Stopped service retained the project"
        );
        assert_eq!(opens, 1);
    }

    #[test]
    fn shared_project_rejects_file_changes_and_mismatched_loader_paths() {
        let dir = TestDir::new();
        let path = dir.0.join("project.apk");
        fs::copy(fixture("navigation.apk"), &path).unwrap();
        let snapshot = ProjectSnapshot::open(&path).unwrap();
        fs::copy(fixture("hello.apk"), &path).unwrap();
        assert!(
            snapshot
                .verify_current()
                .unwrap_err()
                .to_string()
                .contains("PROJECT_CHANGED")
        );
        let server =
            Server::start_shared_in(snapshot, dir.0.clone(), random_id().unwrap()).unwrap();
        for _ in 0..1000 {
            if server.status().state != "Loading" {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(server.status().state, "Failed");
        assert!(server.status().last_error.contains("PROJECT_CHANGED"));
        let mismatch =
            ProjectSnapshot::open_with(&path, |engine| engine.open(&fixture("hello.apk")));
        assert!(
            mismatch
                .err()
                .unwrap()
                .to_string()
                .contains("does not match")
        );
        let changed = ProjectSnapshot::open_with(&path, |engine| {
            let project = engine.open(&path)?;
            fs::copy(fixture("navigation.apk"), &path)?;
            Ok(project)
        });
        assert!(
            changed
                .err()
                .unwrap()
                .to_string()
                .contains("PROJECT_CHANGED")
        );
    }

    #[test]
    #[ignore = "Manual isolated-process memory comparison; requires RDX_MEMORY_APK and RDX_MEMORY_MODE"]
    fn shared_project_memory_comparison() {
        let path = PathBuf::from(std::env::var("RDX_MEMORY_APK").unwrap());
        let mode = std::env::var("RDX_MEMORY_MODE").unwrap();
        let snapshot = ProjectSnapshot::open(&path).unwrap();
        let dir = TestDir::new();
        let service_snapshot = match mode.as_str() {
            "shared" => snapshot.clone(),
            "duplicate" => ProjectSnapshot::open(&path).unwrap(),
            _ => panic!("Expected shared or duplicate mode"),
        };
        let indexes = [
            snapshot.engine().usage_index_handle().unwrap(),
            service_snapshot.engine().usage_index_handle().unwrap(),
        ];
        let server =
            Server::start_shared_in(service_snapshot, dir.0.clone(), random_id().unwrap()).unwrap();
        let (record, args) = wait_shared(&server);
        for index in indexes {
            for _ in 0..6000 {
                if index.stats().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(!index.stats().expect("Usage index did not settle").fallback);
        }
        let health = remote(&record, "get_all_classes", &args).unwrap();
        let marker = PathBuf::from(std::env::var("RDX_MEMORY_READY").unwrap());
        fs::write(
            &marker,
            serde_json::to_vec(&json!({"pid": std::process::id(), "mode": mode,
            "classes": snapshot.project().classes.len(), "sha256": server.status().apk_sha256,
            "service_total": health["data"]["total"]}))
            .unwrap(),
        )
        .unwrap();
        for _ in 0..300 {
            if marker.with_extension("release").exists() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!("Memory sampler did not release the benchmark");
    }

    #[test]
    fn code_search_hit_cursor_does_not_skip_the_rest_of_a_class() {
        let mut engine = NativeEngine::start().unwrap();
        let _project = engine.open(&fixture("navigation.apk")).unwrap();
        let source = engine
            .decompile_search_cancellable("sample.Caller", &AtomicBool::new(false))
            .unwrap();
        let expected: Vec<_> = source
            .source
            .match_indices(" ")
            .map(|(b, _)| source.source[..b].chars().count())
            .collect();
        assert!(expected.len() > 100);
        let project = Project {
            classes: vec!["sample.Caller".into()],
            resources: vec![],
        };
        let mut args = json!({"query":" "});
        let mut found = Vec::new();
        for _ in 0..100 {
            let page = search_code(&mut engine, &project, &args, &AtomicBool::new(false)).unwrap();
            found.extend(
                page["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|hit| hit["start"].as_u64().unwrap() as usize),
            );
            if page["exhausted"] == true {
                break;
            }
            args["offset"] = page["next_offset"].clone();
            args["source_offset"] = page["next_source_offset"].clone();
        }
        assert_eq!(found, expected);
        let absent = Project {
            classes: vec!["missing.Class".into()],
            resources: vec![],
        };
        let failure = search_code(
            &mut engine,
            &absent,
            &json!({"query":"needle"}),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(failure["errors"].as_array().unwrap().len(), 1);
        assert!(
            search_code(
                &mut engine,
                &project,
                &json!({"query":"return"}),
                &AtomicBool::new(true)
            )
            .is_err()
        );
    }

    #[test]
    #[ignore = "requires RDX_REVIEW_APK, RDX_REVIEW_METHOD, RDX_REVIEW_DECLARATION"]
    fn review_tools_match_a_local_project() {
        let dir = TestDir::new();
        let (_server, record, args) = start_path(
            &dir,
            PathBuf::from(std::env::var_os("RDX_REVIEW_APK").unwrap()),
        );
        let method = std::env::var("RDX_REVIEW_METHOD").unwrap();
        let declaration = std::env::var("RDX_REVIEW_DECLARATION").unwrap();
        let owner = crate::call_graph::owner(&method).unwrap();
        let mut graph_args = args.clone();
        graph_args["method_id"] = json!(method);
        graph_args["direction"] = json!("callers");
        graph_args["depth"] = json!(1);
        let graph = remote(&record, "get_call_graph", &graph_args).unwrap();
        assert!(
            graph["data"]["dispatch_targets"]
                .as_array()
                .unwrap()
                .contains(&json!(declaration))
        );
        let mut search_args = args.clone();
        search_args["query"] = json!("return");
        search_args["package_prefix"] = json!(owner);
        let search = remote(&record, "search_code", &search_args).unwrap();
        assert!(!search["data"]["items"].as_array().unwrap().is_empty());
        assert_eq!(search["data"]["errors"], json!([]));
        assert_eq!(search["data"]["exhausted"], true);
        let summary = remote(&record, "get_manifest_summary", &args).unwrap();
        assert_eq!(summary["data"]["format"], "markdown");
        let info = remote(&record, "get_instance_info", &json!({})).unwrap();
        assert!(!info["package_name"].as_str().unwrap().is_empty());
        assert!(instance_matches(
            &info,
            &json!({"package_name":info["package_name"],"apk_sha256":info["apk_sha256"]})
        ));
        assert_eq!(summary["identity"]["apk_sha256"], info["apk_sha256"]);
    }

    #[test]
    fn instance_filters_compose_without_cross_package_substrings() {
        let info =
            json!({"apk_path":"/tmp/one.apk","apk_sha256":"abc","package_name":"sample.app"});
        assert!(instance_matches(
            &info,
            &json!({"apk_path":"one.apk","package_name":"sample.app","apk_sha256":"abc"})
        ));
        assert!(!instance_matches(&info, &json!({"package_name":"sample"})));
        assert!(!instance_matches(&info, &json!({"apk_sha256":"different"})));
        assert!(!instance_matches(
            &json!({"state":"Loading"}),
            &json!({"package_name":"sample.app"})
        ));
    }

    #[test]
    fn package_scope_lists_obfuscated_root_and_source_hash_checks_round_trip() {
        let dir = TestDir::new();
        let (_server, record, args) = start(&dir, "navigation.apk");
        let mut listing = args.clone();
        listing["limit"] = json!(500);
        let all = remote(&record, "get_all_classes", &listing).unwrap();
        assert_eq!(all["data"]["next_offset"], Value::Null);
        let names: Vec<String> = all["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["class_id"].as_str().unwrap().to_owned())
            .collect();
        assert!(names.iter().any(|name| name.starts_with("sample.")));
        let in_sample = |name: &String| crate::package_scope::prefix_matches("sample", name);
        let obfuscated = |name: &String| crate::package_scope::is_obfuscated_root(name);

        let mut keyword = args.clone();
        keyword["query"] = json!("Target");
        keyword["package_prefix"] = json!("sample");
        let scoped = remote(&record, "search_classes_by_keyword", &keyword).unwrap();
        let expected = names
            .iter()
            .filter(|name| name.contains("Target") && in_sample(name))
            .count();
        assert!(expected > 0);
        assert_eq!(scoped["data"]["total"], expected);
        assert_eq!(
            scoped["data"]["package_scope"]["prefixes"],
            json!(["sample"])
        );
        keyword["package_prefix"] = json!(["sample.", "obfuscated-root"]);
        let combined = remote(&record, "search_classes_by_keyword", &keyword).unwrap();
        let expected = names
            .iter()
            .filter(|name| name.contains("Target") && (in_sample(name) || obfuscated(name)))
            .count();
        assert_eq!(combined["data"]["total"], expected);
        assert_eq!(combined["data"]["package_scope"]["obfuscated_root"], true);
        keyword["package_prefix"] = json!("obfuscated-root");
        let only = remote(&record, "search_classes_by_keyword", &keyword).unwrap();
        let expected = names
            .iter()
            .filter(|name| name.contains("Target") && obfuscated(name))
            .count();
        assert_eq!(only["data"]["total"], expected);
        if expected == 0 {
            assert!(
                only["data"]["suggestions"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("sample.Target"))
            );
            assert!(
                only["data"]["suggestions_scope"]
                    .as_str()
                    .unwrap()
                    .contains("ignoring package_prefix")
            );
        }

        let mut search = args.clone();
        search["query"] = json!("return");
        search["package_prefix"] = json!(["sample"]);
        let hits = remote(&record, "search_code", &search).unwrap();
        assert_eq!(hits["data"]["pagination"], "hits");
        assert_eq!(
            hits["data"]["total_classes"],
            names.iter().filter(|name| in_sample(name)).count()
        );
        assert!(!hits["data"]["items"].as_array().unwrap().is_empty());
        assert_eq!(hits["data"]["package_scope"]["prefixes"], json!(["sample"]));
        search["query"] = json!("NoSuchIdentifierAnywhere");
        let empty = remote(&record, "search_code", &search).unwrap();
        assert_eq!(empty["data"]["items"], json!([]));
        assert_eq!(empty["data"]["exhausted"], true);
        assert!(
            empty["data"]["hint"]
                .as_str()
                .unwrap()
                .contains("mode=identifiers")
        );
        search["query"] = json!("return");
        search["package_prefix"] = json!("obfuscated-root");
        let outside = remote(&record, "search_code", &search).unwrap();
        assert_eq!(
            outside["data"]["total_classes"],
            names.iter().filter(|name| obfuscated(name)).count()
        );
        assert_eq!(outside["data"]["package_scope"]["obfuscated_root"], true);

        let mut identifiers = args.clone();
        identifiers["mode"] = json!("identifiers");
        identifiers["query"] = json!("Target");
        identifiers["package_prefix"] = json!(["sample", "obfuscated-root"]);
        let scoped = remote(&record, "search_code", &identifiers).unwrap();
        assert_eq!(scoped["data"]["execution_mode"], "streaming");
        assert!(scoped["data"]["total"].as_u64().unwrap() > 0);
        assert_eq!(
            scoped["data"]["package_scope"]["prefixes"],
            json!(["sample"])
        );
        assert_eq!(scoped["data"]["package_scope"]["obfuscated_root"], true);

        for (tool, value, message) in [
            (
                "search_code",
                json!(5),
                "must be a string or an array of strings",
            ),
            ("search_code", json!([""]), "must not be empty"),
            (
                "search_classes_by_keyword",
                json!(["com.a, com.b"]),
                "pass several prefixes as an array",
            ),
            (
                "get_all_classes",
                json!([7]),
                "must be a string or an array of strings",
            ),
        ] {
            let mut bad = args.clone();
            bad["query"] = json!("x");
            bad["package_prefix"] = value;
            let error = format!("{:#}", validate(tool, &bad).unwrap_err());
            assert!(error.contains(message), "{tool}: {error}");
        }

        let mut source = args.clone();
        source["class_id"] = json!("sample.Target");
        source["limit"] = json!(40);
        let first = remote(&record, "get_class_source", &source).unwrap();
        assert_eq!(first["data"]["has_more"], true);
        let note = first["data"]["pagination_note"].as_str().unwrap();
        assert!(note.contains("optional source_hash argument"), "{note}");
        assert!(!note.contains("same source_hash"), "{note}");
        source["offset"] = first["data"]["next_offset"].clone();
        source["source_hash"] = first["data"]["source_hash"].clone();
        let second = remote(&record, "get_class_source", &source).unwrap();
        assert_eq!(second["data"]["source_hash"], first["data"]["source_hash"]);
        assert_eq!(second["data"]["offset"], first["data"]["next_offset"]);
        source["source_hash"] = json!("stale");
        let error = format!(
            "{:#}",
            remote(&record, "get_class_source", &source).unwrap_err()
        );
        assert!(error.contains("SOURCE_CHANGED"), "{error}");
        let mut method = args.clone();
        method["method_id"] = json!("sample.Target.doubleValue(I)I");
        method["source_hash"] = json!("stale");
        let error = format!(
            "{:#}",
            remote(&record, "get_method_source", &method).unwrap_err()
        );
        assert!(error.contains("SOURCE_CHANGED"), "{error}");
    }

    #[test]
    fn code_search_resumes_and_manifest_summary_keeps_project_identity() {
        let dir = TestDir::new();
        let (_server, record, args) = start(&dir, "navigation.apk");
        let info = remote(&record, "get_instance_info", &json!({})).unwrap();
        let manifest = remote(&record, "get_android_manifest", &args).unwrap();
        let package =
            crate::manifest_summary::package_name(manifest["data"]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(info["package_name"], package);
        let summary = remote(&record, "get_manifest_summary", &args).unwrap();
        assert_eq!(summary["identity"]["project_id"], args["project_id"]);
        assert_eq!(summary["data"]["format"], "markdown");
        let text = summary["data"]["text"].as_str().unwrap();
        assert!(text.contains(info["apk_sha256"].as_str().unwrap()));
        assert!(text.contains("# Manifest summary"));
        let mut query = args.clone();
        query["query"] = json!("return");
        query["limit"] = json!(1);
        query["pagination"] = json!("classes");
        let mut found = Vec::new();
        for _ in 0..100 {
            let result = remote(&record, "search_code", &query).unwrap();
            assert_eq!(result["identity"]["project_id"], args["project_id"]);
            assert_eq!(result["data"]["errors"], json!([]));
            found.extend(result["data"]["items"].as_array().unwrap().iter().cloned());
            if result["data"]["exhausted"] == true {
                break;
            }
            query["offset"] = result["data"]["next_offset"].clone();
            query["source_offset"] = result["data"]["next_source_offset"].clone();
        }
        assert!(!found.is_empty());
        let mut default_mode = args.clone();
        default_mode["query"] = json!("return");
        let hits = remote(&record, "search_code", &default_mode).unwrap();
        assert_eq!(hits["data"]["pagination"], "hits");
        assert_eq!(hits["data"]["limit"], 100);
        assert!(!hits["data"]["items"].as_array().unwrap().is_empty());
        for hit in found {
            let mut source_args = args.clone();
            source_args["class_id"] = hit["class_id"].clone();
            let source = remote(&record, "get_class_source", &source_args).unwrap();
            assert_eq!(source["data"]["source_hash"], hit["source_hash"]);
            let actual: String = source["data"]["text"]
                .as_str()
                .unwrap()
                .chars()
                .skip(hit["start"].as_u64().unwrap() as usize)
                .take(6)
                .collect();
            assert_eq!(actual, "return");
        }
        query["project_id"] = json!("wrong");
        assert!(remote(&record, "search_code", &query).is_err());
        assert!(remote(&record, "get_manifest_summary", &query).is_err());
    }

    #[test]
    fn complete_call_graph_roots_report_per_query_signature_errors() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        let invalid = [
            "sample.Target.doubleValue(Lwrong/String;)Ljava/lang/String;",
            "sample.Target.doubleValue(I)V",
        ];
        for method in invalid {
            args["method_id"] = json!(method);
            for projection in ["graph", "call_sites", "compact"] {
                args["projection"] = json!(projection);
                let error = remote(&record, "get_call_graph", &args)
                    .unwrap_err()
                    .to_string();
                assert!(error.contains("SYMBOL_NOT_FOUND"), "{error}");
                assert!(error.contains("sample.Target.doubleValue(I)I"), "{error}");
                assert!(error.contains("candidate_count"), "{error}");
            }
        }
        args.as_object_mut().unwrap().remove("method_id");
        args["method_ids"] = json!(["sample.Target.doubleValue(I)I", invalid[0], invalid[1]]);
        let response = remote(&record, "get_call_graph_batch", &args).unwrap();
        let result = &response["data"];
        assert_eq!(result["complete"], true);
        assert_eq!(result["failed_queries"], 2);
        assert!(
            result["results"][0]["data"]["matching_total"]
                .as_u64()
                .unwrap()
                > 0
        );
        for i in [1, 2] {
            assert!(
                result["results"][i]["error"]
                    .as_str()
                    .unwrap()
                    .contains("SYMBOL_NOT_FOUND")
            );
            assert!(result["results"][i].get("data").is_none());
        }
    }

    #[test]
    fn compact_batch_paginates_roots_and_preserves_errors_and_coverage() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        let valid = "sample.Caller.compute()I";
        let wrong = "sample.Caller.compute()V";
        let mut methods = vec![valid.to_owned(), wrong.to_owned()];
        methods.extend((2..16).map(|i| format!("external.Class{i}.m{}()V", "Long".repeat(90))));
        args["method_ids"] = json!(methods);
        args["projection"] = json!("compact");
        args["direction"] = json!("callees");
        args["limit"] = json!(1);
        args["max_output_bytes"] = json!(32768);
        validate("get_call_graph_batch", &args).unwrap();
        let mut offset = 0;
        let mut first_root = None;
        loop {
            args["method_offset"] = json!(offset);
            let response = remote(&record, "get_call_graph_batch", &args).unwrap();
            let data = &response["data"];
            assert!(serde_json::to_vec(data).unwrap().len() <= 32768);
            assert!(data["invoke_index"].get("active_batches").is_none());
            assert!(data["edge_semantics"].is_string());
            assert!(data["source_hash_semantics"].is_string());
            let next = data["next_method_offset"].as_u64().map(|n| n as usize);
            let end = next.unwrap_or(methods.len());
            assert!(end > offset);
            assert_eq!(data["results"].as_array().unwrap().len(), end - offset);
            if offset == 0 {
                assert!(next.is_some());
                assert_eq!(data["failed_queries"], 1);
                first_root = Some(data["results"][0]["data"].clone());
            }
            assert_eq!(data["complete"], end == methods.len());
            let summaries = data["root_summaries"].as_array().unwrap();
            assert_eq!(summaries.len(), methods.len());
            for (i, summary) in summaries.iter().enumerate() {
                assert_eq!(summary["method_index"], i);
                assert_eq!(summary["method_id"], methods[i]);
                let status = if i < offset {
                    "before_method_offset"
                } else if i >= end {
                    "pending"
                } else if i == 1 {
                    "error"
                } else {
                    "processed"
                };
                assert_eq!(summary["status"], status);
                if status == "processed" {
                    let result = &data["results"][i - offset]["data"];
                    for key in ["call_sites", "edge_semantics", "source_hash_semantics"] {
                        assert!(result.get(key).is_none());
                    }
                    assert_eq!(result["analysis"], "Static DEX declared calls");
                    assert_eq!(result["undecodable_methods"]["count"], 0);
                    assert!(result["undecodable_methods"]["samples"].is_array());
                    assert!(result["undecodable_methods"].get("semantics").is_none());
                    assert!(result["method_selection"]["status"].is_string());
                    assert!(result["method_selection"].get("scope").is_none());
                    for key in [
                        "matching_total",
                        "returned_count",
                        "root_resolution",
                        "root_resolution_complete",
                        "scan_complete",
                        "next_offset",
                    ] {
                        assert_eq!(summary[key], result[key]);
                    }
                    assert_eq!(summary["root_resolution_complete"], i == 0);
                    assert_eq!(summary["scan_complete"], true);
                } else {
                    assert!(summary["matching_total"].is_null());
                    assert!(summary["returned_count"].is_null());
                    assert!(summary["root_resolution_complete"].is_null());
                    assert!(summary["scan_complete"].is_null());
                    assert!(summary["next_offset"].is_null());
                }
                if status == "error" {
                    assert_eq!(summary["error"], data["results"][i - offset]["error"]);
                    let message = summary["error"].as_str().unwrap();
                    assert!(message.contains("SYMBOL_NOT_FOUND"));
                    assert!(message.contains(valid));
                }
            }
            if let Some(next) = next {
                offset = next;
            } else {
                break;
            }
        }

        let root = first_root.unwrap();
        let next = root["next_offset"].as_u64().unwrap();
        let query = json!({
            "instance_id":args["instance_id"], "project_id":args["project_id"],
            "method_id":valid, "direction":"callees", "projection":"compact",
            "offset":next
        });
        let continued = remote(&record, "get_call_graph", &query).unwrap();
        assert!(continued["data"].get("call_sites").is_none());
        assert!(continued["data"]["edge_semantics"].is_string());
        assert!(continued["data"]["source_hash_semantics"].is_string());
        assert_eq!(continued["data"]["source_hash"], root["source_hash"]);
        assert_eq!(continued["data"]["offset"], next);
        assert_eq!(continued["data"]["returned_count"], 1);
        assert!(continued["data"]["next_offset"].is_null());
        assert_eq!(continued["data"]["matching_total"], root["matching_total"]);
    }

    #[test]
    fn compact_call_graph_rejects_enrichments_with_call_site_guidance() {
        for (tool, mut args) in [
            (
                "get_call_graph",
                json!({"method_id":"sample.Caller.compute()I","projection":"compact"}),
            ),
            (
                "get_call_graph_batch",
                json!({"method_ids":["sample.Caller.compute()I"],"projection":"compact"}),
            ),
        ] {
            args["instance_id"] = json!("fixture-instance");
            args["project_id"] = json!("fixture-project");
            for key in [
                "include_source_locations",
                "include_forwarders",
                "include_const_args",
            ] {
                args[key] = json!(false);
                validate(tool, &args).unwrap();
                args[key] = json!(true);
                let error = validate(tool, &args).unwrap_err().to_string();
                assert!(
                    error.contains("require") && error.contains("projection=call_sites"),
                    "{error}"
                );
                args[key] = json!(false);
            }
        }
        let args = json!({"instance_id":"fixture-instance","project_id":"fixture-project",
            "method_id":"sample.Target.doubleValue(I)I","projection":"compact","argument_index":0,"argument_literal":21});
        assert!(
            validate("get_call_graph", &args)
                .unwrap_err()
                .to_string()
                .contains("projection=call_sites")
        );
    }

    #[test]
    fn shared_large_snapshot_reports_effective_load_profile() {
        let dir = TestDir::new();
        let path = fixture("navigation.apk");
        let snapshot = ProjectSnapshot::open_with(&path, |engine| {
            engine.open_with_limits(&path, LoadLimits::Large)
        })
        .unwrap();
        let server =
            Server::start_shared_in(snapshot, dir.0.clone(), random_id().unwrap()).unwrap();
        let (record, _) = wait_shared(&server);
        let info = remote(&record, "get_instance_info", &json!({})).unwrap();
        assert_eq!(info["load_profile"], "large");
    }

    #[test]
    fn batch_call_graph_and_reference_resolution_dispatch_over_mcp() {
        let dir = TestDir::new();
        let (_server, record, args) = start(&dir, "navigation.apk");
        let mut batch = args.clone();
        batch["method_ids"] = json!(["sample.Target.doubleValue(I)I", "sample.Target.missing"]);
        batch["include_source_locations"] = json!(true);
        batch["include_forwarders"] = json!(true);
        validate("get_call_graph_batch", &batch).unwrap();
        let result = remote(&record, "get_call_graph_batch", &batch).unwrap();
        assert_eq!(result["data"]["complete"], true);
        assert!(result["data"].get("root_summaries").is_none());
        assert_eq!(result["data"]["results"].as_array().unwrap().len(), 2);
        assert!(result["data"]["results"][1]["error"].is_string());
        let first = &result["data"]["results"][0]["data"];
        assert!(first["matching_total"].as_u64().unwrap() > 0);
        assert!(first["call_sites"][0]["source_mapping"]["status"].is_string());
        assert!(first["undecodable_methods"]["semantics"].is_string());
        assert!(first["method_selection"]["scope"].is_string());
        let info = remote(&record, "get_instance_info", &json!({})).unwrap();
        assert_eq!(info["invoke_index"]["state"], "ready");
        assert!(
            info["invoke_index"]["active_batches"]
                .as_object()
                .unwrap()
                .is_empty()
        );
        let mut source = args.clone();
        source["class_name"] = json!("sample.Caller");
        let document = remote(&record, "get_class_source", &source).unwrap();
        let text = document["data"]["text"].as_str().unwrap();
        let byte = text.find("doubleValue(").unwrap();
        let offset = text[..byte].chars().count();
        source["source_hash"] = document["data"]["source_hash"].clone();
        source["source_offset"] = json!(offset);
        validate("resolve_reference", &source).unwrap();
        let resolved = remote(&record, "resolve_reference", &source).unwrap();
        assert_eq!(
            resolved["data"]["references"][0]["target_id"],
            "sample.Target.doubleValue(I)I"
        );
        source["source_hash"] = json!("stale");
        assert!(
            remote(&record, "resolve_reference", &source)
                .unwrap_err()
                .to_string()
                .contains("SOURCE_CHANGED")
        );
        batch["method_ids"] = json!([]);
        assert!(validate("get_call_graph_batch", &batch).is_err());
    }

    #[test]
    fn identifier_search_contract_cache_and_project_identity() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        args["mode"] = json!("identifiers");
        args["query"] = json!("Target");
        args["symbol_kind"] = json!("class");
        args["match_mode"] = json!("exact");
        args["limit"] = json!(1);
        validate("search_code", &args).unwrap();
        let first = remote(&record, "search_code", &args).unwrap();
        assert_eq!(first["identity"]["project_id"], args["project_id"]);
        assert_eq!(first["data"]["index_complete"], true);
        assert_eq!(first["data"]["index_cached"], false);
        assert!(first["data"]["total"].as_u64().unwrap() > 0);
        let repeated = remote(&record, "search_code", &args).unwrap();
        assert_eq!(repeated["data"]["index_cached"], true);
        assert_eq!(first["data"]["items"], repeated["data"]["items"]);
        assert_eq!(first["data"]["index_hash"], repeated["data"]["index_hash"]);
        args["package_prefix"] = json!("sample");
        let scoped = remote(&record, "search_code", &args).unwrap();
        assert_eq!(scoped["data"]["execution_mode"], "streaming");
        assert_eq!(scoped["data"]["coverage_complete"], true);
        assert_eq!(scoped["data"]["index_complete"], false);
        assert_eq!(scoped["data"]["skipped_classes"], 0);
        assert!(scoped["data"]["total"].as_u64().unwrap() > 0);
        let scoped_again = remote(&record, "search_code", &args).unwrap();
        assert_eq!(scoped["data"]["items"], scoped_again["data"]["items"]);
        assert_eq!(
            scoped["data"]["source_hash"],
            scoped_again["data"]["source_hash"]
        );
        args.as_object_mut().unwrap().remove("package_prefix");
        args["pagination"] = json!("classes");
        assert!(validate("search_code", &args).is_err());
        args.as_object_mut().unwrap().remove("pagination");
        args["mode"] = json!("source");
        assert!(validate("search_code", &args).is_err());
        args["mode"] = json!("identifiers");
        args["project_id"] = json!("wrong");
        assert!(remote(&record, "search_code", &args).is_err());
    }

    #[test]
    fn integer_tool_validates_batches_and_dispatches_scoped_scans() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        args["values"] = json!([0, 1, 2, 3, 42, "0xffffffff"]);
        args["limit"] = json!(1);
        validate("find_integer_references", &args).unwrap();
        let first = remote(&record, "find_integer_references", &args).unwrap();
        assert_eq!(first["identity"]["project_id"], args["project_id"]);
        assert_eq!(first["data"]["scan_complete"], true);
        assert!(first["data"]["total"].as_u64().unwrap() > 0);
        assert_eq!(first["data"]["items"].as_array().unwrap().len(), 1);
        assert!(
            first["data"]["items"][0]["dex_entry"]
                .as_str()
                .unwrap()
                .ends_with(".dex")
        );
        args["offset"] = first["data"]["total"].clone();
        assert_eq!(
            remote(&record, "find_integer_references", &args).unwrap()["data"]["items"],
            json!([])
        );
        args["bit_width"] = json!(33);
        assert!(validate("find_integer_references", &args).is_err());
        args["bit_width"] = json!(32);
        args["values"] = json!([true]);
        assert!(validate("find_integer_references", &args).is_err());
        args["values"] = json!([1]);
        args["offset"] = json!(0);
        args["project_id"] = json!("wrong");
        assert!(remote(&record, "find_integer_references", &args).is_err());
    }

    #[test]
    fn allocation_tool_selectors_scope_and_pagination_are_dispatched() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        args["class_name"] = json!("Target");
        args["limit"] = json!(1);
        validate("find_instantiations", &args).unwrap();
        let simple = remote(&record, "find_instantiations", &args).unwrap();
        assert_eq!(simple["data"]["class_id"], "sample.Target");
        assert_eq!(simple["data"]["scan_complete"], true);
        args["class_name"] = json!("Lsample/Target;");
        let exact = remote(&record, "find_instantiations", &args).unwrap();
        assert_eq!(exact["data"]["items"], simple["data"]["items"]);
        args["class_name"] = json!("Ljava/lang/Object;");
        assert_eq!(
            remote(&record, "find_instantiations", &args).unwrap()["data"]["definition_available"],
            false
        );
        args["class_id"] = json!("sample.Target");
        assert!(remote(&record, "find_instantiations", &args).is_err());
        args.as_object_mut().unwrap().remove("class_id");
        args["class_name"] = json!("missing.Type");
        assert!(remote(&record, "find_instantiations", &args).is_err());
        args["class_name"] = json!("Target");
        args["project_id"] = json!("wrong-project");
        assert!(remote(&record, "find_instantiations", &args).is_err());
    }

    #[test]
    fn implementation_tool_is_scoped_paginated_and_dispatched() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        args["class_id"] = json!("sample.Target");
        args["limit"] = json!(1);
        assert!(validate("find_implementations", &args).is_ok());
        assert!(validate("find_implementations", &json!({"class_id":"sample.Target"})).is_err());
        let result = remote(&record, "find_implementations", &args).unwrap();
        assert_eq!(result["data"]["total"], 0);
        args["class_id"] = json!("missing.Type");
        assert!(remote(&record, "find_implementations", &args).is_err());
    }

    #[test]
    fn background_source_controls_remain_responsive_with_eight_source_waiters() {
        let dir = TestDir::new();
        let snapshot = ProjectSnapshot::open(&fixture("hello.apk")).unwrap();
        let index = snapshot.engine().search_index();
        let permit = index.source_page(|| false).unwrap();
        let server =
            Server::start_shared_in(snapshot, dir.0.clone(), random_id().unwrap()).unwrap();
        let (record, mut args) = wait_shared(&server);
        args["query"] = json!("return");
        let job = remote(&record, "start_source_search", &args).unwrap()["data"]["job_id"].clone();
        let mut workers = Vec::new();
        for _ in 0..8 {
            let record = record.clone();
            let args = args.clone();
            workers.push(thread::spawn(move || remote(&record, "search_code", &args)));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while server.status().active_requests < 8 {
            assert!(
                Instant::now() < deadline,
                "source requests did not occupy all work slots"
            );
            thread::sleep(Duration::from_millis(2));
        }
        let control =
            json!({"instance_id":args["instance_id"],"project_id":args["project_id"],"job_id":job});
        let started = Instant::now();
        assert_eq!(
            remote(&record, "cancel_source_search", &control).unwrap()["data"]["cancel_requested"],
            true
        );
        loop {
            let state = remote(&record, "get_source_search_status", &control).unwrap();
            if state["data"]["worker_finished"] == true {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(2));
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(
            remote(&record, "release_source_search", &control).unwrap()["data"]["released"],
            true
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(permit);
        for worker in workers {
            assert!(worker.join().unwrap().is_ok());
        }
    }

    #[test]
    fn immutable_hierarchy_requests_complete_while_interactive_engine_is_locked() {
        let path = fixture("navigation.apk");
        let mut engine = NativeEngine::default();
        let project = Arc::new(engine.open(&path).unwrap());
        let analysis_snapshot = Arc::new(engine.clone());
        let loaded = Arc::new(LoadedProject {
            exports: exports::Controller::default(),
            source_jobs: Arc::default(),
            plugins: Arc::default(),
            engine: Mutex::new(engine),
            analysis_snapshot: analysis_snapshot.clone(),
            project: project.clone(),
            hash: digest(&path).unwrap(),
            metadata: fs::metadata(&path).unwrap(),
            path,
            project_id: "snapshot-test".into(),
            package_name: String::new(),
            package_selection: String::new(),
            literals: literals::Controller::new(
                analysis_snapshot,
                project,
                Arc::new(AtomicBool::new(false)),
            ),
        });
        let guard = loaded.engine.lock().unwrap();
        let worker_project = loaded.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            let args = json!({"class_name":"Ljava/lang/Object;"});
            let result = project_request(&worker_project, "find_implementations", &args, &cancel)
                .and_then(|result| {
                    ensure!(
                        result["total"].as_u64().unwrap() > 0,
                        "Expected descendants"
                    );
                    project_request(&worker_project, "find_direct_subclasses", &args, &cancel)
                })
                .and_then(|_| {
                    project_request(&worker_project, "find_instantiations", &args, &cancel)
                })
                .and_then(|_| {
                    project_request(
                        &worker_project,
                        "find_integer_references",
                        &json!({"values":[1]}),
                        &cancel,
                    )
                })
                .and_then(|prior| {
                    let indexed = project_request(
                        &worker_project,
                        "search_code",
                        &json!({"mode":"identifiers","query":"Target"}),
                        &cancel,
                    )?;
                    ensure!(
                        indexed["index_complete"] == true,
                        "Expected complete identifier index"
                    );
                    let source=project_request(&worker_project,"search_code",&json!({"query":"(?s)^.","regex":true,"limit":500}),&cancel)?;
                    ensure!(!source["items"].as_array().unwrap().is_empty(),"Expected source hits while interactive mutex is held");
                    let resources=project_request(&worker_project,"search_code",&json!({"query":"sample","scope":"resources","resource_prefix":"AndroidManifest.xml"}),&cancel)?;
                    ensure!(!resources["items"].as_array().unwrap().is_empty(),"Expected resource hits while interactive mutex is held");
                    project_request(&worker_project, "get_call_graph_batch", &json!({"method_ids":["sample.Target.doubleValue(I)I"]}), &cancel)?;
                    let graph = project_request(&worker_project, "get_call_graph", &json!({"method_id":"sample.Target.doubleValue(I)I", "direction":"callers", "projection":"call_sites"}), &cancel)?;
                    ensure!(graph["invoke_index_cached"] == true, "Expected shared invoke index");
                    Ok(prior)
                });
            let _ = tx.send(result);
        });
        let result = rx.recv_timeout(Duration::from_secs(5));
        drop(guard);
        worker.join().unwrap();
        assert_eq!(result.unwrap().unwrap()["scan_complete"], true);
        let cancel = AtomicBool::new(true);
        assert!(
            project_request(
                &loaded,
                "find_implementations",
                &json!({"class_name":"java.lang.Object"}),
                &cancel
            )
            .is_err()
        );
    }

    #[test]
    fn external_hierarchy_selectors_normalize_and_errors_leave_server_responsive() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        args["class_name"] = json!("java.lang.Object");
        let fqcn = remote(&record, "find_implementations", &args).unwrap();
        assert!(fqcn["data"]["total"].as_u64().unwrap() > 0);
        args["class_name"] = json!("Ljava/lang/Object;");
        let descriptor = remote(&record, "find_implementations", &args).unwrap();
        assert_eq!(fqcn["data"]["items"], descriptor["data"]["items"]);
        assert_eq!(descriptor["data"]["class_id"], "java.lang.Object");
        args["class_name"] = json!("Object");
        let simple = remote(&record, "find_implementations", &args).unwrap();
        assert_eq!(simple["data"]["items"], fqcn["data"]["items"]);
        let hierarchy = remote(&record, "get_class_hierarchy", &args).unwrap();
        assert_eq!(hierarchy["data"]["descriptor"], "Ljava/lang/Object;");
        assert_eq!(hierarchy["data"]["definition_available"], false);
        args["class_name"] = json!("Lsample/Target;");
        let target = remote(&record, "get_class_hierarchy", &args).unwrap();
        assert_eq!(
            target["data"]["superclass"]["descriptor"],
            "Ljava/lang/Object;"
        );
        assert!(remote(&record, "get_class_source", &args).is_ok());
        args["class_name"] = json!("Ljava/lang/Object;");
        args["class_id"] = json!("java.lang.Object");
        assert!(
            remote(&record, "find_direct_subclasses", &args).unwrap()["data"]["total"]
                .as_u64()
                .unwrap()
                > 0
        );
        args["class_name"] = json!("sample.Target");
        assert!(
            remote(&record, "find_implementations", &args)
                .unwrap_err()
                .to_string()
                .contains("CONFLICTING_CLASS_SELECTORS")
        );
        args.as_object_mut().unwrap().remove("class_name");
        args["class_id"] = json!("Lsample/Target;");
        assert!(remote(&record, "find_implementations", &args).is_ok());
        for _ in 0..3 {
            args["class_id"] = json!("android.webkit.Missing");
            let error = remote(&record, "find_implementations", &args).unwrap_err();
            assert!(format!("{error:#}").contains("framework definitions may be absent"));
        }
        assert!(remote(&record, "get_instance_info", &json!({})).is_ok());
    }

    #[test]
    #[ignore = "requires RDX_IMPLEMENTATIONS_APK, RDX_IMPLEMENTATIONS_CLASS, RDX_IMPLEMENTATIONS_EXPECTED"]
    fn implementations_match_local_apk_inventory_over_mcp() {
        let dir = TestDir::new();
        let path = PathBuf::from(std::env::var_os("RDX_IMPLEMENTATIONS_APK").unwrap());
        let (_server, record, mut args) = start_path(&dir, path);
        args["class_id"] = json!(std::env::var("RDX_IMPLEMENTATIONS_CLASS").unwrap());
        args["limit"] = json!(2);
        let expected: Vec<String> =
            serde_json::from_str(&std::env::var("RDX_IMPLEMENTATIONS_EXPECTED").unwrap()).unwrap();
        let mut found = Vec::new();
        loop {
            args["offset"] = json!(found.len());
            let result = remote(&record, "find_implementations", &args).unwrap();
            for item in result["data"]["items"].as_array().unwrap() {
                found.push(item["class_id"].as_str().unwrap().to_owned());
            }
            if found.len() >= result["data"]["total"].as_u64().unwrap() as usize {
                break;
            }
        }
        assert_eq!(found, expected);
        args["offset"] = json!(0);
        let direct = remote(&record, "find_direct_subclasses", &args).unwrap();
        assert_eq!(direct["data"]["total"], 0);
    }

    #[test]
    fn nested_package_mcp_roundtrip_for_xapk_and_apks_without_toc() {
        let dir = TestDir::new();
        let nested_apk = fs::read(fixture("navigation.apk")).unwrap();
        for extension in ["xapk", "apks"] {
            let path = dir.0.join(format!("navigation.{extension}"));
            let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
            zip.start_file("base.apk", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(&nested_apk).unwrap();
            zip.finish().unwrap();
            let (server, record, args) = start_path(&dir, path);
            let info = remote(&record, "get_instance_info", &json!({})).unwrap();
            assert_eq!(info["state"], "Running");
            let selection = info["package_selection"].as_str().unwrap();
            assert!(selection.contains("analysis union") && selection.contains("one base"));
            let classes = remote(&record, "get_all_classes", &args).unwrap();
            assert!(
                classes["data"]["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| item["class_id"] == "sample.Target")
            );
            let mut resource_args = args.clone();
            resource_args["resource_path"] = json!("AndroidManifest.xml");
            let manifest = remote(&record, "get_resource_file", &resource_args).unwrap();
            assert!(
                manifest["data"]["text"]
                    .as_str()
                    .unwrap()
                    .contains("package=\"sample\"")
            );
            let mut source_args = args;
            source_args["class_id"] = json!("sample.Target");
            let source = remote(&record, "get_class_source", &source_args).unwrap();
            assert!(!source["data"]["text"].as_str().unwrap().is_empty());
            drop(server);
        }
    }
    #[test]
    fn call_graph_incomplete_selectors_select_unique_overloads_or_list_candidates() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        for projection in [None, Some("graph"), Some("call_sites")] {
            if let Some(projection) = projection {
                args["projection"] = json!(projection);
            }
            for method in ["sample.Target.doubleValue", "Lsample/Target;->doubleValue"] {
                args["method_id"] = json!(method);
                validate("get_call_graph", &args).unwrap();
                let error = remote(&record, "get_call_graph", &args)
                    .unwrap_err()
                    .to_string();
                assert!(error.contains("AMBIGUOUS_METHOD"), "{error}");
                assert!(error.contains("sample.Target.doubleValue(I)I"), "{error}");
                assert!(
                    error.contains(
                        "sample.Target.doubleValue(Ljava/lang/String;)Ljava/lang/String;"
                    ),
                    "{error}"
                );
                assert!(error.contains("\"candidate_count\":2"), "{error}");
            }
            args["method_id"] = json!("sample.Target.doubleValue(I)I");
            let exact = remote(&record, "get_call_graph", &args).unwrap();
            assert_eq!(exact["data"]["method_selection"]["status"], "exact");
            assert_eq!(exact["data"]["method_selection"]["owner_qualified"], false);
            for method in [
                "sample.Target.doubleValue(I)",
                "Lsample/Target;->doubleValue(I)",
                "Target.doubleValue(I)",
                "Target.doubleValue(I)I",
                "Lsample/Target;->doubleValue(I)I",
            ] {
                args["method_id"] = json!(method);
                let selected = remote(&record, "get_call_graph", &args).unwrap();
                for key in ["nodes", "edges", "items", "root_method_id"] {
                    assert_eq!(exact["data"][key], selected["data"][key], "{method} {key}");
                }
                let selection = &selected["data"]["method_selection"];
                assert_eq!(selected["data"]["requested_method_id"], method);
                assert_eq!(
                    selected["data"]["method_id"],
                    "sample.Target.doubleValue(I)I"
                );
                assert_eq!(selection["method_id"], "sample.Target.doubleValue(I)I");
                assert_eq!(
                    selection["status"],
                    if method.ends_with('I') {
                        "exact"
                    } else {
                        "unique_candidate"
                    },
                    "{method}"
                );
                assert_eq!(
                    selection["owner_qualified"],
                    method.starts_with("Target."),
                    "{method}"
                );
            }
            args["method_id"] = json!("Lpkg/Class;->m()");
            let error = remote(&record, "get_call_graph", &args)
                .unwrap_err()
                .to_string();
            assert!(error.contains("SYMBOL_NOT_FOUND"), "{error}");
            assert!(error.contains("pkg.Class"), "{error}");
            assert!(
                error.contains("pkg.Class.method(Ljava/lang/String;)V"),
                "{error}"
            );
            assert!(
                error.contains("Lpkg/Class;->method(Ljava/lang/String;)V"),
                "{error}"
            );
            assert!(
                error.contains("a return descriptor after ')' (V for void)"),
                "{error}"
            );
            // Complete external selectors keep their call-graph semantics.
            args["method_id"] = json!("Lpkg/Class;->m()V");
            let external = remote(&record, "get_call_graph", &args).unwrap();
            assert_eq!(external["data"]["method_selection"]["status"], "exact");
            assert_eq!(external["data"]["root_method_id"], "pkg.Class.m()V");
            args["method_id"] = json!("Target.missing");
            let error = remote(&record, "get_call_graph", &args)
                .unwrap_err()
                .to_string();
            assert!(error.contains("SYMBOL_NOT_FOUND"), "{error}");
            assert!(error.contains("get_methods_of_class"), "{error}");
        }
    }

    #[test]
    fn reviewer_tools_roundtrip_over_local_service() {
        let dir = TestDir::new();
        let (_server, record, scope) = start(&dir, "navigation.apk");
        for (tool, extra) in [
            (
                "find_annotation_usages",
                json!({"annotation_type":"sample.Annotation","element":"parameter"}),
            ),
            ("search_resources", json!({"query":"http"})),
            (
                "find_string_references",
                json!({"query":"hello","search_mode":"streaming"}),
            ),
            (
                "get_method_source",
                json!({"class_name":"Target","method_name":"doubleValue","descriptor":"(I)I"}),
            ),
            (
                "find_field_references",
                json!({"class_name":"Target","field_name":"value"}),
            ),
        ] {
            let mut args = scope.clone();
            args.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            validate(tool, &args).unwrap();
            let response = remote(&record, tool, &args).unwrap();
            assert_eq!(response["identity"]["project_id"], scope["project_id"]);
        }
        // Simple-name and prefix annotation queries reach the DEX annotation
        // directories without knowing the (possibly renamed) package.
        let mut args = scope.clone();
        args.as_object_mut().unwrap().extend(
            json!({"annotation_type":"Signature","match_mode":"simple_name"})
                .as_object()
                .unwrap()
                .clone(),
        );
        validate("find_annotation_usages", &args).unwrap();
        let simple = remote(&record, "find_annotation_usages", &args).unwrap();
        assert_eq!(simple["data"]["match_mode"], "simple_name");
        assert_eq!(
            simple["data"]["matched_types"],
            json!(["Ldalvik/annotation/Signature;"])
        );
        assert!(simple["data"]["total"].as_u64().unwrap() >= 1, "{simple}");
        let mut args = scope.clone();
        args.as_object_mut().unwrap().extend(
            json!({"annotation_type":"dalvik.annotation","match_mode":"prefix","element":"class"})
                .as_object()
                .unwrap()
                .clone(),
        );
        let prefix = remote(&record, "find_annotation_usages", &args).unwrap();
        assert_eq!(prefix["data"]["annotation_type"], "dalvik/annotation");
        assert!(
            prefix["data"]["matched_types"]
                .as_array()
                .unwrap()
                .contains(&json!("Ldalvik/annotation/InnerClass;")),
            "{prefix}"
        );
        assert!(
            prefix["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["element"] == "class"),
            "{prefix}"
        );
        assert!(
            validate(
                "find_annotation_usages",
                &json!({"instance_id":"i","project_id":"p","annotation_type":"GET","match_mode":"fuzzy"})
            )
            .is_err()
        );
        let mut args = scope.clone();
        args.as_object_mut().unwrap().extend(json!({"method_id":"sample.Target.doubleValue(I)I","direction":"callers","projection":"call_sites","include_const_args":true}).as_object().unwrap().clone());
        let result = remote(&record, "get_call_graph", &args).unwrap();
        assert_eq!(
            result["data"]["call_sites"][0]["constant_arguments"]["status"],
            "analyzed"
        );
        for (literal, matched, excluded) in [(json!(21), 1, 0), (json!(22), 0, 1)] {
            let mut args = scope.clone();
            args.as_object_mut().unwrap().extend(json!({"method_id":"sample.Target.doubleValue(I)I","direction":"callers","projection":"call_sites","argument_index":0,"argument_literal":literal}).as_object().unwrap().clone());
            validate("get_call_graph", &args).unwrap();
            let data = &remote(&record, "get_call_graph", &args).unwrap()["data"];
            assert_eq!(data["argument_filter"]["page_total"], 1);
            assert_eq!(data["argument_filter"]["matched"], matched);
            assert_eq!(data["argument_filter"]["excluded"], excluded);
            assert_eq!(data["argument_filter"]["unresolved"], 0);
            assert_eq!(data["call_sites"].as_array().unwrap().len(), matched);
            assert_eq!(
                data["excluded_call_sites"].as_array().unwrap().len(),
                excluded
            );
            assert_eq!(data["matching_total"], 1);
            if matched == 1 {
                assert_eq!(
                    data["call_sites"][0]["constant_arguments"]["arguments"][0]["value"],
                    21
                );
            } else {
                assert_eq!(data["excluded_call_sites"][0]["argument"]["value"], 21);
                assert_eq!(
                    data["excluded_call_sites"][0]["caller_method_id"],
                    "sample.Caller.compute()I"
                );
            }
        }
        for (extra, message) in [
            (json!({"argument_index":0}), "supplied together"),
            (json!({"argument_literal":"token"}), "supplied together"),
            (
                json!({"argument_index":0,"argument_literal":"token","projection":"graph"}),
                "require projection=call_sites",
            ),
            (
                json!({"argument_index":0,"argument_literal":"","projection":"call_sites"}),
                "nonempty string",
            ),
            (
                json!({"argument_index":0,"argument_literal":true,"projection":"call_sites"}),
                "signed 32-bit integer",
            ),
        ] {
            let mut args = scope.clone();
            args.as_object_mut().unwrap().extend(
                json!({"method_id":"sample.Target.doubleValue(I)I","direction":"callers"})
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            args.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let error = format!("{:#}", validate("get_call_graph", &args).unwrap_err());
            assert!(error.contains(message), "{error}");
        }
        let mut args = scope.clone();
        args.as_object_mut().unwrap().extend(json!({"method_ids":["sample.Target.doubleValue(I)I"],"argument_index":0,"argument_literal":21}).as_object().unwrap().clone());
        assert!(
            format!("{:#}", validate("get_call_graph_batch", &args).unwrap_err())
                .contains("Unknown parameter 'argument_index'")
        );
        let out =
            std::env::temp_dir().join(format!("rdx-reviewer-service-{}", random_id().unwrap()));
        let mut args = scope.clone();
        args.as_object_mut().unwrap().extend(
            json!({"class_name":"Target","out_path":out})
                .as_object()
                .unwrap()
                .clone(),
        );
        validate("export_source", &args).unwrap();
        let result = remote(&record, "export_source", &args).unwrap();
        let sidecar: Value =
            serde_json::from_slice(&fs::read(out.join("coverage.json")).unwrap()).unwrap();
        assert_eq!(
            sidecar["apk_identity"]["apk_sha256"],
            result["identity"]["apk_sha256"]
        );
        assert_eq!(
            digest(&out.join("source.txt")).unwrap(),
            result["data"]["sha256"]
        );
        fs::remove_dir_all(out).unwrap();
    }

    #[test]
    fn projected_call_sites_roundtrip_with_identity_and_filters() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        args["method_id"] = json!("sample.Target.doubleValue(I)I");
        args["direction"] = json!("callers");
        args["direct_only"] = json!(true);
        args["projection"] = json!("call_sites");
        args["limit"] = json!(1);
        validate("get_call_graph", &args).unwrap();
        let first = remote(&record, "get_call_graph", &args).unwrap();
        assert_eq!(first["identity"]["project_id"], args["project_id"]);
        assert!(first["identity"]["apk_sha256"].as_str().is_some());
        let data = &first["data"];
        assert!(data.get("nodes").is_none());
        assert_eq!(data["depth"], 1);
        assert_eq!(data["truncated"], false);
        assert!(data["matching_total"].as_u64().unwrap() > 0);
        let site = &data["call_sites"][0];
        assert!(
            site["caller_method_id"]
                .as_str()
                .unwrap()
                .starts_with("sample.Caller.compute(")
        );
        assert_eq!(site["caller_signature"], site["caller_method_id"]);
        assert!(site["call_site_offset"].as_u64().is_some());
        let mut engine = NativeEngine::start().unwrap();
        engine.open(&fixture("navigation.apk")).unwrap();
        let class = engine.dex_class("sample.Caller").unwrap();
        let sites = crate::native_xrefs::call_sites(class, None, &AtomicBool::new(false)).unwrap();
        assert!(
            sites
                .iter()
                .any(|call| site["caller_method_id"] == call.caller
                    && site["callee_method_id"] == call.callee
                    && site["call_site_offset"] == call.pc)
        );
        args["offset"] = data["matching_total"].clone();
        let end = remote(&record, "get_call_graph", &args).unwrap();
        assert_eq!(end["data"]["source_hash"], data["source_hash"]);
        assert_eq!(end["data"]["call_sites"], json!([]));
        assert!(end["data"]["next_offset"].is_null());
        args["offset"] = json!(0);
        args["class_name"] = json!("sample.Unrelated");
        let empty = remote(&record, "get_call_graph", &args).unwrap();
        assert_eq!(empty["data"]["matching_total"], 0);
        for (key, value) in [
            ("direct_only", json!("true")),
            ("direct_only", Value::Null),
            ("depth", json!(2)),
            ("limit", json!(501)),
            ("annotation", json!([])),
        ] {
            let mut invalid = args.clone();
            invalid[key] = value;
            assert!(validate("get_call_graph", &invalid).is_err(), "{invalid}");
        }
        args["projection"] = json!("graph");
        assert!(validate("get_call_graph", &args).is_err());
    }

    // A compiled XML fixture verifies the endpoint decodes the archive itself.
    pub(super) fn component_manifest_binary() -> Vec<u8> {
        fn words(values: &[u32]) -> Vec<u8> {
            values.iter().flat_map(|v| v.to_le_bytes()).collect()
        }
        fn chunk(kind: u16, header: u16, body: &[u8]) -> Vec<u8> {
            let mut bytes = Vec::new();
            bytes.extend(kind.to_le_bytes());
            bytes.extend(header.to_le_bytes());
            bytes.extend(((body.len() + 8) as u32).to_le_bytes());
            bytes.extend(body);
            bytes
        }
        fn start(tag: u32, attrs: &[[u32; 5]]) -> Vec<u8> {
            let mut bytes = words(&[1, u32::MAX, u32::MAX, tag]);
            for value in [20u16, 20, attrs.len() as u16, 0, 0, 0] {
                bytes.extend(value.to_le_bytes());
            }
            for attr in attrs {
                bytes.extend(words(attr));
            }
            chunk(0x102, 16, &bytes)
        }
        fn end(tag: u32) -> Vec<u8> {
            chunk(0x103, 16, &words(&[1, u32::MAX, u32::MAX, tag]))
        }
        let strings = [
            "android",
            "http://schemas.android.com/apk/res/android",
            "manifest",
            "package",
            "sample",
            "application",
            "activity",
            "name",
            ".Entry",
            "exported",
            "permission",
            "sample.ACCESS",
            "activity-alias",
            ".Link",
            "targetActivity",
            "intent-filter",
            "data",
            "scheme",
            "https",
            "host",
            "example.com",
            "pathPrefix",
            "/open",
        ];
        let mut offsets = Vec::new();
        let mut data = Vec::new();
        for value in strings {
            offsets.extend((data.len() as u32).to_le_bytes());
            data.extend([value.len() as u8, value.len() as u8]);
            data.extend(value.bytes());
            data.push(0);
        }
        let mut pool = words(&[
            strings.len() as u32,
            0,
            256,
            28 + 4 * strings.len() as u32,
            0,
        ]);
        pool.extend(offsets);
        pool.extend(data);
        let mut chunks = chunk(1, 28, &pool);
        chunks.extend(chunk(0x100, 16, &words(&[1, u32::MAX, 0, 1])));
        chunks.extend(start(2, &[[u32::MAX, 3, 4, 0x03000008, 4]]));
        chunks.extend(start(5, &[[1, 10, 11, 0x03000008, 11]]));
        chunks.extend(start(
            6,
            &[[1, 7, 8, 0x03000008, 8], [1, 9, u32::MAX, 0x12000008, 0]],
        ));
        chunks.extend(end(6));
        chunks.extend(start(
            12,
            &[
                [1, 7, 13, 0x03000008, 13],
                [1, 14, 8, 0x03000008, 8],
                [1, 9, u32::MAX, 0x12000008, 1],
            ],
        ));
        chunks.extend(start(15, &[]));
        chunks.extend(start(
            16,
            &[
                [1, 17, 18, 0x03000008, 18],
                [1, 19, 20, 0x03000008, 20],
                [1, 21, 22, 0x03000008, 22],
            ],
        ));
        for tag in [16, 15, 12, 5, 2] {
            chunks.extend(end(tag));
        }
        chunks.extend(chunk(0x101, 16, &words(&[1, u32::MAX, 0, 1])));
        chunk(3, 8, &chunks)
    }

    #[test]
    fn decoded_component_lookup_roundtrip_pages_aliases_and_routes() {
        use std::io::Write;
        let dir = TestDir::new();
        let path = dir.0.join("components.apk");
        let mut archive = zip::ZipWriter::new(fs::File::create(&path).unwrap());
        archive
            .start_file(
                "AndroidManifest.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        archive.write_all(&component_manifest_binary()).unwrap();
        archive
            .start_file("classes.dex", zip::write::SimpleFileOptions::default())
            .unwrap();
        archive
            .write_all(include_bytes!("../tests/fixtures/hello.dex"))
            .unwrap();
        archive.finish().unwrap();
        let (_server, record, mut args) = start_path(&dir, path);
        args["class_name"] = json!(".Entry");
        args["match_mode"] = json!("exact");
        args["limit"] = json!(1);
        validate("get_manifest_components", &args).unwrap();
        let first = remote(&record, "get_manifest_components", &args).unwrap();
        assert_eq!(first["identity"]["project_id"], args["project_id"]);
        assert_eq!(first["data"]["total"], 2);
        assert_eq!(first["data"]["next_offset"], 1);
        assert_eq!(first["data"]["items"][0]["name"], "sample.Entry");
        assert_eq!(
            first["data"]["items"][0]["exported_state"]["effective"],
            false
        );
        assert_eq!(
            first["data"]["items"][0]["aliases"][0]["name"],
            "sample.Link"
        );
        args["offset"] = json!(1);
        let second = remote(&record, "get_manifest_components", &args).unwrap();
        assert_eq!(second["identity"], first["identity"]);
        assert_eq!(second["data"]["source_hash"], first["data"]["source_hash"]);
        assert!(second["data"]["next_offset"].is_null());
        assert_eq!(
            second["data"]["items"][0]["permission"]["effective"],
            "sample.ACCESS"
        );
        assert_eq!(
            second["data"]["items"][0]["permission"]["source"],
            "target_activity"
        );
        args["offset"] = json!(0);
        args["host"] = json!("example.com");
        args["scheme"] = json!("https");
        args["path"] = json!("/open");
        let route = remote(&record, "get_manifest_components", &args).unwrap();
        assert_eq!(route["data"]["total"], 1);
        assert_eq!(route["data"]["items"][0]["name"], "sample.Link");
        assert_eq!(
            route["data"]["items"][0]["matching_filter_indexes"],
            json!([0])
        );
        assert_eq!(
            route["data"]["items"][0]["exported_state"]["effective"],
            true
        );
        args["host"] = json!("example");
        let miss = remote(&record, "get_manifest_components", &args).unwrap();
        assert_eq!(miss["data"]["total"], 0);
        assert_eq!(miss["data"]["warnings"][0]["field"], "host");
        assert_eq!(miss["data"]["warnings"][0]["matching_components"], 1);
        assert_eq!(
            miss["data"]["coverage"]["filters"]["effective_matching"]["host"]["mode"],
            "exact"
        );
        args["route_match_mode"] = json!("contains");
        validate("get_manifest_components", &args).unwrap();
        let matched = remote(&record, "get_manifest_components", &args).unwrap();
        assert_eq!(matched["data"]["total"], 1);
        assert_eq!(matched["data"]["warnings"], json!([]));
        assert_eq!(
            matched["data"]["coverage"]["filters"]["effective_matching"]["class_name"]["mode"],
            "exact"
        );
        args["offset"] = json!(1);
        let tail = remote(&record, "get_manifest_components", &args).unwrap();
        assert_eq!(tail["data"]["items"], json!([]));
        assert_eq!(tail["data"]["total"], 1);
        assert_eq!(tail["data"]["warnings"], json!([]));
        args["offset"] = json!(0);
        let mut summary_args = args.clone();
        summary_args.as_object_mut().unwrap().remove("class_name");
        summary_args.as_object_mut().unwrap().remove("match_mode");
        summary_args["format"] = json!("records");
        validate("get_manifest_summary", &summary_args).unwrap();
        let summary = remote(&record, "get_manifest_summary", &summary_args).unwrap();
        assert_eq!(summary["data"]["total"], 1);
        assert_eq!(
            summary["data"]["coverage"]["filters"]["effective_matching"]["host"]["mode"],
            "contains"
        );
        summary_args["route_match_mode"] = json!("exact");
        let summary_miss = remote(&record, "get_manifest_summary", &summary_args).unwrap();
        assert_eq!(summary_miss["data"]["total"], 0);
        assert_eq!(
            summary_miss["data"]["warnings"][0]["matching_components"],
            1
        );
        for (key, value) in [
            ("class_name", Value::Null),
            ("match_mode", json!("regex")),
            ("route_match_mode", json!("regex")),
            ("route_match_mode", Value::Null),
            ("limit", json!(501)),
            ("component_type", json!("application")),
        ] {
            let mut invalid = args.clone();
            invalid[key] = value;
            assert!(
                validate("get_manifest_components", &invalid).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn call_graph_tool_roundtrip() {
        let dir = TestDir::new();
        let (_server, record, mut args) = start(&dir, "navigation.apk");
        args["method_id"] = json!("sample.Target.doubleValue(I)I");
        args["direction"] = json!("callers");
        validate("get_call_graph", &args).unwrap();
        let result = remote(&record, "get_call_graph", &args).unwrap();
        let data = &result["data"];
        let nodes = data["nodes"].as_array().unwrap();
        assert!(nodes.iter().any(|n| {
            n["method_id"]
                .as_str()
                .unwrap()
                .starts_with("sample.Caller.compute(")
        }));
        assert!(
            data["edges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["to"] == 0)
        );
        assert_eq!(data["depth"], 20);
        assert_eq!(data["truncated"], false);
        let mut semantic = args.clone();
        semantic["semantic_method_limit"] = json!(1);
        assert!(validate("get_call_graph", &semantic).is_err());
        semantic["semantic_edges"] = json!(true);
        validate("get_call_graph", &semantic).unwrap();
        let report = remote(&record, "get_call_graph", &semantic).unwrap();
        assert_eq!(report["data"]["semantic_edges"]["complete"], false);
        assert_eq!(
            report["data"]["semantic_edges"]["retry_with_semantic_method_limit"],
            5000
        );
        semantic["semantic_method_limit"] = json!(5000);
        let report = remote(&record, "get_call_graph", &semantic).unwrap();
        assert_eq!(report["data"]["semantic_edges"]["complete"], true);
        semantic["semantic_method_limit"] = json!(5001);
        assert!(validate("get_call_graph", &semantic).is_err());
        args["direction"] = json!("both");
        assert!(remote(&record, "get_call_graph", &args).is_ok());
        args["direction"] = json!("wrong");
        assert!(validate("get_call_graph", &args).is_err());
        args["direction"] = json!("callees");
        args["depth"] = json!(101);
        assert!(validate("get_call_graph", &args).is_err());
    }
    #[test]
    fn instance_isolation_authentication_and_stop() {
        let dir = TestDir::new();
        let (a, record_a, args_a) = start(&dir, "hello.apk");
        let (b, record_b, args_b) = start(&dir, "navigation.apk");
        let response_a = remote(&record_a, "get_all_classes", &args_a).unwrap();
        let response_b = remote(&record_b, "get_all_classes", &args_b).unwrap();
        assert_ne!(
            response_a["identity"]["apk_sha256"],
            response_b["identity"]["apk_sha256"]
        );
        assert_eq!(response_a["identity"]["instance_id"], a.instance_id);
        assert_eq!(response_b["identity"]["instance_id"], b.instance_id);
        assert!(
            remote(&record_a, "get_all_classes", &args_b)
                .unwrap_err()
                .to_string()
                .contains("PROJECT_CHANGED")
        );
        let mut bad = record_a.clone();
        bad.token = "bad".into();
        assert!(
            remote(&bad, "get_instance_info", &json!({}))
                .unwrap_err()
                .to_string()
                .contains("Unauthorized")
        );
        let mut args = args_a.clone();
        args["class_id"] = response_a["data"]["items"][0]["class_id"].clone();
        let source = remote(&record_a, "get_class_source", &args).unwrap();
        assert!(!source["data"]["text"].as_str().unwrap().is_empty());
        let methods = remote(&record_a, "get_methods_of_class", &args).unwrap();
        assert!(methods["data"]["items"].as_array().is_some());
        let path = a.registration.clone();
        drop(a);
        assert!(!path.exists());
        thread::sleep(Duration::from_millis(60));
        assert!(remote(&record_a, "get_instance_info", &json!({})).is_err());
        assert!(remote(&record_b, "get_all_classes", &args_b).is_ok());
    }
    #[test]
    fn source_pagination_is_lossless_and_unicode_safe() {
        let original = "class Café {\n    String x = \"😀\";\n}\n";
        let mut offset = 0;
        let mut rebuilt = String::new();
        loop {
            let p =
                text_page(original.into(), &json!({"offset":offset,"limit":3}), "java").unwrap();
            rebuilt.push_str(p["text"].as_str().unwrap());
            match p["next_offset"].as_u64() {
                Some(n) => offset = n,
                None => break,
            }
        }
        assert_eq!(rebuilt, original);
        assert!(text_page(original.into(), &json!({"offset":999}), "java").is_err());
    }
    #[test]
    fn advertised_schemas_reject_unknown_and_invalid_arguments() {
        assert!(
            validate(
                "get_class_source",
                &json!({"instance_id":"a","project_id":"b","class_id":"C","limit":128001})
            )
            .is_err()
        );
        assert!(
            validate(
                "get_all_classes",
                &json!({"instance_id":"a","project_id":"b","command":"bad"})
            )
            .is_err()
        );
        assert!(validate("get_all_classes", &json!({"instance_id":"a"})).is_err());
        assert!(validate("rename_class", &json!({})).is_err());
        assert!(
            validate(
                "open_apk",
                &json!({"path":"/tmp/test.apk","request_key":"x"})
            )
            .is_ok()
        );
        let tools = tools_list();
        let open = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "open_apk")
            .unwrap();
        let description = open["description"].as_str().unwrap();
        assert!(description.contains("XAPK") && description.contains("APKS"));
        assert!(read_frame(&mut std::io::Cursor::new(b"{}".as_slice())).is_err());
    }
}

#[cfg(test)]
#[path = "mcp_improvement_tests.rs"]
mod improvement_tests;

#[cfg(test)]
mod corpus_review_tests {
    use super::*;
    #[test]
    #[ignore = "requires RDX_REVIEW_APK pointing to the pinned Airbnb APK"]
    fn airbnb_improved_queries_roundtrip() {
        let path = PathBuf::from(std::env::var_os("RDX_REVIEW_APK").unwrap());
        let directory =
            std::env::temp_dir().join(format!("rdx-mcp-airbnb-{}", random_id().unwrap()));
        fs::create_dir(&directory).unwrap();
        let server =
            Server::start_in(path.clone(), directory.clone(), random_id().unwrap()).unwrap();
        let record: Registration =
            serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(180);
        while server.status().state != "Running" {
            let status = server.status();
            assert_ne!(status.state, "Failed", "{}", status.last_error);
            assert!(std::time::Instant::now() < deadline, "project load timeout");
            thread::sleep(Duration::from_millis(50));
        }
        let info = remote(&record, "get_instance_info", &json!({})).unwrap();
        assert_eq!(info["apk_path"], json!(path.canonicalize().unwrap()));
        assert_eq!(info["package_name"], "com.airbnb.android");
        assert_eq!(
            info["apk_sha256"],
            "cc74899171c8e84a2c4b6d5e0f307ccbbfbb5d61911fb3113250ca17217d07ad"
        );
        let discovered =
            discover(std::slice::from_ref(&record), &json!({"apk_path":path})).unwrap();
        assert_eq!(discovered["total"], 1);
        assert!(discovered["diagnostics"].as_array().unwrap().is_empty());
        let mut args = json!({"instance_id":server.instance_id,"project_id":server.status().project_id,"component_type":"activity","limit":10});
        let manifest = remote(&record, "get_manifest_summary", &args).unwrap();
        assert!(!manifest["data"]["items"].as_array().unwrap().is_empty());
        assert!(
            manifest["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v["component_type"] == "activity")
        );
        let mut permission = args.clone();
        permission.as_object_mut().unwrap().remove("component_type");
        permission["permission"] = json!("android.permission.INTERNET");
        let permissions = remote(&record, "get_manifest_summary", &permission).unwrap();
        assert!(
            permissions["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["name"] == "android.permission.INTERNET")
        );
        args.as_object_mut().unwrap().remove("component_type");
        args["query"] = json!("Intent arguments of ");
        args["match_mode"] = json!("exact");
        args["limit"] = json!(500);
        let first = std::time::Instant::now();
        let literal = remote(&record, "find_string_references", &args).unwrap();
        let first_ms = first.elapsed().as_millis();
        assert!(literal["data"]["index_complete"].as_bool().unwrap());
        assert!(literal["data"]["items"].as_array().unwrap().iter().any(|v|v["method_id"]=="com.airbnb.android.lib.airactivity.activities.a.onCreate(Landroid/os/Bundle;)V"));
        let second = std::time::Instant::now();
        let again = remote(&record, "find_string_references", &args).unwrap();
        assert_eq!(literal, again);
        println!(
            "{}",
            json!({"apk_sha256":info["apk_sha256"],"absolute_path_matches":discovered["total"],"activity_count":manifest["data"]["total"],"permission_count":permissions["data"]["total"],"literal_result":literal["data"],"first_query_ms":first_ms,"cached_query_ms":second.elapsed().as_millis()})
        );
        args["project_id"] = json!("wrong");
        assert!(
            remote(&record, "find_string_references", &args)
                .unwrap_err()
                .to_string()
                .contains("PROJECT_CHANGED")
        );
        drop(server);
        let _ = fs::remove_dir_all(directory);
    }
}

#[cfg(test)]
#[path = "mcp_indexing_tests.rs"]
mod indexing_tests;

#[cfg(test)]
#[path = "mcp_analysis_tests.rs"]
mod analysis_tests;

#[cfg(test)]
#[path = "mcp_method_format_tests.rs"]
mod method_format_tests;

#[cfg(test)]
#[path = "mcp_reviewer_tests.rs"]
mod reviewer_tests;

#[cfg(test)]
#[path = "mcp_usability_tests.rs"]
mod usability_tests;

#[path = "mcp_compose_navigation.rs"]
mod compose_navigation;
#[path = "mcp_hotwire.rs"]
mod hotwire;

/// Query bridge for explicitly invoked project plugins. No socket credentials or APK reopening.
pub(crate) fn plugin_query(
    snapshot: &ProjectSnapshot,
    name: &str,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    ensure!(
        matches!(
            name,
            "get_call_graph"
                | "get_method_source"
                | "get_methods_of_class"
                | "get_class_hierarchy"
                | "find_implementations"
                | "find_instantiations"
                | "find_type_references"
                | "get_guard_summary"
                | "find_annotation_usages"
                | "find_network_stacks"
                | "get_manifest_components"
                | "list_nav_deeplinks"
                | "get_all_resource_file_names"
                | "get_resource_file"
                | "get_android_manifest"
                | "get_dex_strings"
                | "search_classes_by_keyword"
                | "inspect_archive_asset"
        ),
        "PLUGIN_QUERY_DENIED: unsupported read-only tool {name}"
    );
    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
    let mut args = args.clone();
    ensure!(args.is_object(), "Query arguments must be an object");
    if name == "inspect_archive_asset" {
        let path = required(&args, "resource_path")?;
        ensure!(
            snapshot.project.resources.iter().any(|r| r == path),
            "RESOURCE_NOT_FOUND"
        );
        let engine = snapshot.engine.clone();
        let result = crate::framework_assets::inspect_asset(&engine, path)?;
        ensure!(
            serde_json::to_vec(&result)?.len() <= 2 * 1024 * 1024,
            "PLUGIN_QUERY_TOO_LARGE: asset inspection output exceeded limit"
        );
        return Ok(result);
    }
    args["instance_id"] = json!("plugin-host");
    args["project_id"] = json!(snapshot.identity.hash);
    if name == "get_call_graph" {
        args["projection"] = json!("call_sites");
        args["depth"] = json!(1);
    }
    if name == "get_method_source" {
        args["format"] = json!("dex");
    }
    if name == "find_network_stacks" {
        ensure!(
            args.get("projection").is_none() || args["projection"] == "services",
            "PLUGIN_QUERY_DENIED: only the services projection is available to plugins"
        );
        args["projection"] = json!("services");
    }
    if name == "find_type_references" {
        ensure!(
            args.get("projection").is_none() || args["projection"] == "compact",
            "PLUGIN_QUERY_DENIED: only the compact projection is available to plugins"
        );
        args["projection"] = json!("compact");
    }
    if matches!(
        name,
        "find_annotation_usages" | "find_network_stacks" | "find_type_references"
    ) {
        ensure!(
            args["limit"].as_u64().unwrap_or(40) <= 40,
            "PLUGIN_QUERY_TOO_LARGE: metadata queries allow at most 40 rows per page"
        );
        if args.get("limit").is_none() {
            args["limit"] = json!(40);
        }
    }
    let args = feedback::aliases(name, &args)?;
    validate(name, &args)?;
    let mut engine = snapshot.engine.clone();
    let result = dispatch(&mut engine, &snapshot.project, name, &args, cancel)?;
    ensure!(
        serde_json::to_vec(&result)?.len() <= 2 * 1024 * 1024,
        "PLUGIN_QUERY_TOO_LARGE: use a smaller page"
    );
    Ok(result)
}
