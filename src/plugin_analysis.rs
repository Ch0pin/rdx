//! Session-local plugin catalog and bounded analysis jobs shared by GUI/MCP.
use crate::{plugin::Plugin, project_snapshot::ProjectSnapshot, transport::Transport};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
};

#[path = "plugin_catalog.rs"]
mod catalog;
#[path = "plugin_export.rs"]
mod export;
pub use export::{ExportPlan, ExportProgress, ExportScope, ExportSummary};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SavedPluginAnalysis {
    pub analysis_id: String,
    pub plugin_id: String,
    pub state: Value,
}

#[derive(Clone)]
struct Job {
    plugin_id: String,
    plugin: Option<Arc<Plugin>>,
    apk_sha256: String,
    cancel: Arc<AtomicBool>,
    state: Arc<Mutex<Value>>,
}
#[derive(Default)]
pub struct Controller {
    catalog: Mutex<catalog::Catalog>,
    jobs: Mutex<BTreeMap<String, Job>>,
    serial: AtomicU64,
    export_active: AtomicBool,
}
impl Controller {
    pub fn with_plugin_directory(directory: std::path::PathBuf) -> Self {
        Self {
            catalog: Mutex::new(catalog::Catalog::at(directory)),
            jobs: Mutex::default(),
            serial: AtomicU64::default(),
            export_active: AtomicBool::new(false),
        }
    }
    pub fn register(&self, plugin: Plugin) -> Result<()> {
        self.catalog.lock().unwrap().register(plugin)
    }
    pub fn refresh(&self) {
        // Refresh changes future invocations; an explicit running job keeps its
        // accepted definition and can be stopped through cancel_plugin_analysis.
        self.catalog.lock().unwrap().refresh();
    }
    pub fn plugins(&self) -> Vec<Arc<Plugin>> {
        let mut catalog = self.catalog.lock().unwrap();
        catalog.ensure_loaded();
        catalog.entries.values().cloned().collect()
    }
    pub fn fork_catalog(&self) -> Self {
        Self {
            catalog: Mutex::new(self.catalog.lock().unwrap().clone()),
            jobs: Mutex::default(),
            serial: AtomicU64::default(),
            export_active: AtomicBool::new(false),
        }
    }
    pub fn list(&self) -> Value {
        let (items, discovery) = {
            let mut catalog = self.catalog.lock().unwrap();
            catalog.ensure_loaded();
            (
                catalog
                    .entries
                    .values()
                    .map(|p| p.metadata())
                    .collect::<Vec<_>>(),
                catalog.info(),
            )
        };
        let analyses: Vec<_> = self.jobs.lock().unwrap().iter().map(|(id,j)| json!({"analysis_id":id,"plugin_id":j.plugin_id,"status":j.state.lock().unwrap()["status"],"apk_sha256":j.apk_sha256})).collect();
        json!({"items":items,"analyses":analyses,"discovery":discovery,"enablement_required":false,"export_running":self.export_active.load(Ordering::Acquire),
            "scope":"All discovered and manually registered plugins. Run explicitly by plugin_id; GUI enablement is not required."})
    }
    pub fn cancel_all(&self) {
        for job in self.jobs.lock().unwrap().values() {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }
    /// Export completed analyses belonging to `apk_sha256` for `.rdxproj` persistence.
    pub fn export_completed(&self, apk_sha256: &str) -> Vec<SavedPluginAnalysis> {
        self.jobs
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(id, job)| {
                if job.apk_sha256 != apk_sha256 {
                    return None;
                }
                let state = job.state.lock().unwrap().clone();
                if state["status"] != "complete"
                    || !state.get("result").is_some_and(Value::is_object)
                {
                    return None;
                }
                Some(SavedPluginAnalysis {
                    analysis_id: id.clone(),
                    plugin_id: job.plugin_id.clone(),
                    state,
                })
            })
            .collect()
    }
    /// Restore previously saved completed analyses into this session controller.
    /// Returns the restored analysis IDs in order.
    pub fn restore_completed(
        &self,
        apk_sha256: &str,
        saved: Vec<SavedPluginAnalysis>,
    ) -> Vec<String> {
        let mut catalog = self.catalog.lock().unwrap();
        catalog.ensure_loaded();
        let mut jobs = self.jobs.lock().unwrap();
        let mut restored = Vec::new();
        for item in saved.into_iter().take(4) {
            if item.analysis_id.is_empty()
                || item.plugin_id.is_empty()
                || item.state["status"] != "complete"
                || !item.state.get("result").is_some_and(Value::is_object)
            {
                continue;
            }
            if let Some(hex) = item.analysis_id.strip_prefix("analysis-")
                && let Ok(parsed) = u64::from_str_radix(hex, 16)
            {
                let next = parsed.saturating_add(1);
                let _ = self.serial.fetch_max(next, Ordering::Relaxed);
            }
            let mut state = item.state;
            if let Some(obj) = state.as_object_mut() {
                obj.insert("analysis_id".into(), json!(item.analysis_id));
                obj.insert("plugin_id".into(), json!(item.plugin_id));
                obj.insert("apk_sha256".into(), json!(apk_sha256));
                obj.insert("status".into(), json!("complete"));
            }
            let plugin = catalog.entries.get(&item.plugin_id).cloned();
            while jobs.len() >= 4 {
                let key = jobs.keys().next().unwrap().clone();
                jobs.remove(&key);
            }
            jobs.insert(
                item.analysis_id.clone(),
                Job {
                    plugin_id: item.plugin_id,
                    plugin,
                    apk_sha256: apk_sha256.to_owned(),
                    cancel: Arc::new(AtomicBool::new(false)),
                    state: Arc::new(Mutex::new(state)),
                },
            );
            restored.push(item.analysis_id);
        }
        restored
    }
    pub fn start(
        &self,
        snapshot: ProjectSnapshot,
        plugin_id: &str,
        arguments: Value,
    ) -> Result<Value> {
        self.start_with_class(snapshot, plugin_id, arguments, None)
    }
    pub fn start_with_class(
        &self,
        snapshot: ProjectSnapshot,
        plugin_id: &str,
        arguments: Value,
        class_id: Option<&str>,
    ) -> Result<Value> {
        let mut catalog = self.catalog.lock().unwrap();
        catalog.ensure_loaded();
        let plugin = catalog.entries.get(plugin_id)
            .cloned()
            .context("PLUGIN_NOT_FOUND: call list_analysis_plugins with refresh=true to discover installed plugins")?;
        plugin
            .validate_arguments(&arguments)
            .context("PLUGIN_ARGUMENTS_INVALID")?;
        let source_class = if plugin.protocol == 1 {
            Some(
                crate::mcp::resolve_class_id(
                    &snapshot.project,
                    class_id.context(
                        "SOURCE_CLASS_REQUIRED: supply class_id for a source-analysis plugin",
                    )?,
                )?
                .to_owned(),
            )
        } else {
            ensure!(
                class_id.is_none(),
                "class_id applies only to source-analysis plugins"
            );
            None
        };
        snapshot.verify_current()?;
        let mut jobs = self.jobs.lock().unwrap();
        ensure!(
            !self.export_active.load(Ordering::Acquire),
            "PLUGIN_BUSY: wait for or cancel the result export"
        );
        ensure!(
            !jobs
                .values()
                .any(|j| j.state.lock().unwrap()["status"] == "running"),
            "PLUGIN_BUSY: wait for or cancel the active analysis"
        );
        while jobs.len() >= 4 {
            let key = jobs.keys().next().unwrap().clone();
            jobs.remove(&key);
        }
        let id = format!(
            "analysis-{:016x}",
            self.serial.fetch_add(1, Ordering::Relaxed)
        );
        let state = Arc::new(Mutex::new(
            json!({"analysis_id":id,"plugin_id":plugin_id,"apk_sha256":snapshot.identity.hash,"status":"running","queries_completed":0,"arguments":arguments}),
        ));
        let cancel = Arc::new(AtomicBool::new(false));
        let job = Job {
            plugin_id: plugin_id.into(),
            plugin: Some(plugin.clone()),
            apk_sha256: snapshot.identity.hash.clone(),
            cancel: cancel.clone(),
            state: state.clone(),
        };
        let initial = state.lock().unwrap().clone();
        let worker = job.clone();
        thread::Builder::new()
            .name("rdx-plugin-analysis".into())
            .spawn(move || {
                let outcome = execute_plugin(
                    &plugin,
                    &snapshot,
                    &arguments,
                    source_class.as_deref(),
                    &cancel,
                    || {
                        let mut state = state.lock().unwrap();
                        state["queries_completed"] =
                            json!(state["queries_completed"].as_u64().unwrap() + 1);
                    },
                );
                let mut state = worker.state.lock().unwrap();
                match outcome {
                    Ok(result) => {
                        state["status"] = json!("complete");
                        state["result"] = result;
                    }
                    Err(error) => {
                        state["status"] = json!(if worker.cancel.load(Ordering::Relaxed) {
                            "cancelled"
                        } else {
                            "failed"
                        });
                        state["error"] = json!(format!("{error:#}"));
                    }
                }
            })?;
        jobs.insert(id, job);
        Ok(initial)
    }
    pub fn get(
        &self,
        id: &str,
        hash: &str,
        offset: usize,
        limit: usize,
        cancel: bool,
    ) -> Result<Value> {
        ensure!((1..=100).contains(&limit), "limit must be 1..100");
        let jobs = self.jobs.lock().unwrap();
        let job = jobs
            .get(id)
            .context("ANALYSIS_NOT_FOUND: only the last four session results are retained")?;
        ensure!(job.apk_sha256 == hash, "PROJECT_CHANGED");
        if cancel {
            job.cancel.store(true, Ordering::Relaxed);
        }
        let state = job.state.lock().unwrap();
        let mut page = state
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, _)| *k != "result")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<serde_json::Map<_, _>>();
        if let Some(result) = state.get("result") {
            let items = result["items"].as_array().unwrap();
            ensure!(offset <= items.len(), "offset exceeds result count");
            let mut selected = Vec::new();
            let mut bytes = 0;
            for item in items.iter().skip(offset).take(limit) {
                let size = serde_json::to_vec(item)?.len();
                ensure!(size <= 512 * 1024, "Plugin row exceeds 512 KiB");
                if bytes + size > 512 * 1024 {
                    break;
                }
                bytes += size;
                selected.push(item.clone());
            }
            let end = offset + selected.len();
            let mut result_page = result
                .as_object()
                .context("Plugin result must be an object")?
                .iter()
                .filter(|(k, _)| *k != "items")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<serde_json::Map<_, _>>();
            result_page.insert("items".into(), json!(selected));
            page.insert("result".into(), json!(result_page));
            page.insert("total".into(), json!(items.len()));
            page.insert(
                "next_offset".into(),
                json!((end < items.len()).then_some(end)),
            );
            if result["query_page"]["version"] == 1
                && result["query_page"]["kind"] == "rdx_offset_pages"
            {
                page.insert("query_page".into(), result["query_page"].clone());
                // Drain this stored page before requesting another native page.
                if end == items.len()
                    && let Some(next) = result["query_page"]["next_offset"].as_u64()
                {
                    let mut arguments = state["arguments"].clone();
                    arguments["offset"] = json!(next);
                    page.insert("next_query_arguments".into(), arguments);
                }
            }
        }
        page.insert("offset".into(), json!(offset));
        page.insert(
            "cancel_requested".into(),
            json!(job.cancel.load(Ordering::Relaxed)),
        );
        Ok(json!(page))
    }
}

fn execute_plugin(
    plugin: &Plugin,
    snapshot: &ProjectSnapshot,
    arguments: &Value,
    source_class: Option<&str>,
    cancel: &Arc<AtomicBool>,
    mut on_query: impl FnMut(),
) -> Result<Value> {
    let (deadline_done, deadline_wait) = std::sync::mpsc::channel::<()>();
    let timeout_cancel = cancel.clone();
    thread::spawn(move || {
        if matches!(
            deadline_wait.recv_timeout(std::time::Duration::from_secs(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            timeout_cancel.store(true, Ordering::Relaxed);
        }
    });
    let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||->Result<Value>{
        snapshot.verify_current()?;
                let source = if let Some(class) = source_class {
                    let mut engine=snapshot.engine.clone();
                    Some(engine.decompile_class_source_report(class,cancel)?)
                } else {None};
                ensure!(!cancel.load(Ordering::Relaxed),"CANCELLED");
                let executable = plugin.resolve_executable()?;
                let mut command = Command::new(executable);
                command.args(&plugin.args).current_dir(&plugin.directory);
                let mut transport = Transport::spawn(&mut command)?;
                let result = if let Some((code,coverage)) = source {
                    let class=source_class.unwrap();
                    let mut input=json!({"method":"source.analyze","class":class,"source":code.source});
                    if arguments.as_object().is_some_and(|args|!args.is_empty()) {input["arguments"]=arguments.clone();}
                    let evidence=transport.source_request(input,cancel)?;
                    json!({"title":plugin.name,"summary":format!("Analysis of {class}"),
                        "items":[{"label":class,"class_id":class,"evidence":evidence}],"coverage":coverage})
                } else {
                    let input = json!({"method":"project.analyze","project":{"apk_sha256":snapshot.identity.hash,"class_count":snapshot.project.classes.len()},"arguments":arguments});
                    transport.project_request(input, cancel, |tool,args| {
                    let result = crate::mcp::plugin_query(snapshot,tool,args,cancel);
                    on_query();
                    result
                    })?
                };
                ensure!(serde_json::to_vec(&result)?.len() <= 4 * 1024 * 1024, "Plugin result exceeds 4 MiB; reduce analysis scope");
                ensure!(result["items"].is_array(), "Plugin result must contain items array");
                for item in result["items"].as_array().unwrap() {
                    ensure!(serde_json::to_vec(item)?.len() <= 512 * 1024, "Plugin row exceeds 512 KiB");
                }
                validate_query_page(&result, arguments)?;
                snapshot.verify_current()?;
                ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
                Ok(result)
    })).unwrap_or_else(|_|Err(anyhow::anyhow!("Plugin analysis panicked")));
    drop(deadline_done);
    outcome
}

fn validate_query_page(result: &Value, arguments: &Value) -> Result<()> {
    let page = &result["query_page"];
    if page["version"] != 1 || page["kind"] != "rdx_offset_pages" {
        return Ok(());
    }
    let offset = page["offset"]
        .as_u64()
        .context("Plugin query page needs a numeric offset")?;
    ensure!(
        offset == arguments["offset"].as_u64().unwrap_or(0),
        "Plugin query page offset does not match the request"
    );
    let count = result["items"]
        .as_array()
        .context("Missing plugin items")?
        .len() as u64;
    let end = offset
        .checked_add(count)
        .context("Plugin query page offset overflow")?;
    if !page["next_offset"].is_null() {
        let next = page["next_offset"]
            .as_u64()
            .context("Invalid plugin query continuation")?;
        ensure!(
            next == end && next > offset,
            "Plugin query continuation must advance past exactly the returned items"
        );
    }
    if let Some(total) = page["total"].as_u64() {
        ensure!(
            total >= end,
            "Plugin query total is smaller than the returned page"
        );
    }
    Ok(())
}
impl Drop for Controller {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::Path,
        time::{Duration, Instant},
    };
    fn fixture() -> ProjectSnapshot {
        ProjectSnapshot::open(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello.apk"),
        )
        .unwrap()
    }
    fn plugin(dir: &Path, script: &str) -> Plugin {
        std::fs::write(dir.join("worker.py"), script).unwrap();
        std::fs::write(dir.join("plugin.json"),serde_json::to_vec(&json!({"protocol":2,"id":"test","name":"test","executable":"python3","args":["worker.py"],"capability":"project.analyze"})).unwrap()).unwrap();
        Plugin::load(&dir.join("plugin.json")).unwrap()
    }
    fn done(controller: &Controller, id: &str, hash: &str) -> Value {
        // Cold Python startup competes with the parallel suite on hosted
        // Windows runners. Keep a bounded wait without changing the worker's
        // production deadline or weakening any completion/result assertions.
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let result = controller.get(id, hash, 0, 1, false).unwrap();
            if result["status"] != "running" {
                return result;
            }
            assert!(Instant::now() < until, "{result}");
            thread::sleep(Duration::from_millis(20));
        }
    }
    #[test]
    fn discovered_job_runs_without_enablement_and_pages_results() {
        let dir = tempfile::tempdir().unwrap();
        let p = plugin(
            dir.path(),
            r#"import sys,json
r=json.loads(sys.stdin.readline())
print(json.dumps(dict(protocol=2,id=r['id'],method='host.query',query_id=1,tool='get_method_source',arguments={'method_id':'sample.Hello.answer()I'})),flush=True)
a=json.loads(sys.stdin.readline())
assert 'return' in a['result']['text']
print(json.dumps(dict(protocol=2,id=r['id'],result={'items':[{'value':1},{'value':2}]})),flush=True)
"#,
        );
        let c = Controller::with_plugin_directory(dir.path().to_owned());
        let snapshot = fixture();
        let hash = snapshot.apk_sha256().to_owned();
        assert_eq!(c.list()["items"][0]["id"], p.id);
        assert_eq!(c.list()["enablement_required"], false);
        let job = c.start(snapshot, "test", json!({})).unwrap();
        let id = job["analysis_id"].as_str().unwrap();
        assert!(c.get(id, "wrong-project", 0, 1, false).is_err());
        let result = done(&c, id, &hash);
        assert_eq!(result["status"], "complete", "{result}");
        assert_eq!(result["queries_completed"], 1);
        assert_eq!(result["result"]["items"], json!([{"value":1}]));
        assert_eq!(result["next_offset"], 1);
        assert_eq!(
            c.get(id, &hash, 1, 1, false).unwrap()["result"]["items"],
            json!([{"value":2}])
        );
        std::fs::remove_file(dir.path().join("plugin.json")).unwrap();
        c.refresh();
        assert_eq!(c.list()["items"], json!([]));
    }
    #[test]
    fn cancellation_terminates_nonresponsive_plugin() {
        let dir = tempfile::tempdir().unwrap();
        let _p = plugin(
            dir.path(),
            "import sys,time;sys.stdin.readline();time.sleep(30)",
        );
        let c = Controller::with_plugin_directory(dir.path().to_owned());
        let snapshot = fixture();
        let hash = snapshot.apk_sha256().to_owned();
        let job = c.start(snapshot, "test", json!({})).unwrap();
        let id = job["analysis_id"].as_str().unwrap();
        c.get(id, &hash, 0, 1, true).unwrap();
        assert_eq!(done(&c, id, &hash)["status"], "cancelled");
    }
    #[test]
    fn host_queries_deny_execution_and_export() {
        let snapshot = fixture();
        let cancel = AtomicBool::new(false);
        for tool in [
            "run_plugin_analysis",
            "export_source",
            "open_apk",
            "forget_instance",
        ] {
            assert!(
                crate::mcp::plugin_query(&snapshot, tool, &json!({}), &cancel)
                    .unwrap_err()
                    .to_string()
                    .contains("PLUGIN_QUERY_DENIED")
            );
        }
        assert!(
            crate::mcp::plugin_query(
                &snapshot,
                "find_network_stacks",
                &json!({"projection":"hook_maps"}),
                &cancel
            )
            .unwrap_err()
            .to_string()
            .contains("PLUGIN_QUERY_DENIED")
        );
        assert!(
            crate::mcp::plugin_query(
                &snapshot,
                "find_annotation_usages",
                &json!({"annotation_type":"demo.Tag","limit":41}),
                &cancel
            )
            .unwrap_err()
            .to_string()
            .contains("PLUGIN_QUERY_TOO_LARGE")
        );
        assert!(
            crate::mcp::plugin_query(
                &snapshot,
                "find_type_references",
                &json!({"class_name":"sample.Hello","projection":"full"}),
                &cancel
            )
            .unwrap_err()
            .to_string()
            .contains("PLUGIN_QUERY_DENIED")
        );
        assert!(
            crate::mcp::plugin_query(
                &snapshot,
                "find_type_references",
                &json!({"class_name":"sample.Hello","projection":"compact","limit":41}),
                &cancel
            )
            .unwrap_err()
            .to_string()
            .contains("PLUGIN_QUERY_TOO_LARGE")
        );
        let type_refs = crate::mcp::plugin_query(
            &snapshot,
            "find_type_references",
            &json!({"class_name":"sample.Hello","projection":"compact"}),
            &cancel,
        )
        .unwrap();
        assert!(type_refs["items"].is_array());
        // Manifest component lookup and navigation deep-link inventory are read-only and allowed.
        for tool in ["get_manifest_components", "list_nav_deeplinks"] {
            if let Err(err) = crate::mcp::plugin_query(&snapshot, tool, &json!({}), &cancel) {
                let msg = err.to_string();
                assert!(
                    !msg.contains("PLUGIN_QUERY_DENIED") && !msg.contains("Unknown tool"),
                    "{tool} should be dispatched for plugins, got: {msg}"
                );
            }
        }
    }

    #[test]
    fn invalid_plugin_options_fail_before_process_or_job_creation() {
        let dir = tempfile::tempdir().unwrap();
        let _ = plugin(
            dir.path(),
            "from pathlib import Path; Path('started').write_text('yes')",
        );
        let path = dir.path().join("plugin.json");
        let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        manifest["input_schema"] = json!({"type":"object","properties":{"method_id":{"type":"string","minLength":1}},"required":["method_id"],"additionalProperties":false});
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let c = Controller::with_plugin_directory(dir.path().to_owned());
        assert!(
            c.start(fixture(), "test", json!({}))
                .unwrap_err()
                .to_string()
                .contains("PLUGIN_ARGUMENTS_INVALID")
        );
        assert!(c.list()["analyses"].as_array().unwrap().is_empty());
        assert!(!dir.path().join("started").exists());
        assert_eq!(
            c.list()["items"][0]["input_schema"],
            manifest["input_schema"]
        );
    }

    #[test]
    fn source_plugins_run_through_the_catalog_with_explicit_class_context() {
        let dir = tempfile::tempdir().unwrap();
        let _ = plugin(
            dir.path(),
            r#"import json,sys
r=json.loads(sys.stdin.readline())
assert r['protocol']==1 and r['method']=='source.analyze'
assert r['class']=='sample.Hello' and 'return 42;' in r['source']
print(json.dumps(dict(protocol=1,id=r['id'],result={'checked':True})),flush=True)
"#,
        );
        let path = dir.path().join("plugin.json");
        let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        manifest["protocol"] = json!(1);
        manifest["capability"] = json!("source.analyze");
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let c = Controller::with_plugin_directory(dir.path().to_owned());
        let snapshot = fixture();
        let hash = snapshot.apk_sha256().to_owned();
        assert_eq!(c.list()["items"][0]["requires_class_id"], true);
        assert!(
            c.start(snapshot.clone(), "test", json!({}))
                .unwrap_err()
                .to_string()
                .contains("SOURCE_CLASS_REQUIRED")
        );
        let job = c
            .start_with_class(snapshot, "test", json!({}), Some("sample.Hello"))
            .unwrap();
        let status = done(&c, job["analysis_id"].as_str().unwrap(), &hash);
        assert_eq!(status["status"], "complete", "{status}");
        assert_eq!(status["result"]["items"][0]["evidence"]["checked"], true);
    }

    #[test]
    fn catalog_refresh_preserves_manual_plugins_and_does_not_execute_or_cancel_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("bundled");
        std::fs::create_dir(&root).unwrap();
        let p = plugin(
            dir.path(),
            "import sys,time;sys.stdin.readline();time.sleep(30)",
        );
        let c = Controller::with_plugin_directory(root.clone());
        c.register(p.clone()).unwrap();
        assert!(c.register(p).is_err());
        let snapshot = fixture();
        let hash = snapshot.apk_sha256().to_owned();
        let job = c.start(snapshot, "test", json!({})).unwrap();
        let id = job["analysis_id"].as_str().unwrap();
        let mut collision: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("plugin.json")).unwrap())
                .unwrap();
        collision["args"] = json!(["different.py"]);
        std::fs::write(
            root.join("collision.json"),
            serde_json::to_vec(&collision).unwrap(),
        )
        .unwrap();
        c.refresh();
        assert_eq!(c.plugins()[0].args, ["worker.py"]);
        assert_eq!(
            c.get(id, &hash, 0, 1, false).unwrap()["cancel_requested"],
            false
        );
        assert!(
            !c.list()["discovery"]["messages"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let next = c.fork_catalog();
        assert_eq!(next.list()["items"], c.list()["items"]);
        assert!(next.list()["analyses"].as_array().unwrap().is_empty());
        c.get(id, &hash, 0, 1, true).unwrap();
        assert_eq!(done(&c, id, &hash)["status"], "cancelled");
    }

    #[test]
    fn query_pages_preserve_filters_and_drain_local_pages_beyond_job_retention() {
        let dir = tempfile::tempdir().unwrap();
        let _p = plugin(
            dir.path(),
            r#"import json,sys
r=json.loads(sys.stdin.readline()); off=r['arguments'].get('offset',0)
items=[{'label':str(i),'evidence':'x'*300000} for i in range(off,min(off+2,20))]
end=off+len(items)
result={'items':items,'coverage':{'complete':False},'query_page':{'kind':'rdx_offset_pages','version':1,'offset':off,'total':20,'next_offset':end if end<20 else None}}
print(json.dumps(dict(protocol=2,id=r['id'],result=result)),flush=True)
"#,
        );
        let c = Controller::with_plugin_directory(dir.path().to_owned());
        let snapshot = fixture();
        let hash = snapshot.apk_sha256().to_owned();
        let mut args = json!({"package_prefix":"keep.this.filter"});
        let mut first = None;
        let mut labels = Vec::new();
        loop {
            let job = c.start(snapshot.clone(), "test", args.clone()).unwrap();
            let id = job["analysis_id"].as_str().unwrap();
            first.get_or_insert_with(|| id.to_owned());
            done(&c, id, &hash);
            let page = c.get(id, &hash, 0, 100, false).unwrap();
            assert_eq!(
                page["next_offset"], 1,
                "byte budget must split this stored query page"
            );
            assert!(page.get("next_query_arguments").is_none());
            assert_eq!(page["result"]["coverage"]["complete"], false);
            labels.push(
                page["result"]["items"][0]["label"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
            let last = c.get(id, &hash, 1, 100, false).unwrap();
            labels.push(
                last["result"]["items"][0]["label"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
            if let Some(next) = last.get("next_query_arguments") {
                assert_eq!(next["package_prefix"], "keep.this.filter");
                args = next.clone();
            } else {
                break;
            }
        }
        assert_eq!(labels, (0..20).map(|i| i.to_string()).collect::<Vec<_>>());
        assert!(c.get(first.as_ref().unwrap(), &hash, 0, 1, false).is_err());
        args["offset"] = json!(0);
        let back = c.start(snapshot, "test", args).unwrap();
        assert_eq!(
            done(&c, back["analysis_id"].as_str().unwrap(), &hash)["result"]["items"][0]["label"],
            "0"
        );
    }

    #[test]
    fn query_page_metadata_rejects_nonadvancing_or_skipped_continuations() {
        for next in [0, 2] {
            assert!(validate_query_page(&json!({"items":[{}],"query_page":{"kind":"rdx_offset_pages","version":1,"offset":0,"total":5,"next_offset":next}}),&json!({})).is_err());
        }
        validate_query_page(
            &json!({"items":[{}],"query_page":{"kind":"rdx_offset_pages","version":1,"offset":0,"total":5,"next_offset":1}}),
            &json!({}),
        )
        .unwrap();
    }
    #[test]
    fn bundled_webview_plugin_runs_against_its_demo() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/logical-webview-inventory");
        let plugin = Plugin::load(&root.join("plugin.json")).unwrap();
        let snapshot = ProjectSnapshot::open(&root.join("demo/classes.dex")).unwrap();
        let hash = snapshot.apk_sha256().to_owned();
        let controller = Controller::with_plugin_directory(root.clone());
        let job = controller.start(snapshot, &plugin.id, json!({})).unwrap();
        let id = job["analysis_id"].as_str().unwrap();
        let status = done(&controller, id, &hash);
        assert_eq!(status["status"], "complete", "{status}");
        let page = controller.get(id, &hash, 0, 100, false).unwrap();
        assert_eq!(page["total"], 4, "{page}");
        let items = page["result"]["items"].as_array().unwrap();
        assert_eq!(
            items
                .iter()
                .map(|i| i["sinks"].as_array().unwrap().len())
                .sum::<usize>(),
            5
        );
        let help = items
            .iter()
            .find(|i| {
                i["receiver_origin"]["field_id"] == "demo.Screen.help:Landroid/webkit/WebView;"
            })
            .unwrap();
        assert_eq!(help["sinks"].as_array().unwrap().len(), 2);
        assert_eq!(help["human"]["title"], "demo.Screen.help");
        assert_eq!(page["result"]["coverage"]["sink_scan_complete"], true);
    }
    #[test]
    fn bundled_sink_plugins_query_manifest_and_nav_without_error() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let apk = root.join("tests/fixtures/preview.apk");
        let snapshot = ProjectSnapshot::open(&apk).unwrap();
        let hash = snapshot.apk_sha256().to_owned();
        let cancel = AtomicBool::new(false);
        let manifest = crate::mcp::plugin_query(
            &snapshot,
            "get_manifest_components",
            &json!({"exported_only": true, "fields": "component_type,name,target,exported_state,enabled,permission,intent_filters", "limit": 500}),
            &cancel,
        )
        .unwrap();
        assert!(manifest["items"].is_array(), "{manifest}");
        let nav = crate::mcp::plugin_query(
            &snapshot,
            "list_nav_deeplinks",
            &json!({"limit": 500}),
            &cancel,
        )
        .unwrap();
        assert!(nav["items"].is_array(), "{nav}");
        let controller = Controller::with_plugin_directory(root.join("plugins"));
        for plugin_id in ["intent-redirection-tracker", "webview-sink-tracker"] {
            let job = controller
                .start(snapshot.clone(), plugin_id, json!({}))
                .unwrap();
            let id = job["analysis_id"].as_str().unwrap();
            let status = done(&controller, id, &hash);
            assert_eq!(status["status"], "complete", "{plugin_id}: {status}");
            let page = controller.get(id, &hash, 0, 50, false).unwrap();
            let cov = &page["result"]["coverage"];
            assert!(
                cov["diagnostics"].as_array().is_some_and(|d| d.is_empty()),
                "{plugin_id} unexpected diagnostics: {cov}"
            );
            assert!(cov["exported_components_indexed"].is_u64(), "{cov}");
            assert!(cov["nav_deeplinks_indexed"].is_u64(), "{cov}");
        }
        let job = controller
            .start(
                snapshot,
                "dependency-confusion-auditor",
                json!({"check_registries": false}),
            )
            .unwrap();
        let id = job["analysis_id"].as_str().unwrap();
        let status = done(&controller, id, &hash);
        assert_eq!(status["status"], "complete", "deps: {status}");
        let page = controller.get(id, &hash, 0, 50, false).unwrap();
        assert!(page["result"]["items"].is_array(), "{page}");
        assert!(page["result"]["frameworks"].is_array(), "{page}");
    }
    #[test]
    fn project_plugin_rejects_wrong_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let _p = plugin(
            dir.path(),
            "import sys,json;r=json.loads(sys.stdin.readline());print(json.dumps(dict(protocol=1,id=r['id'],result={'items':[]})),flush=True)",
        );
        let c = Controller::with_plugin_directory(dir.path().to_owned());
        let snapshot = fixture();
        let hash = snapshot.apk_sha256().to_owned();
        let job = c.start(snapshot, "test", json!({})).unwrap();
        assert_eq!(
            done(&c, job["analysis_id"].as_str().unwrap(), &hash)["status"],
            "failed"
        );
    }
    #[test]
    #[ignore = "requires a locally supplied APK and protocol-v2 plugin manifest"]
    fn supplied_plugin_inventory() {
        let manifest = std::env::var("RDX_PLUGIN_MANIFEST").unwrap();
        let apk = std::env::var("RDX_TEST_APK").unwrap();
        let p = Plugin::load(Path::new(&manifest)).unwrap();
        let snapshot = ProjectSnapshot::open(Path::new(&apk)).unwrap();
        let hash = snapshot.apk_sha256().to_owned();
        let c = Controller::with_plugin_directory(p.directory.clone());
        let job = c.start(snapshot, &p.id, json!({"max_sites":30})).unwrap();
        let id = job["analysis_id"].as_str().unwrap();
        let until = Instant::now() + Duration::from_secs(300);
        let result = loop {
            let result = c.get(id, &hash, 0, 100, false).unwrap();
            if result["status"] != "running" {
                break result;
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(result["status"], "complete", "{result}");
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/plugin-inventory-result.json");
        std::fs::write(&out, serde_json::to_vec_pretty(&result).unwrap()).unwrap();
        eprintln!(
            "PLUGIN_INVENTORY {} groups; {}",
            result["total"],
            out.display()
        );
    }
}
