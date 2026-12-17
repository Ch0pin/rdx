//! Lossless, streamed JSON export of plugin results and native query continuations.
use super::*;
use std::{
    io::{BufWriter, Write},
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportScope {
    AllResults,
    CurrentQueryPage,
}
pub struct ExportPlan {
    pub name: String,
    pub(super) metadata: Value,
    result: Value,
    plugin: Option<Arc<Plugin>>,
    all_query_pages: bool,
}
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ExportProgress {
    pub pages: usize,
    pub items: usize,
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct ExportSummary {
    pub pages: usize,
    pub items: usize,
    pub bytes: u64,
}

impl ExportPlan {
    pub fn loads_query_pages(&self) -> bool {
        self.all_query_pages
    }
    pub fn from_source(metadata: Value, result: Value) -> Self {
        Self {
            name: metadata["plugin_id"]
                .as_str()
                .unwrap_or("plugin")
                .to_owned(),
            metadata,
            result,
            plugin: None,
            all_query_pages: false,
        }
    }
}
struct ExportSlot<'a>(&'a AtomicBool);
impl Drop for ExportSlot<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
impl Controller {
    /// Capture the whole completed result, independently of its displayed row page.
    pub fn prepare_export(&self, id: &str, hash: &str, scope: ExportScope) -> Result<ExportPlan> {
        let jobs = self.jobs.lock().unwrap();
        let job = jobs
            .get(id)
            .context("ANALYSIS_NOT_FOUND: rerun the analysis before exporting")?;
        ensure!(job.apk_sha256 == hash, "PROJECT_CHANGED");
        let state = job.state.lock().unwrap();
        ensure!(
            state["status"] == "complete",
            "Finish the analysis before exporting results"
        );
        let result = state
            .get("result")
            .cloned()
            .context("Analysis has no result")?;
        let paged = result["query_page"]["kind"] == "rdx_offset_pages"
            && result["query_page"]["version"] == 1;
        let mut metadata: serde_json::Map<String, Value> = state
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, _)| *k != "result")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if let Some(plugin) = &job.plugin {
            metadata.insert("plugin_name".into(), json!(plugin.name));
            metadata.insert("plugin_protocol".into(), json!(plugin.protocol));
            metadata.insert("capability".into(), json!(plugin.capability));
        } else {
            metadata.insert("plugin_name".into(), json!(job.plugin_id));
        }
        metadata.insert(
            "result_scope".into(),
            json!(if paged {
                if scope == ExportScope::AllResults {
                    "all_query_pages"
                } else {
                    "current_query_page"
                }
            } else {
                "retained_analysis_result"
            }),
        );
        Ok(ExportPlan {
            name: job.plugin_id.clone(),
            metadata: json!(metadata),
            result,
            plugin: job.plugin.clone(),
            all_query_pages: paged && scope == ExportScope::AllResults && job.plugin.is_some(),
        })
    }

    /// Run on a worker thread. Failure/cancellation leaves the destination intact.
    pub fn export_json(
        &self,
        plan: ExportPlan,
        snapshot: Option<&ProjectSnapshot>,
        path: &Path,
        cancel: &Arc<AtomicBool>,
        mut progress: impl FnMut(ExportProgress),
    ) -> Result<ExportSummary> {
        let _slot = if plan.all_query_pages {
            let jobs = self.jobs.lock().unwrap();
            ensure!(
                !jobs
                    .values()
                    .any(|j| j.state.lock().unwrap()["status"] == "running"),
                "PLUGIN_BUSY: wait for the active analysis before exporting all query pages"
            );
            ensure!(
                self.export_active
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok(),
                "PLUGIN_BUSY: another result export is active"
            );
            Some(ExportSlot(&self.export_active))
        } else {
            None
        };
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        let ExportPlan {
            metadata,
            result,
            plugin,
            all_query_pages,
            ..
        } = plan;
        let mut arguments = metadata
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let original_offset = arguments["offset"].as_u64().unwrap_or(0);
        let is_paged = result["query_page"]["kind"] == "rdx_offset_pages"
            && result["query_page"]["version"] == 1;
        let expected_total = result["query_page"]["total"].as_u64();
        let snapshot = if all_query_pages {
            let snapshot =
                snapshot.context("A loaded project is required to export all query pages")?;
            ensure!(
                metadata["apk_sha256"].as_str() == Some(snapshot.apk_sha256()),
                "PROJECT_CHANGED"
            );
            snapshot.verify_current()?;
            Some(snapshot)
        } else {
            snapshot
        };
        if all_query_pages {
            arguments["offset"] = json!(0);
        }
        let query_started_at_zero =
            is_paged.then_some(arguments["offset"].as_u64().unwrap_or(0) == 0);
        let mut current = if all_query_pages && original_offset != 0 {
            drop(result);
            let plugin = plugin.as_ref().context("Missing query plugin")?;
            plugin.validate_arguments(&arguments)?;
            execute_plugin(plugin, snapshot.unwrap(), &arguments, None, cancel, || {})?
        } else {
            result
        };
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        let parent = path
            .parent()
            .filter(|p| p.is_dir())
            .context("Export parent directory is missing")?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)
            .context("Cannot create temporary result export")?;
        let mut output = BufWriter::new(temporary.as_file_mut());
        output.write_all(b"{\n\"format\":\"rdx-plugin-results-v1\",\n\"analysis\":")?;
        serde_json::to_writer_pretty(&mut output, &metadata)?;
        output.write_all(b",\n\"pages\":[\n")?;
        let mut counts = ExportProgress::default();
        let mut query_exhausted = None;
        loop {
            ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
            if is_paged {
                ensure!(
                    current["query_page"]["kind"] == "rdx_offset_pages"
                        && current["query_page"]["version"] == 1,
                    "Plugin query pagination changed during export"
                );
                validate_query_page(&current, &arguments)?;
            }
            if all_query_pages {
                ensure!(
                    current["query_page"]["total"].as_u64() == expected_total,
                    "Query total changed during export"
                );
            }
            if counts.pages > 0 {
                output.write_all(b",\n")?;
            }
            #[derive(serde::Serialize)]
            struct Page<'a> {
                arguments: &'a Value,
                result: &'a Value,
            }
            serde_json::to_writer(
                &mut output,
                &Page {
                    arguments: &arguments,
                    result: &current,
                },
            )?;
            counts.pages += 1;
            counts.items += current["items"].as_array().map_or(1, Vec::len);
            progress(counts.clone());
            let next = if is_paged {
                current["query_page"]["next_offset"].as_u64()
            } else {
                None
            };
            if is_paged {
                query_exhausted = Some(next.is_none());
            }
            if !all_query_pages || next.is_none() {
                break;
            }
            ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
            arguments["offset"] = json!(next.unwrap());
            let plugin = plugin.as_ref().context("Missing query plugin")?;
            plugin.validate_arguments(&arguments)?;
            current = execute_plugin(plugin, snapshot.unwrap(), &arguments, None, cancel, || {})?;
        }
        output.write_all(b"\n],\n\"export_status\":\"complete\",\n\"exported_items\":")?;
        serde_json::to_writer(&mut output, &counts.items)?;
        output.write_all(b",\n\"exported_query_pages\":")?;
        serde_json::to_writer(&mut output, &counts.pages)?;
        output.write_all(b",\n\"query_pages_exhausted\":")?;
        serde_json::to_writer(&mut output, &query_exhausted)?;
        output.write_all(b",\n\"query_started_at_zero\":")?;
        serde_json::to_writer(&mut output, &query_started_at_zero)?;
        output.write_all(b",\n\"coverage_note\":\"Export completion describes file writing and pagination. Inspect every page's original coverage for analysis limits.\"\n}\n")?;
        output.flush()?;
        drop(output);
        temporary.as_file().sync_all()?;
        if all_query_pages {
            snapshot.unwrap().verify_current()?;
        }
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        let bytes = temporary.as_file().metadata()?.len();
        temporary
            .persist(path)
            .map_err(|error| error.error)
            .context("Cannot publish result export")?;
        Ok(ExportSummary {
            pages: counts.pages,
            items: counts.items,
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::Path,
        time::{Duration, Instant},
    };
    fn fixture() -> ProjectSnapshot {
        ProjectSnapshot::open(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello.apk"),
        )
        .unwrap()
    }
    fn controller(root: &Path, script: &str) -> Controller {
        fs::write(root.join("worker.py"), script).unwrap();
        fs::write(root.join("plugin.json"),json!({"protocol":2,"id":"export-test","name":"Export test","executable":"python3","args":["worker.py"],"capability":"project.analyze"}).to_string()).unwrap();
        Controller::with_plugin_directory(root.to_owned())
    }
    fn run(c: &Controller, snapshot: &ProjectSnapshot, args: Value) -> String {
        let job = c.start(snapshot.clone(), "export-test", args).unwrap();
        let id = job["analysis_id"].as_str().unwrap().to_owned();
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let page = c.get(&id, snapshot.apk_sha256(), 0, 1, false).unwrap();
            if page["status"] != "running" {
                assert_eq!(page["status"], "complete", "{page}");
                break;
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(10));
        }
        id
    }
    const PAGED: &str = r#"import json,sys
r=json.loads(sys.stdin.readline());a=r['arguments'];off=a.get('offset',0)
with open('calls.txt','a') as f:f.write(str(off)+'\n')
if a.get('fail') and off==2:
 print(json.dumps(dict(protocol=2,id=r['id'],error='forced page failure')),flush=True);sys.exit(0)
end=min(off+2,10)
result={'items':[{'value':i} for i in range(off,end)],'coverage':{'status':'partial','reason':'fixture scope'},'query_page':{'kind':'rdx_offset_pages','version':1,'offset':off,'total':10,'next_offset':end if end<10 else None}}
print(json.dumps(dict(protocol=2,id=r['id'],result=result)),flush=True)
"#;
    #[test]
    fn cached_export_contains_all_retained_items_and_never_reruns_plugin() {
        let dir = tempfile::tempdir().unwrap();
        let c = controller(
            dir.path(),
            r#"import json,sys
r=json.loads(sys.stdin.readline())
with open('calls.txt','a') as f:f.write('run\n')
print(json.dumps(dict(protocol=2,id=r['id'],result={'items':[{'value':i} for i in range(40)],'coverage':{'status':'partial'}})),flush=True)
"#,
        );
        let snapshot = fixture();
        let id = run(&c, &snapshot, json!({"marker":"kept"}));
        assert_eq!(
            c.get(&id, snapshot.apk_sha256(), 0, 1, false).unwrap()["result"]["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let plan = c
            .prepare_export(&id, snapshot.apk_sha256(), ExportScope::AllResults)
            .unwrap();
        let out = dir.path().join("report.json");
        let summary = c
            .export_json(plan, None, &out, &Arc::new(AtomicBool::new(false)), |_| {})
            .unwrap();
        assert_eq!(summary.items, 40);
        assert_eq!(summary.pages, 1);
        let report: Value = serde_json::from_slice(&fs::read(out).unwrap()).unwrap();
        assert_eq!(report["analysis"]["arguments"]["marker"], "kept");
        assert_eq!(report["analysis"]["apk_sha256"], snapshot.apk_sha256());
        assert_eq!(
            report["pages"][0]["result"]["coverage"]["status"],
            "partial"
        );
        assert_eq!(report["export_status"], "complete");
        assert_eq!(
            fs::read_to_string(dir.path().join("calls.txt"))
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            vec!["run"]
        );
    }
    #[test]
    fn full_query_export_starts_at_zero_preserves_filters_and_keeps_viewed_job() {
        let dir = tempfile::tempdir().unwrap();
        let c = controller(dir.path(), PAGED);
        let snapshot = fixture();
        let id = run(
            &c,
            &snapshot,
            json!({"offset":4,"package_prefix":"same.filter"}),
        );
        let partial = c
            .prepare_export(&id, snapshot.apk_sha256(), ExportScope::CurrentQueryPage)
            .unwrap();
        let path = dir.path().join("page.json");
        assert_eq!(
            c.export_json(
                partial,
                Some(&snapshot),
                &path,
                &Arc::new(AtomicBool::new(false)),
                |_| {}
            )
            .unwrap()
            .items,
            2
        );
        let page: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(page["analysis"]["result_scope"], "current_query_page");
        assert_eq!(page["query_pages_exhausted"], false);
        let all = c
            .prepare_export(&id, snapshot.apk_sha256(), ExportScope::AllResults)
            .unwrap();
        let path = dir.path().join("all.json");
        let summary = c
            .export_json(
                all,
                Some(&snapshot),
                &path,
                &Arc::new(AtomicBool::new(false)),
                |p| {
                    assert!(p.items <= 10);
                    assert_eq!(c.list()["export_running"], true);
                    assert!(
                        c.start(snapshot.clone(), "export-test", json!({}))
                            .unwrap_err()
                            .to_string()
                            .contains("PLUGIN_BUSY")
                    );
                },
            )
            .unwrap();
        assert_eq!((summary.items, summary.pages), (10, 5));
        let report: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let values: Vec<_> = report["pages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|p| {
                assert_eq!(p["arguments"]["package_prefix"], "same.filter");
                assert_eq!(p["result"]["coverage"]["status"], "partial");
                p["result"]["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r["value"].as_u64().unwrap())
            })
            .collect();
        assert_eq!(values, (0..10).collect::<Vec<_>>());
        assert_eq!(report["query_pages_exhausted"], true);
        assert_eq!(report["analysis"]["arguments"]["offset"], 4);
        assert_eq!(report["pages"][0]["arguments"]["offset"], 0);
        assert_eq!(c.list()["analyses"].as_array().unwrap().len(), 1);
        assert_eq!(
            c.get(&id, snapshot.apk_sha256(), 0, 1, false).unwrap()["result"]["items"][0]["value"],
            4
        );
        assert_eq!(c.list()["export_running"], false);
    }
    #[test]
    fn cancelled_and_failed_exports_preserve_destination_and_remove_temporary_files() {
        for fail in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let c = controller(dir.path(), PAGED);
            let snapshot = fixture();
            let id = run(&c, &snapshot, json!({"fail":fail}));
            let plan = c
                .prepare_export(&id, snapshot.apk_sha256(), ExportScope::AllResults)
                .unwrap();
            let out = dir.path().join("preserve.json");
            fs::write(&out, "original contents").unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let before = fs::read_dir(dir.path()).unwrap().count();
            let result = c.export_json(plan, Some(&snapshot), &out, &cancel, |_| {
                if !fail {
                    cancel.store(true, Ordering::Relaxed);
                }
            });
            assert!(result.is_err());
            assert_eq!(fs::read_to_string(out).unwrap(), "original contents");
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), before);
            assert_eq!(c.list()["export_running"], false);
            assert_eq!(
                c.get(&id, snapshot.apk_sha256(), 0, 1, false).unwrap()["cancel_requested"],
                false
            );
        }
    }
    #[test]
    fn legacy_class_result_exports_its_original_context_and_json() {
        let dir = tempfile::tempdir().unwrap();
        let c = Controller::with_plugin_directory(dir.path().to_owned());
        let plan = ExportPlan::from_source(
            json!({"plugin_id":"legacy","class_id":"sample.Class","arguments":{},"source_hash":"source-hash","result_scope":"retained_analysis_result"}),
            json!({"lines":42}),
        );
        let out = dir.path().join("legacy.json");
        c.export_json(plan, None, &out, &Arc::new(AtomicBool::new(false)), |_| {})
            .unwrap();
        let report: Value = serde_json::from_slice(&fs::read(out).unwrap()).unwrap();
        assert_eq!(report["analysis"]["class_id"], "sample.Class");
        assert_eq!(report["pages"][0]["result"], json!({"lines":42}));
        assert!(report["query_pages_exhausted"].is_null());
    }
}
