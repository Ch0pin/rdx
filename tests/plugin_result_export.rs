//! Real native metadata worker + streamed result export, with a tiny synthetic DEX.
use rdx::{
    plugin::{ExecutableBase, Plugin},
    plugin_analysis::{Controller, ExportScope},
    project_snapshot::ProjectSnapshot,
};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
#[test]
fn native_annotation_and_retrofit_exports_match_direct_metadata_queries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let snapshot =
        ProjectSnapshot::open(&root.join("tests/fixtures/metadata-plugins/classes.dex")).unwrap();
    let temp = tempfile::tempdir().unwrap();
    for (plugin_id, arguments) in [
        (
            "annotation-search",
            json!({"annotation_type":"retrofit2.http.GET","element":"method","page_size":2,"offset":4}),
        ),
        ("retrofit-services", json!({"page_size":2,"offset":4})),
    ] {
        let empty = temp.path().join(plugin_id);
        std::fs::create_dir(&empty).unwrap();
        let c = Controller::with_plugin_directory(empty);
        let mut plugin =
            Plugin::load(&root.join(format!("plugins/{plugin_id}/plugin.json"))).unwrap();
        plugin.executable = env!("CARGO_BIN_EXE_rdx-metadata-plugin").into();
        plugin.executable_base = ExecutableBase::Environment;
        c.register(plugin).unwrap();
        let job = c.start(snapshot.clone(), plugin_id, arguments).unwrap();
        let id = job["analysis_id"].as_str().unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let state = c.get(id, snapshot.apk_sha256(), 0, 1, false).unwrap();
            if state["status"] != "running" {
                assert_eq!(state["status"], "complete", "{state}");
                break;
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(10));
        }
        let plan = c
            .prepare_export(id, snapshot.apk_sha256(), ExportScope::AllResults)
            .unwrap();
        let path = temp.path().join(format!("{plugin_id}.json"));
        let summary = c
            .export_json(
                plan,
                Some(&snapshot),
                &path,
                &Arc::new(AtomicBool::new(false)),
                |_| {},
            )
            .unwrap();
        assert_eq!((summary.items, summary.pages), (11, 6));
        let exported: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let actual: Vec<_> = exported["pages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|p| {
                p["result"]["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["evidence"].clone())
            })
            .collect();
        let cancel = AtomicBool::new(false);
        let expected = if plugin_id == "annotation-search" {
            snapshot
                .engine()
                .annotation_usages(
                    snapshot.project(),
                    &json!({"annotation_type":"retrofit2.http.GET","element":"method","limit":100}),
                    &cancel,
                )
                .unwrap()
        } else {
            snapshot
                .engine()
                .network_stacks(
                    snapshot.project(),
                    &json!({"projection":"services","limit":100}),
                    &cancel,
                )
                .unwrap()
        };
        assert_eq!(json!(actual), expected["items"]);
        assert_eq!(exported["analysis"]["apk_sha256"], snapshot.apk_sha256());
        assert_eq!(exported["query_started_at_zero"], true);
        assert_eq!(exported["query_pages_exhausted"], true);
        assert_eq!(c.list()["analyses"].as_array().unwrap().len(), 1);
    }
}
