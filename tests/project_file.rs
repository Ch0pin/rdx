use rdx::{
    engine::{DecompilerEngine, NativeEngine},
    plugin_analysis::{Controller, SavedPluginAnalysis},
    project_file::{
        PROJECT_FORMAT_VERSION, PROJECT_MANIFEST_FILE, ProjectManifest, SaveProjectOptions,
        SavedTab, load_project, load_project_with_apk_override, normalize_project_dir,
        resolve_project_dir, save_project,
    },
    project_snapshot::ProjectSnapshot,
    search::SearchTarget,
};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk")
}

#[test]
fn save_and_reopen_project_with_predecompile_and_embedded_apk() {
    let apk = fixture_apk();
    let snapshot = ProjectSnapshot::open(&apk).unwrap();
    let classes = snapshot.project().classes.clone();
    assert!(!classes.is_empty());

    let tmp = tempfile::tempdir().unwrap();
    let project_dir = normalize_project_dir(&tmp.path().join("nav_demo"));
    assert_eq!(
        project_dir.file_name().and_then(|s| s.to_str()),
        Some("nav_demo.rdxproj")
    );

    let saved_analysis = SavedPluginAnalysis {
        analysis_id: "analysis-0000000000000005".into(),
        plugin_id: "webview-sinks".into(),
        state: json!({
            "analysis_id": "analysis-0000000000000005",
            "plugin_id": "webview-sinks",
            "apk_sha256": snapshot.apk_sha256(),
            "status": "complete",
            "queries_completed": 3,
            "arguments": {},
            "result": {
                "title": "WebView sinks",
                "summary": "1 sink found",
                "items": [{"label": "loadUrl", "class_id": classes[0]}]
            }
        }),
    };

    let mut manifest = ProjectManifest {
        format_version: PROJECT_FORMAT_VERSION,
        rdx_version: env!("CARGO_PKG_VERSION").into(),
        apk_sha256: snapshot.apk_sha256().into(),
        apk_display_name: "navigation.apk".into(),
        apk_path: None,
        embedded_apk: None,
        open_tabs: vec![SavedTab::Class {
            name: classes[0].clone(),
            pinned: true,
            bookmarked: false,
        }],
        active_tab: Some(0),
        plugin_analyses: vec![saved_analysis.clone()],
        active_plugin_analysis: Some(saved_analysis.analysis_id.clone()),
        cached_classes: 0,
        total_classes: classes.len(),
    };

    let cancel = AtomicBool::new(false);
    let mut engine = snapshot.engine().clone();
    let original_code = engine.decompile_with_metadata(&classes[0]).unwrap();
    let summary = save_project(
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

    assert!(summary.copied_apk);
    assert_eq!(summary.pre_decompile_errors, 0);
    assert_eq!(summary.snapshot.payloads, classes.len());
    assert!(project_dir.join("app.apk").is_file());
    assert!(project_dir.join(PROJECT_MANIFEST_FILE).is_file());
    assert_eq!(
        resolve_project_dir(&project_dir).as_deref(),
        Some(project_dir.as_path())
    );
    assert_eq!(
        resolve_project_dir(&project_dir.join(PROJECT_MANIFEST_FILE)).as_deref(),
        Some(project_dir.as_path())
    );

    // Reopen into a completely fresh engine and verify cached classes + metadata + plugin results.
    let loaded = load_project(&project_dir).unwrap();
    assert!(!loaded.version_mismatch);
    assert_eq!(loaded.resolved_apk, project_dir.join("app.apk"));
    assert_eq!(loaded.manifest.open_tabs.len(), 1);
    assert_eq!(loaded.manifest.active_tab, Some(0));

    let reopened_snapshot = ProjectSnapshot::open(&loaded.resolved_apk).unwrap();
    let mut reopened_engine = reopened_snapshot.engine().clone();
    let restored_stats = reopened_engine
        .search_index()
        .load_snapshot(&loaded.dir)
        .unwrap();
    assert_eq!(restored_stats.payloads, classes.len());

    // Verify all classes are already complete in the search index and round-trip identically.
    for class in &classes {
        assert!(reopened_engine.search_index().has_complete_class(class));
    }
    let cached_code = reopened_engine
        .decompile_with_metadata(&classes[0])
        .unwrap();
    assert_eq!(cached_code.source, original_code.source);
    assert_eq!(cached_code.source_hash, original_code.source_hash);
    assert_eq!(cached_code.links.len(), original_code.links.len());
    assert_eq!(
        cached_code.definitions.len(),
        original_code.definitions.len()
    );
    assert_eq!(reopened_engine.search_index().renders(), 0);

    // Verify plugin results restore cleanly into a fresh Controller.
    let controller = Controller::default();
    let restored_ids = controller.restore_completed(
        reopened_snapshot.apk_sha256(),
        loaded.manifest.plugin_analyses,
    );
    assert_eq!(restored_ids, vec![saved_analysis.analysis_id.clone()]);
    let page = controller
        .get(
            &saved_analysis.analysis_id,
            reopened_snapshot.apk_sha256(),
            0,
            20,
            false,
        )
        .unwrap();
    assert_eq!(page["status"], "complete");
    assert_eq!(page["result"]["title"], "WebView sinks");
    assert_eq!(page["total"], 1);
}

#[test]
fn external_apk_missing_override_hash_mismatch_and_version_mismatch() {
    let apk = fixture_apk();
    let tmp = tempfile::tempdir().unwrap();
    let copied_apk = tmp.path().join("external.apk");
    fs::copy(&apk, &copied_apk).unwrap();

    let snapshot = ProjectSnapshot::open(&copied_apk).unwrap();
    let mut engine = snapshot.engine().clone();
    let first_class = snapshot.project().classes[0].clone();
    // Decompiling one class interactively populates search_index automatically.
    let _ = engine.decompile_with_metadata(&first_class).unwrap();
    assert!(
        engine
            .search_index()
            .contains(&SearchTarget::Class(first_class.clone()))
    );

    let project_dir = tmp.path().join("linked.rdxproj");
    let mut manifest = ProjectManifest {
        format_version: PROJECT_FORMAT_VERSION,
        rdx_version: env!("CARGO_PKG_VERSION").into(),
        apk_sha256: snapshot.apk_sha256().into(),
        apk_display_name: "external.apk".into(),
        apk_path: None,
        embedded_apk: None,
        open_tabs: vec![],
        active_tab: None,
        plugin_analyses: vec![],
        active_plugin_analysis: None,
        cached_classes: 0,
        total_classes: snapshot.project().classes.len(),
    };
    let cancel = AtomicBool::new(false);
    let summary = save_project(
        &project_dir,
        &SaveProjectOptions {
            copy_apk: false,
            pre_decompile_all: false,
        },
        &mut manifest,
        &engine.search_index(),
        &copied_apk,
        None,
        &cancel,
        |_, _| {},
    )
    .unwrap();
    assert!(!summary.copied_apk);
    assert!(!project_dir.join("app.apk").exists());
    assert_eq!(summary.snapshot.payloads, 1);

    // Move the external APK -> load_project reports APK_MISSING.
    let moved_apk = tmp.path().join("relocated.apk");
    fs::rename(&copied_apk, &moved_apk).unwrap();
    let missing_err = format!("{:#}", load_project(&project_dir).unwrap_err());
    assert!(missing_err.contains("APK_MISSING:"));

    // Providing the relocated path via apk_override succeeds.
    let loaded = load_project_with_apk_override(&project_dir, Some(&moved_apk)).unwrap();
    assert_eq!(loaded.resolved_apk, moved_apk);
    assert!(!loaded.version_mismatch);

    // Tampered APK fails SHA-256 verification.
    let wrong_apk = tmp.path().join("tampered.apk");
    fs::write(&wrong_apk, b"not the original apk").unwrap();
    let mismatch_err = format!(
        "{:#}",
        load_project_with_apk_override(&project_dir, Some(&wrong_apk)).unwrap_err()
    );
    assert!(mismatch_err.contains("SHA-256 mismatch"));

    // Older rdx_version sets version_mismatch = true.
    let manifest_path = project_dir.join(PROJECT_MANIFEST_FILE);
    let mut parsed: ProjectManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    parsed.rdx_version = "0.9.0".into();
    fs::write(&manifest_path, serde_json::to_vec_pretty(&parsed).unwrap()).unwrap();
    let older = load_project_with_apk_override(&project_dir, Some(&moved_apk)).unwrap();
    assert!(older.version_mismatch);

    // Clearing caches drops restored cached classes.
    let mut fresh = NativeEngine::start().unwrap();
    fresh.open(&moved_apk).unwrap();
    fresh.search_index().load_snapshot(&project_dir).unwrap();
    assert!(fresh.search_index().has_complete_class(&first_class));
    fresh.clear_source_caches();
    assert!(!fresh.search_index().has_complete_class(&first_class));
}
