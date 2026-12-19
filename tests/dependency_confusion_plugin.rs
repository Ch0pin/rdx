//! End-to-end integration tests running the bundled `dependency-confusion-auditor`
//! plugin through RDX's real `Controller` + `mcp::plugin_query` + `framework_assets`
//! pipeline against real ZIP APKs containing Flutter, Cordova, and Capacitor artifacts.
use flate2::{Compression, write::GzEncoder};
use rdx::{plugin_analysis::Controller, project_snapshot::ProjectSnapshot};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

fn build_apk_with_extra_files(extra: &[(&str, &[u8])]) -> (tempfile::TempDir, PathBuf) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("synthetic.apk");
    let mut src = ZipArchive::new(File::open(&base).unwrap()).unwrap();
    let mut dst = ZipWriter::new(File::create(&out_path).unwrap());
    let opts = SimpleFileOptions::default();
    for i in 0..src.len() {
        let mut entry = src.by_index(i).unwrap();
        let name = entry.name().to_owned();
        if entry.is_dir() {
            continue;
        }
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        dst.start_file(name, opts).unwrap();
        dst.write_all(&buf).unwrap();
    }
    for (name, bytes) in extra {
        dst.start_file(*name, opts).unwrap();
        dst.write_all(bytes).unwrap();
    }
    dst.finish().unwrap();
    (dir, out_path)
}

fn run_auditor(apk: &Path) -> Value {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let controller = Controller::with_plugin_directory(root.join("plugins"));
    let snapshot = ProjectSnapshot::open(apk).unwrap();
    let hash = snapshot.apk_sha256().to_owned();
    let job = controller
        .start(
            snapshot,
            "dependency-confusion-auditor",
            json!({"check_registries": false}),
        )
        .unwrap();
    let id = job["analysis_id"].as_str().unwrap().to_owned();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let page = controller.get(&id, &hash, 0, 100, false).unwrap();
        if page["status"] != "running" {
            assert_eq!(page["status"], "complete", "plugin failed: {page}");
            return page["result"].clone();
        }
        assert!(Instant::now() < deadline, "plugin timed out");
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn flutter_apk_end_to_end_extracts_notices_assets_and_libapp_packages() {
    let notices_plain = "\
flutter
connectivity
flutter_secure_storage
flutter_secure_storage_android

BSD 3-Clause License
--------------------------------------------------------------------------------
shared_preferences_android

Copyright 2024 The Flutter Authors
";
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(notices_plain.as_bytes()).unwrap();
    let notices_gz = gz.finish().unwrap();

    let asset_manifest = b"\x00\x01packages/corp_ui_kit/assets/logo.png\x00";
    let libapp =
        b"\x00package:corp_unlicensed_auth/main.dart\x00plugins.flutter.io/shared_preferences\x00";

    let (_dir, apk) = build_apk_with_extra_files(&[
        ("lib/arm64-v8a/libflutter.so", b"\x7fELF"),
        ("lib/arm64-v8a/libapp.so", libapp),
        ("assets/flutter_assets/NOTICES.Z", &notices_gz),
        ("assets/flutter_assets/AssetManifest.bin", asset_manifest),
    ]);

    let result = run_auditor(&apk);
    assert!(
        result["frameworks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "Flutter"),
        "{result}"
    );
    let items = result["items"].as_array().unwrap();
    let names: Vec<&str> = items.iter().filter_map(|i| i["name"].as_str()).collect();
    // Built-in `flutter` filtered out; multi-line NOTICES.Z, AssetManifest.bin, and libapp.so all captured!
    assert!(!names.contains(&"flutter"), "{names:?}");
    for expected in [
        "connectivity",
        "flutter_secure_storage",
        "flutter_secure_storage_android",
        "shared_preferences_android",
        "corp_ui_kit",
        "corp_unlicensed_auth",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
    // `connectivity` flagged offline as discontinued (curated EOL) in amber.
    let conn = items.iter().find(|i| i["name"] == "connectivity").unwrap();
    assert_eq!(conn["human"]["highlight"], "amber");
}

#[test]
fn cordova_and_capacitor_apk_end_to_end_extracts_plugins_and_code_orphans() {
    // Minified cordova_plugins.js without trailing semicolon on metadata + config.xml + capacitor.plugins.json
    let cordova_js = b"cordova.define('cordova/plugin_list',function(r,e,m){m.exports=[{\"pluginId\":\"cordova-plugin-whitelist\"}];m.exports.metadata={\"cordova-plugin-whitelist\":\"1.3.5\",\"acme-cordova-internal\":\"0.1.0\"}})";
    let config_xml = br#"<?xml version="1.0" encoding="utf-8"?><widget><feature name="MissingCordovaNative"><param name="android-package" value="com.acme.DoesNotExistPlugin"/></feature></widget>"#;
    let cap_json = br#"[{"pkg":"@acme/cap-vault","classpath":"com.acme.MissingCapPlugin"}]"#;

    let (_dir, apk) = build_apk_with_extra_files(&[
        ("assets/www/cordova_plugins.js", cordova_js),
        (
            "assets/www/plugins/acme-extra-www/www/index.js",
            b"exports.x=1;",
        ),
        ("res/xml/config.xml", config_xml),
        ("assets/capacitor.plugins.json", cap_json),
    ]);

    let result = run_auditor(&apk);
    let frameworks: Vec<&str> = result["frameworks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(frameworks.contains(&"Cordova"), "{frameworks:?}");
    assert!(frameworks.contains(&"Capacitor"), "{frameworks:?}");

    let items = result["items"].as_array().unwrap();
    let names: Vec<&str> = items.iter().filter_map(|i| i["name"].as_str()).collect();
    for expected in [
        "cordova-plugin-whitelist",
        "acme-cordova-internal",
        "acme-extra-www",
        "MissingCordovaNative",
        "@acme/cap-vault",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
    let wl = items
        .iter()
        .find(|i| i["name"] == "cordova-plugin-whitelist")
        .unwrap();
    assert_eq!(wl["version"], "1.3.5");
    assert_eq!(wl["human"]["highlight"], "amber");

    let missing_cordova = items
        .iter()
        .find(|i| i["name"] == "MissingCordovaNative")
        .unwrap();
    assert!(
        missing_cordova["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "code_orphaned"),
        "{missing_cordova}"
    );
    let cap = items
        .iter()
        .find(|i| i["name"] == "@acme/cap-vault")
        .unwrap();
    assert!(
        cap["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "code_orphaned"),
        "{cap}"
    );
}
