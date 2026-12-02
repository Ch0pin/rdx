use super::*;
use crate::native_dex::{DexClass, DexCode, DexField, DexMethod, DexSymbols, DexValue};
use std::collections::BTreeMap;

fn class(descriptor: &str, superclass: &str, interfaces: &[&str], flags: u32) -> DexClass {
    DexClass {
        symbols: Arc::new(DexSymbols::default()),
        descriptor: descriptor.into(),
        superclass: Some(superclass.into()),
        interfaces: interfaces.iter().copied().map(Into::into).collect(),
        access_flags: flags,
        annotations_offset: 0,
        static_values_offset: 0,
        static_values: vec![],
        fields: vec![],
        methods: vec![],
    }
}

fn method(
    owner: &DexClass,
    name: &str,
    parameters: &[&str],
    return_type: &str,
    access_flags: u32,
    code: Option<DexCode>,
) -> DexMethod {
    DexMethod {
        declaring_type: owner.descriptor.clone(),
        name: name.into(),
        return_type: return_type.into(),
        parameters: parameters.iter().copied().map(Into::into).collect(),
        thrown_types: vec![],
        access_flags,
        code,
    }
}

fn body(registers: u16, ins: u16, instructions: &[u16]) -> DexCode {
    DexCode {
        registers,
        ins,
        outs: 0,
        tries: 0,
        try_regions: vec![],
        instructions: instructions.to_vec(),
        offset: 0,
    }
}

fn project(classes: BTreeMap<String, DexClass>) -> (NativeEngine, Project) {
    let names = classes.keys().cloned().collect();
    (
        NativeEngine::from_test_classes(classes),
        Project {
            classes: names,
            resources: vec![],
        },
    )
}

#[test]
fn implementations_filter_pages_exact_own_declarations() {
    let object = "Ljava/lang/Object;";
    let interface = "Ldemo/Contract;";
    let root = class(interface, object, &[], 0x601);
    let mut bridged = class("Ldemo/Bridge;", object, &[interface], 1);
    bridged.methods = vec![
        method(&bridged, "render", &[], "Ljava/lang/String;", 1, None),
        method(
            &bridged,
            "render",
            &[],
            object,
            0x1041,
            Some(body(2, 1, &[0x0012, 0x0011])),
        ),
    ];
    let mut covariant = class("Ldemo/Covariant;", object, &[interface], 1);
    covariant.methods = vec![method(
        &covariant,
        "render",
        &[],
        "Ljava/lang/String;",
        1,
        None,
    )];
    let inherited = class("Ldemo/Inherited;", "Ldemo/Bridge;", &[], 1);
    let mut own_static = class("Ldemo/Static;", object, &[interface], 1);
    own_static.methods = vec![method(&own_static, "render", &[], object, 0x10a, None)];
    let (mut engine, project) = project(BTreeMap::from([
        ("demo.Contract".into(), root),
        ("demo.Bridge".into(), bridged),
        ("demo.Covariant".into(), covariant),
        ("demo.Inherited".into(), inherited),
        ("demo.Static".into(), own_static),
    ]));
    let cancel = AtomicBool::new(false);
    let name = "find_implementations";
    let mut args = json!({"instance_id":"i","project_id":"p","class_name":"Ldemo/Contract;"});
    let unfiltered = dispatch(&mut engine, &project, name, &args, &cancel).unwrap();
    assert_eq!(
        unfiltered["items"],
        json!([
            {"class_id":"demo.Bridge"},{"class_id":"demo.Covariant"},
            {"class_id":"demo.Inherited"},{"class_id":"demo.Static"}
        ])
    );
    assert!(unfiltered["coverage"].get("declares_method").is_none());
    args["declares_method"] = json!("render()Ljava/lang/Object;");
    args["limit"] = json!(1);
    validate(name, &args).unwrap();
    let first = dispatch(&mut engine, &project, name, &args, &cancel).unwrap();
    assert_eq!(first["total"], 2);
    assert_eq!(first["next_offset"], 1);
    assert_eq!(first["coverage"]["declares_method"]["candidate_classes"], 4);
    assert_eq!(
        first["coverage"]["declares_method"]["complete_for_known_candidates"],
        true
    );
    assert_eq!(
        first["items"][0],
        json!({"class_id":"demo.Bridge","matched_method":{
        "method_id":"demo.Bridge.render()Ljava/lang/Object;","access_flags":0x1041,"body_available":true}})
    );
    args["offset"] = first["next_offset"].clone();
    let second = dispatch(&mut engine, &project, name, &args, &cancel).unwrap();
    assert!(second["next_offset"].is_null());
    assert_eq!(
        second["items"][0],
        json!({"class_id":"demo.Static","matched_method":{
        "method_id":"demo.Static.render()Ljava/lang/Object;","access_flags":0x10a,"body_available":false}})
    );
    for bad in ["render", "render()", "render(V)V", "demo.Bridge.render()V"] {
        args["declares_method"] = json!(bad);
        assert!(validate(name, &args).is_err(), "{bad}");
    }
}

#[test]
fn class_source_uses_owned_overload_and_unicode_document_offsets() {
    let object = "Ljava/lang/Object;";
    let mut owner = class("Ldemo/Écran;", object, &[], 1);
    owner.symbols = Arc::new(DexSymbols {
        strings: vec!["é😀".into()],
        ..DexSymbols::default()
    });
    owner.fields = vec![DexField {
        declaring_type: owner.descriptor.clone(),
        name: "TEXT".into(),
        field_type: "Ljava/lang/String;".into(),
        access_flags: 0x19,
        is_static: true,
    }];
    owner.static_values = vec![DexValue::String(0)];
    owner.methods = vec![
        method(
            &owner,
            "étape",
            &[],
            "I",
            9,
            Some(body(1, 0, &[0x7012, 0x000f])),
        ),
        method(&owner, "étape", &["I"], "I", 9, Some(body(1, 1, &[0x000f]))),
    ];
    let child = class("Ldemo/Child;", "Ldemo/Écran;", &[], 1);
    let (mut engine, project) = project(BTreeMap::from([
        ("demo.Écran".into(), owner),
        ("demo.Child".into(), child),
    ]));
    let cancel = AtomicBool::new(false);
    let tool = "get_class_source";
    let mut args = json!({"instance_id":"i","project_id":"p","class_id":"demo.Écran"});
    let complete = dispatch(&mut engine, &project, tool, &args, &cancel).unwrap();
    assert_eq!(complete["full_text_in_response"], true);
    assert!(complete.get("anchor").is_none());
    assert!(complete.get("class_context").is_none());
    let text = complete["text"].as_str().unwrap();
    assert!(text.contains("é😀"), "{text}");

    args["method_name"] = json!("étape");
    let ambiguity = dispatch(&mut engine, &project, tool, &args, &cancel)
        .unwrap_err()
        .to_string();
    assert!(ambiguity.contains("AMBIGUOUS_MEMBER"), "{ambiguity}");
    assert!(
        ambiguity.contains("étape()I") && ambiguity.contains("étape(I)I"),
        "{ambiguity}"
    );
    args["descriptor"] = json!("(I)I");
    args["limit"] = json!(18);
    validate(tool, &args).unwrap();
    let first = dispatch(&mut engine, &project, tool, &args, &cancel).unwrap();
    assert_eq!(first["anchor"]["method_id"], "demo.Écran.étape(I)I");
    assert_eq!(first["anchor"]["method_name"], "étape");
    assert_eq!(first["anchor"]["declaration_in_page"], true);
    let start = first["anchor"]["declaration_offset"]["start"]
        .as_u64()
        .unwrap() as usize;
    let end = first["anchor"]["declaration_offset"]["end"]
        .as_u64()
        .unwrap() as usize;
    assert_eq!(
        text.chars()
            .skip(start)
            .take(end - start)
            .collect::<String>(),
        "_rdx_c3a974617065"
    );
    assert_eq!(first["source_hash"], complete["source_hash"]);
    assert_eq!(first["coverage"], complete["coverage"]);
    assert!(
        first["class_context"]["text"]
            .as_str()
            .unwrap()
            .contains("class _rdx_c3896372616e")
    );
    assert!(first["offset"].as_u64().unwrap() > 0);

    args["limit"] = json!(1);
    let tiny = dispatch(&mut engine, &project, tool, &args, &cancel).unwrap();
    assert_eq!(tiny["text"], "_");
    assert_eq!(tiny["anchor"]["declaration_in_page"], false);

    args["limit"] = json!(18);
    args["offset"] = first["next_offset"].clone();
    args["source_hash"] = first["source_hash"].clone();
    let continued = dispatch(&mut engine, &project, tool, &args, &cancel).unwrap();
    assert_eq!(continued["offset"], first["next_offset"]);
    assert_eq!(continued["anchor"]["declaration_in_page"], false);
    args.as_object_mut().unwrap().remove("method_name");
    assert!(
        validate(tool, &args)
            .unwrap_err()
            .to_string()
            .contains("descriptor requires method_name")
    );
    args.as_object_mut().unwrap().remove("descriptor");
    let plain = dispatch(&mut engine, &project, tool, &args, &cancel).unwrap();
    assert_eq!(continued["text"], plain["text"]);
    args["class_id"] = json!("demo.Child");
    args["method_name"] = json!("étape");
    let inherited = dispatch(&mut engine, &project, tool, &args, &cancel)
        .unwrap_err()
        .to_string();
    assert!(
        inherited.contains("SYMBOL_NOT_FOUND") && inherited.contains("declared by demo.Child"),
        "{inherited}"
    );
}

#[test]
fn source_export_creates_parents_only_after_validation_and_keeps_new_directory() {
    let mut engine = NativeEngine::default();
    let project = engine
        .open(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk"))
        .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let parents = temp.path().join("missing").join("nested");
    let out = parents.join("source.txt");
    let cancel = AtomicBool::new(false);
    let tool = "export_source";
    let mut args =
        json!({"instance_id":"i","project_id":"p","class_id":"sample.Target","out_path":out});
    let error = dispatch(&mut engine, &project, tool, &args, &cancel)
        .unwrap_err()
        .to_string();
    assert!(error.contains(parents.to_str().unwrap()), "{error}");
    assert!(!parents.exists());
    args["create_parents"] = json!(true);
    validate(tool, &args).unwrap();
    args["class_id"] = json!("missing.Class");
    assert!(dispatch(&mut engine, &project, tool, &args, &cancel).is_err());
    assert!(!parents.exists());
    args["class_id"] = json!("sample.Target");
    cancel.store(true, Ordering::Relaxed);
    assert_eq!(
        dispatch(&mut engine, &project, tool, &args, &cancel)
            .unwrap_err()
            .to_string(),
        "CANCELLED"
    );
    assert!(!parents.exists());
    cancel.store(false, Ordering::Relaxed);
    args["out_path"] = json!(parents.join(".."));
    assert!(dispatch(&mut engine, &project, tool, &args, &cancel).is_err());
    assert!(!parents.exists());
    args["out_path"] = json!(out);
    let good = dispatch(&mut engine, &project, tool, &args, &cancel).unwrap();
    let source = out.join("source.txt");
    let coverage = out.join("coverage.json");
    assert_eq!(good["source_path"], json!(source));
    assert_eq!(good["coverage_path"], json!(coverage));
    assert_eq!(good["sha256"], digest(&source).unwrap());
    assert_eq!(good["coverage_sha256"], digest(&coverage).unwrap());
    assert!(
        dispatch(&mut engine, &project, tool, &args, &cancel)
            .unwrap_err()
            .to_string()
            .contains("must be new")
    );
    assert_eq!(good["sha256"], digest(&source).unwrap());

    let blocker = temp.path().join("file");
    fs::write(&blocker, b"keep me").unwrap();
    for path in [blocker.clone(), blocker.join("missing").join("output")] {
        args["out_path"] = json!(path);
        let error = dispatch(&mut engine, &project, tool, &args, &cancel)
            .unwrap_err()
            .to_string();
        assert!(error.contains(blocker.to_str().unwrap()), "{error}");
        assert_eq!(fs::read(&blocker).unwrap(), b"keep me");
    }
}

#[test]
fn class_source_anchors_mixed_dex_fallback_using_coverage() {
    let mut owner = class("Ldemo/Mixed;", "Ljava/lang/Object;", &[], 1);
    owner.methods = vec![
        method(
            &owner,
            "works",
            &[],
            "I",
            9,
            Some(body(1, 0, &[0x7012, 0x000f])),
        ),
        method(
            &owner,
            "fallBack",
            &["Ljava/lang/Object;"],
            "V",
            9,
            Some(body(1, 1, &[0x001d, 0x000e])),
        ),
    ];
    let (mut engine, project) = project(BTreeMap::from([("demo.Mixed".into(), owner)]));
    let cancel = AtomicBool::new(false);
    let result = dispatch(
        &mut engine,
        &project,
        "get_class_source",
        &json!({"class_id":"demo.Mixed","method_name":"fallBack","limit":128}),
        &cancel,
    )
    .unwrap();
    let anchor = &result["anchor"];
    assert_eq!(anchor["status"], "dex-fallback", "{result}");
    assert_eq!(result["coverage"]["counts"]["decompiled"], 1);
    assert_eq!(anchor["declaration_in_page"], true);
    let start = anchor["declaration_offset"]["start"].as_u64().unwrap()
        - result["offset"].as_u64().unwrap();
    let length = anchor["declaration_offset"]["end"].as_u64().unwrap()
        - anchor["declaration_offset"]["start"].as_u64().unwrap();
    assert_eq!(
        result["text"]
            .as_str()
            .unwrap()
            .chars()
            .skip(start as usize)
            .take(length as usize)
            .collect::<String>(),
        "demo.Mixed.fallBack(Ljava/lang/Object;)V"
    );
}

#[test]
fn empty_package_export_hints_use_loaded_dex_and_manifest_component_packages() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("scope.apk");
    let mut archive = zip::ZipWriter::new(File::create(&path).unwrap());
    let options = zip::write::SimpleFileOptions::default();
    archive.start_file("classes.dex", options).unwrap();
    archive
        .write_all(include_bytes!("../tests/fixtures/navigation.dex"))
        .unwrap();
    archive.start_file("AndroidManifest.xml", options).unwrap();
    archive.write_all(br#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="branding.distribution">
        <application>
            <activity android:name="sample.Target"/>
            <activity-alias android:name=".Entry" android:targetActivity="sample.Target"/>
            <service android:name="unshipped.api.Service"/>
            <receiver/>
            <receiver android:name=" @string/unresolved.Name"/>
            <provider android:name=" ?attr/unresolved.Target"/>
        </application>
    </manifest>"#).unwrap();
    archive.finish().unwrap();

    let server = Server::start_in(path, temp.path().to_owned(), random_id().unwrap()).unwrap();
    let registration: Registration =
        serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    while server.status().state != "Running" {
        let status = server.status();
        assert_ne!(status.state, "Failed", "{}", status.last_error);
        assert!(
            Instant::now() < deadline,
            "package export test service timed out"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let out = temp.path().join("no-output");
    let args = json!({"instance_id":server.instance_id,"project_id":server.status().project_id,
        "out_path":out,"package_prefix":"branding.distribution"});
    let error = remote(&registration, "export_package_source", &args).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("No classes match package_prefix")
    );
    let hints = &error.downcast_ref::<exports::NoClasses>().unwrap().details;
    assert_eq!(hints["matching_classes"], 0);
    assert_eq!(hints["package_prefix"], "branding.distribution");
    assert_eq!(hints["manifest_application_id"], "branding.distribution");
    assert_eq!(hints["manifest_component_package_count"], 3);
    assert_eq!(
        hints["loaded_package_candidates"][0]["package_prefix"],
        "sample"
    );
    let matched = hints["loaded_package_candidates"][0]["matching_classes"]
        .as_u64()
        .unwrap();
    assert!(matched > 0);
    assert_eq!(
        hints["manifest_component_package_candidates"][0],
        json!({
        "package_prefix":"sample","component_class_references":2,"matching_classes":matched})
    );
    assert!(
        hints["manifest_component_package_candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["package_prefix"] == "branding.distribution"
                && row["component_class_references"] == 1
                && row["matching_classes"] == 0)
    );
    assert!(!out.exists());
}

#[test]
fn core_discovery_source_identity_preserves_root_and_declaring_runtime_names() {
    let runtime_name = "Écho$Nested";
    let descriptor = "LÉcho$Nested;";
    let mut root = class(descriptor, "Ljava/lang/Object;", &[], 1);
    root.methods = vec![method(
        &root,
        "answer",
        &[],
        "I",
        9,
        Some(body(1, 0, &[0x7012, 0x000f])),
    )];
    let child = class("Lsample/Child;", descriptor, &[], 1);
    let (mut engine, project) = project(BTreeMap::from([
        (runtime_name.into(), root),
        ("sample.Child".into(), child),
    ]));
    let cancel = AtomicBool::new(false);
    let expected = json!({"descriptor":descriptor,"runtime_binary_name":runtime_name});

    let native = engine
        .decompile_class_source_report(runtime_name, &cancel)
        .unwrap()
        .0;
    let source = dispatch(
        &mut engine,
        &project,
        "get_class_source",
        &json!({"class_id":descriptor}),
        &cancel,
    )
    .unwrap();
    assert_eq!(source["class_identity"], expected);
    assert_eq!(source["text"], native.source);
    assert_eq!(source["source_hash"], native.source_hash);
    assert!(native.source.contains("_rdx_") && !native.source.contains("defpackage"));
    let disassembly = dispatch(
        &mut engine,
        &project,
        "get_class_disassembly",
        &json!({"class_id":runtime_name,"limit":3}),
        &cancel,
    )
    .unwrap();
    let raw = crate::native_engine::disassembly::render(
        runtime_name,
        engine.dex_class(runtime_name).unwrap(),
    );
    assert_eq!(disassembly["class_identity"], expected);
    assert_eq!(disassembly["source_hash"], raw.source_hash);
    assert_eq!(disassembly["next_offset"], 3);

    let selection = json!({"class_name":"sample.Child","method_name":"answer"});
    let inherited = dispatch(
        &mut engine,
        &project,
        "get_method_source",
        &selection,
        &cancel,
    )
    .unwrap();
    assert_eq!(inherited["requested_class_id"], "sample.Child");
    assert_eq!(inherited["declaring_class_id"], runtime_name);
    assert_eq!(inherited["inherited"], true);
    assert_eq!(inherited["class_identity"], expected);
    let tmp = tempfile::tempdir().unwrap();
    let mut args = selection;
    args["out_path"] = json!(tmp.path().join("method"));
    let exported = dispatch(&mut engine, &project, "export_source", &args, &cancel).unwrap();
    let mut expected = expected;
    expected["method_id"] = json!("Écho$Nested.answer()I");
    assert_eq!(exported["identity"], expected);
    let sidecar: Value =
        serde_json::from_slice(&fs::read(tmp.path().join("method/coverage.json")).unwrap())
            .unwrap();
    assert_eq!(sidecar["identity"], expected);
    let exported_text = fs::read_to_string(tmp.path().join("method/source.txt")).unwrap();
    assert_eq!(inherited["text"], exported_text);
    assert_eq!(
        inherited["source_hash"],
        crate::engine::source_identity(&exported_text)
    );
}

fn core_asset_fixture(
    assets: Vec<(String, Vec<u8>)>,
) -> (tempfile::TempDir, NativeEngine, Project) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("assets.apk");
    let mut archive = zip::ZipWriter::new(File::create(&path).unwrap());
    let options = zip::write::SimpleFileOptions::default();
    archive.start_file("classes.dex", options).unwrap();
    archive
        .write_all(include_bytes!("../tests/fixtures/hello.dex"))
        .unwrap();
    for (name, bytes) in assets {
        archive.start_file(name, options).unwrap();
        archive.write_all(&bytes).unwrap();
    }
    archive.finish().unwrap();
    let mut engine = NativeEngine::default();
    let project = engine.open(&path).unwrap();
    (tmp, engine, project)
}

#[test]
fn core_discovery_asset_batch_groups_overlaps_and_keeps_shared_coverage() {
    let (_tmp, mut engine, project) = core_asset_fixture(vec![
        (
            "assets/a.json".into(),
            "CAFÉ\ntoken\ntoken".as_bytes().into(),
        ),
        ("assets/b.json".into(), "café".as_bytes().into()),
        ("assets/c-token.json".into(), b"path only".into()),
        ("assets/z-token.bin".into(), b"\x00binary".into()),
    ]);
    let tool = "search_resources";
    let cancel = AtomicBool::new(false);
    let mut args = json!({"instance_id":"i","project_id":"p","scope":"assets","queries":["café","token","absent","token"],"limit":2,"case_sensitive":false,"include_skipped_details":true});
    validate(tool, &args).unwrap();
    let mut paths = Vec::new();
    let mut grouped = vec![Vec::new(); 4];
    let first = dispatch(&mut engine, &project, tool, &args, &cancel).unwrap();
    let mut page = first.clone();
    for offset in [0, 2, 4] {
        assert_eq!(page["offset"], offset);
        assert_eq!(page["total"], 6);
        assert_eq!(page["offset_unit"], "matching asset-query pairs");
        assert_eq!(page["complete"], false);
        assert_eq!(page["coverage"]["text_files_scanned"], 3);
        assert_eq!(page["coverage"]["files_skipped"], 1);
        assert_eq!(
            page["coverage"]["diagnostics_id"],
            first["coverage"]["diagnostics_id"]
        );
        assert_eq!(page["source_hash"], first["source_hash"]);
        assert!(page.get("items").is_none());
        let mut current = Vec::new();
        for (index, group) in page["groups"].as_array().unwrap().iter().enumerate() {
            assert_eq!(group["query_index"], index);
            assert_eq!(group["total"], [2, 2, 0, 2][index]);
            for item in group["items"].as_array().unwrap() {
                assert!(item.get("query_index").is_none());
                let path = item["resource_path"].as_str().unwrap().to_owned();
                current.push((path, index));
                grouped[index].push(item.clone());
            }
        }
        current.sort();
        paths.extend(current);
        if !page["next_offset"].is_null() {
            args["offset"] = page["next_offset"].clone();
            page = dispatch(&mut engine, &project, tool, &args, &cancel).unwrap();
        }
    }
    assert!(page["next_offset"].is_null());
    assert_eq!(
        paths
            .iter()
            .map(|(path, index)| (path.as_str(), *index))
            .collect::<Vec<_>>(),
        [
            ("assets/a.json", 0),
            ("assets/a.json", 1),
            ("assets/a.json", 3),
            ("assets/b.json", 0),
            ("assets/c-token.json", 1),
            ("assets/c-token.json", 3),
        ]
    );
    assert_eq!(grouped[1], grouped[3]);
    let scalar_args = json!({"instance_id":"i","project_id":"p","scope":"assets","keyword":"token","case_sensitive":false,"include_skipped_details":true});
    validate(tool, &scalar_args).unwrap();
    let scalar = dispatch(&mut engine, &project, tool, &scalar_args, &cancel).unwrap();
    assert_eq!(scalar["items"], json!(grouped[1]));
    assert_eq!(
        scalar["coverage"]["diagnostics_id"],
        first["coverage"]["diagnostics_id"]
    );
    assert!(scalar.get("groups").is_none());
    assert!(
        scalar["coverage"]
            .get("skipped_details_byte_budget")
            .is_none()
    );
    assert_eq!(scalar["items"][0]["matching_lines"], 2);
    assert_eq!(scalar["items"][1]["matched_path"], true);
    let zero = dispatch(
        &mut engine,
        &project,
        tool,
        &json!({"scope":"assets","queries":["absent"]}),
        &cancel,
    )
    .unwrap();
    assert_eq!(zero["total"], 0);
    assert_eq!(zero["groups"][0]["items"], json!([]));
    assert!(zero["next_offset"].is_null());
    args["offset"] = json!(7);
    assert!(
        dispatch(&mut engine, &project, tool, &args, &cancel)
            .unwrap_err()
            .to_string()
            .contains("Invalid offset")
    );
    assert_eq!(
        dispatch(&mut engine, &project, tool, &args, &AtomicBool::new(true))
            .unwrap_err()
            .to_string(),
        "CANCELLED"
    );
}

#[test]
fn core_discovery_asset_batch_limits_match_bytes_and_diagnostics_without_losing_offsets() {
    let text = format!("x{}\n", "😀".repeat(511)).repeat(8);
    let mut assets: Vec<_> = (0..5)
        .map(|i| (format!("assets/{i}.txt"), text.as_bytes().to_vec()))
        .collect();
    assets.extend((0..40).map(|i| {
        (
            format!("assets/z{i:02}{}", "n".repeat(3800)),
            b"\0".to_vec(),
        )
    }));
    assets.push(("assets/too-big".into(), vec![b'x'; 8 * 1024 * 1024 + 1]));
    let (_tmp, mut engine, project) = core_asset_fixture(assets);
    let cancel = AtomicBool::new(false);
    let mut args =
        json!({"scope":"assets","queries":vec!["x";16],"limit":500,"include_skipped_details":true});
    let first = dispatch(&mut engine, &project, "search_resources", &args, &cancel).unwrap();
    let offset = first["next_offset"].as_u64().unwrap() as usize;
    assert!((1..80).contains(&offset));
    assert_eq!(first["total"], 80);
    assert_eq!(first["coverage"]["files_skipped"], 41);
    assert_eq!(first["coverage"]["text_files_scanned"], 5);
    assert_eq!(first["coverage"]["diagnostics_truncated"], true);
    let diagnostics = &first["coverage"]["skipped_files"];
    assert!(
        diagnostics
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["resource_path"] == "assets/too-big"
                && entry["reason"].as_str().unwrap().contains("resource limit"))
    );
    assert!(serde_json::to_vec(diagnostics).unwrap().len() <= 128 * 1024);
    args["offset"] = json!(offset);
    let next = dispatch(&mut engine, &project, "search_resources", &args, &cancel).unwrap();
    assert_eq!(next["source_hash"], first["source_hash"]);
    assert!(next["next_offset"].is_null());
    let count = |page: &Value| {
        page["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|group| group["items"].as_array().unwrap().len())
            .sum::<usize>()
    };
    assert_eq!(count(&first), offset);
    assert_eq!(count(&next), 80 - offset);
    for (index, group) in first["groups"].as_array().unwrap().iter().enumerate() {
        let suffix = &next["groups"][index]["items"];
        let paths: Vec<_> = group["items"]
            .as_array()
            .unwrap()
            .iter()
            .chain(suffix.as_array().unwrap())
            .map(|item| item["resource_path"].as_str().unwrap())
            .collect();
        assert_eq!(
            paths,
            [
                "assets/0.txt",
                "assets/1.txt",
                "assets/2.txt",
                "assets/3.txt",
                "assets/4.txt"
            ]
        );
        assert_eq!(group["total"], 5);
    }
}

#[test]
fn core_discovery_asset_batch_validates_selector_scope_and_utf8_budgets() {
    let base = json!({"instance_id":"i","project_id":"p","scope":"assets"});
    for (queries, error) in [
        (json!([]), "1..=16"),
        (json!(vec!["x"; 17]), "1..=16"),
        (json!("one"), "array"),
        (json!([42]), "must contain strings"),
        (json!([""]), "UTF-8 bytes"),
        (json!(["😀".repeat(1025)]), "UTF-8 bytes"),
        (json!(vec!["😀".repeat(1024); 5]), "aggregate limit"),
    ] {
        let mut args = base.clone();
        args["queries"] = queries;
        let actual = validate("search_resources", &args).unwrap_err().to_string();
        assert!(actual.contains(error), "{actual}");
    }
    let mut args = base;
    args["queries"] = json!(["asset"]);
    validate("search_resources", &args).unwrap();
    args["query"] = json!("scalar");
    assert!(
        validate("search_resources", &args)
            .unwrap_err()
            .to_string()
            .contains("either query or queries")
    );
    args.as_object_mut().unwrap().remove("query");
    args["scope"] = json!("resource_table");
    assert!(
        validate("search_resources", &args)
            .unwrap_err()
            .to_string()
            .contains("scope=assets")
    );
}

#[test]
fn core_discovery_class_literal_hints_keep_search_shape_and_filters() {
    let (_tmp, mut engine, project) = core_asset_fixture(vec![]);
    let cancel = AtomicBool::new(false);
    let args = json!({"mode":"identifiers","query":"sample.Hello.class"});
    let mut original = engine.search_identifiers(&args, &cancel).unwrap();
    let mut guided = dispatch(&mut engine, &project, "search_code", &args, &cancel).unwrap();
    let hint = guided
        .as_object_mut()
        .unwrap()
        .remove("class_literal_search_hint")
        .unwrap();
    assert_eq!(hint["tool"], "find_type_references");
    assert_eq!(hint["arguments"]["class_name"], "sample.Hello");
    assert_eq!(hint["opcode_value"], 28);
    for key in ["elapsed_ms", "index_cached", "index_wait_build_ms"] {
        original.as_object_mut().unwrap().remove(key);
        guided.as_object_mut().unwrap().remove(key);
    }
    assert_eq!(guided, original);

    let mut scoped = json!({});
    feedback::class_literal_hint(
        &mut scoped,
        &json!({"query":"sample.Hello.class","package_prefix":"sample"}),
    );
    assert_eq!(
        scoped["class_literal_search_hint"]["arguments"]["package_prefix"],
        "sample"
    );
    feedback::class_literal_hint(
        &mut scoped,
        &json!({"query":"sample.Hello.class","package_prefix":["sample", "other"]}),
    );
    assert!(scoped["class_literal_search_hint"]["scope_note"].is_string());
    assert!(
        scoped["class_literal_search_hint"]["arguments"]
            .get("package_prefix")
            .is_none()
    );

    let cases = [
        (json!({"query":"sample.Hello.class"}), Some("sample.Hello")),
        (
            json!({"query":"0089: const-class v11, Lsample/Hello;"}),
            Some("Lsample/Hello;"),
        ),
        (
            json!({"query":"const-class v0, [Ljava/lang/String;"}),
            Some("[Ljava/lang/String;"),
        ),
        (json!({"query":"const-class"}), None),
    ];
    for (args, class) in cases {
        let page = dispatch(&mut engine, &project, "search_code", &args, &cancel).unwrap();
        let hint = &page["class_literal_search_hint"];
        assert_eq!(hint["tool"], "find_type_references", "{args}");
        assert_eq!(hint["arguments"]["class_name"].as_str(), class, "{args}");
        assert_eq!(
            hint["target_status"],
            if class.is_some() {
                "query_candidate"
            } else {
                "class_name_required"
            }
        );
        assert!(page["items"].is_array());
    }

    for args in [
        json!({"query":"sample.Hello.class","regex":true}),
        json!({"query":"sample.Hello.class","scope":"resources"}),
        json!({"query":"alpha.+.class"}),
        json!({"query":"const-class v0,"}),
        json!({"query":"const-class v0"}),
        json!({"query":"const-class v0, [V"}),
        json!({"query":"int.class"}),
        json!({"query":"Hello"}),
    ] {
        let page = dispatch(&mut engine, &project, "search_code", &args, &cancel).unwrap();
        assert!(page.get("class_literal_search_hint").is_none(), "{args}");
    }
}
