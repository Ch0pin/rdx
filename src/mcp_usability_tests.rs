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
