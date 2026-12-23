use super::*;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("rdx-mcp-regression-{}", random_id().unwrap()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn discovery_path_identity_resolves_aliases_and_separates_same_basenames() {
    let dir = Scratch::new();
    fs::create_dir(dir.0.join("one")).unwrap();
    fs::create_dir(dir.0.join("two")).unwrap();
    let one = dir.0.join("one/sample.apk");
    let two = dir.0.join("two/sample.apk");
    fs::write(&one, b"same bytes").unwrap();
    fs::write(&two, b"same bytes").unwrap();
    let info = json!({"apk_path":one.canonicalize().unwrap(),"apk_sha256":"same"});
    assert!(instance_matches(&info, &json!({"apk_path":one})));
    assert!(!instance_matches(
        &info,
        &json!({"apk_path":two,"apk_sha256":"same"})
    ));
    assert!(instance_matches(&info, &json!({"apk_path":"sample"})));
    #[cfg(unix)]
    {
        let alias = dir.0.join("alias.apk");
        std::os::unix::fs::symlink(&one, &alias).unwrap();
        assert!(instance_matches(&info, &json!({"apk_path":alias})));
    }
}

#[test]
fn legacy_basename_requires_absolute_request_and_explicit_matching_hash() {
    let dir = Scratch::new();
    let missing = dir.0.canonicalize().unwrap().join("missing/sample.apk");
    let other = missing.with_file_name("other.apk");
    let info = json!({"apk_path":"sample.apk","apk_sha256":"abc"});
    assert!(instance_matches(
        &info,
        &json!({"apk_path":missing,"apk_sha256":"abc"})
    ));
    for args in [
        json!({"apk_path":missing}),
        json!({"apk_path":missing,"apk_sha256":"wrong"}),
        json!({"apk_path":other,"apk_sha256":"abc"}),
        json!({"apk_path":"missing/sample.apk","apk_sha256":"abc"}),
    ] {
        assert!(!instance_matches(&info, &args), "unexpected match: {args}");
    }
}

#[test]
fn discovery_preserves_live_results_and_reports_gui_disconnect_separately() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let live = Registration {
        instance_id: "live".into(),
        address,
        token: "token".into(),
        owner_pid: None,
        apk_path: None,
        registered_at_unix_ms: None,
        instance_mode: InstanceMode::Unknown,
    };
    let closed = Registration {
        instance_id: "closed".into(),
        address,
        token: "token".into(),
        owner_pid: None,
        apk_path: None,
        registered_at_unix_ms: None,
        instance_mode: InstanceMode::Unknown,
    };
    let peer = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        for response in [
            Some(
                json!({"result":{"instance_id":"live","state":"Running","apk_path":"/sample.apk"}}),
            ),
            None,
        ] {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "client never connected"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            };
            // Darwin inherits the listener's nonblocking mode on accept.
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let request = read_frame(&mut BufReader::new(&mut stream))
                .unwrap()
                .unwrap();
            assert_eq!(request["name"], "get_instance_info");
            if let Some(response) = response {
                write_frame(&mut stream, &response).unwrap();
            }
        }
    });
    let result = discover(&[live, closed], &json!({})).unwrap();
    peer.join().unwrap();
    assert_eq!(result["items"][0]["instance_id"], "live");
    assert_eq!(result["items"].as_array().unwrap().len(), 1);
    assert_eq!(result["diagnostics"][0]["instance_id"], "closed");
    assert_eq!(result["diagnostics"][0]["status"], "instance_unreachable");
    assert!(
        result["diagnostics"][0]["error"]
            .as_str()
            .unwrap()
            .contains("INSTANCE_DISCONNECTED")
    );
    assert_eq!(result["discovery_complete"], true);
    assert_eq!(result["registered_instances"], 2);
    assert!(
        discover(&[], &json!({})).unwrap()["diagnostics"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn manifest_route_filters_must_match_within_one_intent_filter() {
    let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example"><application><activity android:name=".Split"><intent-filter><data android:scheme="https" android:host="first.example"/></intent-filter><intent-filter><data android:scheme="custom" android:host="second.example"/></intent-filter></activity><activity android:name=".Combined"><intent-filter><data android:scheme="https"/><data android:host="second.example" android:pathPrefix="/safe"/></intent-filter></activity></application></manifest>"#;
    let records = crate::manifest_summary::query(
        xml,
        &json!({"scheme":"https","host":"second.example","path":"/safe"}),
    )
    .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["name"], "example.Combined");
    assert_eq!(records[0]["matching_filter_indexes"], json!([0]));
    assert!(
        crate::manifest_summary::query(
            xml,
            &json!({"scheme":"https","host":"second.example","component":"Split"})
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        crate::manifest_summary::query(xml, &json!({"host":"example"}))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn discovery_and_manifest_schemas_reject_invalid_values() {
    for tool in ["get_health", "list_instances"] {
        validate(tool, &json!({"apk_path":"/sample.apk","apk_sha256":"abc","package_name":"example","registration_offset":0,"offset":0,"limit":1})).unwrap();
        for args in [
            json!({"apk_path":""}),
            json!({"registration_offset":-1}),
            json!({"limit":0}),
            json!({"unknown":true}),
        ] {
            assert!(validate(tool, &args).is_err(), "{tool}: {args}");
        }
    }
    let base = json!({"instance_id":"instance","project_id":"project","format":"records","component_type":"activity","host":"example.com","scheme":"https","path":"/route","permission":"example.READ","query":"route","limit":1});
    validate("get_manifest_summary", &base).unwrap();
    for (key, value) in [
        ("format", json!("xml")),
        ("component_type", json!("application")),
        ("host", json!("")),
        ("scheme", json!(7)),
        ("offset", json!(1.5)),
    ] {
        let mut args = base.clone();
        args[key] = value;
        assert!(validate("get_manifest_summary", &args).is_err(), "{args}");
    }
    let counts = json!({"instance_id":"instance","project_id":"project","format":"counts","exported_state":"true","component_type":"activity"});
    validate("get_manifest_summary", &counts).unwrap();
    for (key, value) in [
        ("projection", json!("compact")),
        ("fields", json!("name")),
        ("offset", json!(0)),
        ("limit", json!(10)),
        ("exported_state", json!("maybe")),
    ] {
        let mut args = counts.clone();
        args[key] = value;
        assert!(validate("get_manifest_summary", &args).is_err(), "{args}");
    }
    let mut exposure = counts.clone();
    exposure["format"] = json!("exposure");
    assert!(validate("get_manifest_summary", &exposure).is_err());
    let mut exported_markdown = json!({"instance_id":"instance","project_id":"project","format":"markdown","exported_state":"false","limit":128000});
    assert!(validate("get_manifest_summary", &exported_markdown).is_err());
    exported_markdown["limit"] = json!(500);
    validate("get_manifest_summary", &exported_markdown).unwrap();
}

/// Starts a server on `path` and returns the registration plus identity arguments.
fn manifest_server(path: PathBuf, dir: &Scratch) -> (Server, Registration, Value) {
    let server = Server::start_in(path, dir.0.clone(), random_id().unwrap()).unwrap();
    let record: Registration =
        serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let status = server.status();
        assert_ne!(status.state, "Failed", "{}", status.last_error);
        if status.state == "Running" {
            let base = json!({"instance_id":server.instance_id,"project_id":status.project_id});
            return (server, record, base);
        }
        assert!(std::time::Instant::now() < deadline, "project did not load");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn exported_only_alias_validates_booleans_and_conflicts() {
    for tool in ["get_manifest_components", "get_manifest_summary"] {
        let base = json!({"instance_id":"test","project_id":"test"});
        for enabled in [true, false] {
            let mut args = base.clone();
            args["exported_only"] = json!(enabled);
            validate(tool, &args).unwrap();
            let normalized = feedback::aliases(tool, &args).unwrap();
            assert!(normalized.get("exported_only").is_none());
            assert_eq!(
                normalized["exported_state"],
                if enabled { json!("true") } else { Value::Null }
            );
            for state in ["true", "false", "unresolved"] {
                args["exported_state"] = json!(state);
                if enabled && state != "true" {
                    let error = validate(tool, &args).unwrap_err();
                    assert!(error.to_string().contains("CONFLICTING_ARGUMENTS"));
                    assert!(error.to_string().contains("exported_only=true"));
                    let details = &error.downcast_ref::<ArgumentError>().unwrap().details;
                    assert_eq!(details["parameter"], "exported_only");
                    assert!(details.get("accepted_parameters").is_none());
                } else {
                    validate(tool, &args).unwrap();
                    assert_eq!(
                        feedback::aliases(tool, &args).unwrap()["exported_state"],
                        state
                    );
                }
            }
        }
        for invalid in [
            json!("true"),
            json!("false"),
            json!(1),
            Value::Null,
            json!([]),
        ] {
            let mut args = base.clone();
            args["exported_only"] = invalid;
            assert!(
                validate(tool, &args)
                    .unwrap_err()
                    .to_string()
                    .contains("exported_only must be a boolean")
            );
        }
    }
    assert!(
        validate(
            "get_all_classes",
            &json!({"instance_id":"test","project_id":"test","exported_only":true})
        )
        .is_err()
    );
}

#[test]
fn exported_only_alias_preserves_manifest_results_and_pagination() {
    use std::io::Write;
    let dir = Scratch::new();
    let path = dir.0.join("exported-alias.apk");
    let mut archive = zip::ZipWriter::new(fs::File::create(&path).unwrap());
    let options = zip::write::SimpleFileOptions::default();
    archive.start_file("classes.dex", options).unwrap();
    archive
        .write_all(include_bytes!("../tests/fixtures/hello.dex"))
        .unwrap();
    archive.start_file("AndroidManifest.xml", options).unwrap();
    archive.write_all(br#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="sample">
      <uses-permission android:name="sample.PERMISSION"/>
      <application>
        <activity android:name=".Yes" android:exported="true"/>
        <activity-alias android:name=".Alias" android:targetActivity=".Yes" android:exported="true"/>
        <service android:name=".Service" android:exported="true"/>
        <receiver android:name=".Receiver" android:exported="true"/>
        <provider android:name=".Provider" android:authorities="sample.provider" android:exported="true"/>
        <activity android:name=".No" android:exported="false"/>
        <activity android:name=".Unknown" android:exported="@bool/missing"/>
      </application>
    </manifest>"#).unwrap();
    archive.finish().unwrap();
    let (_server, record, base) = manifest_server(path, &dir);
    for tool in ["get_manifest_components", "get_manifest_summary"] {
        let mut base = base.clone();
        base["limit"] = json!(2);
        if tool == "get_manifest_summary" {
            base["format"] = json!("records");
        }
        let data = |args: &Value| remote(&record, tool, args).unwrap()["data"].clone();
        let mut canonical = base.clone();
        canonical["exported_state"] = json!("true");
        let mut alias = base.clone();
        alias["exported_only"] = json!(true);
        let mut hits = Vec::new();
        loop {
            let actual = data(&alias);
            assert_eq!(actual, data(&canonical), "{tool}");
            assert_eq!(actual["total"], 5);
            hits.extend(actual["items"].as_array().unwrap().iter().cloned());
            let Some(next) = actual["next_offset"].as_u64() else {
                break;
            };
            alias["offset"] = json!(next);
            canonical["offset"] = json!(next);
        }
        assert_eq!(hits.len(), 5);
        assert!(
            hits.iter()
                .all(|item| item["exported_state"]["effective"] == true)
        );
        alias = base.clone();
        alias["exported_only"] = json!(false);
        assert_eq!(data(&alias), data(&base));
        for state in ["true", "false", "unresolved"] {
            canonical = base.clone();
            canonical["exported_state"] = json!(state);
            alias = canonical.clone();
            alias["exported_only"] = json!(false);
            assert_eq!(data(&alias), data(&canonical));
        }
        if tool == "get_manifest_summary" {
            canonical.as_object_mut().unwrap().remove("limit");
            canonical["format"] = json!("counts");
            canonical["exported_state"] = json!("true");
            alias = canonical.clone();
            alias.as_object_mut().unwrap().remove("exported_state");
            alias["exported_only"] = json!(true);
            assert_eq!(data(&alias), data(&canonical));
        }
    }
}

/// Counts, exported filtering and record paging must describe one record set.
fn check_manifest_counts(record: &Registration, base: &Value) -> Value {
    let data = |args: &Value| remote(record, "get_manifest_summary", args).unwrap()["data"].clone();
    let number = |value: &Value| value.as_u64().unwrap();
    let mut counts_args = base.clone();
    counts_args["format"] = json!("counts");
    validate("get_manifest_summary", &counts_args).unwrap();
    let counts = data(&counts_args);
    assert_eq!(counts["format"], "counts");
    assert!(counts.get("items").is_none() && counts.get("next_offset").is_none());
    let components = counts["components"].clone();
    assert_eq!(components["total"], counts["coverage"]["total"]);
    assert_eq!(
        number(&components["exported"])
            + number(&components["non_exported"])
            + number(&components["unresolved_exported"]),
        number(&components["total"])
    );
    for (kind, total) in counts["coverage"]["by_kind"].as_object().unwrap() {
        assert_eq!(&components["by_type"][kind]["total"], total, "{kind}");
    }
    assert_eq!(
        counts["coverage"]["filters"]["effective_matching"],
        json!({})
    );
    let mut records_args = base.clone();
    records_args["format"] = json!("records");
    records_args["limit"] = json!(500);
    let records = data(&records_args);
    assert_eq!(records["total"], counts["total"]);
    assert_eq!(records["source_hash"], counts["source_hash"]);
    assert_eq!(
        records["items"].as_array().unwrap().len(),
        number(&counts["total"]) as usize
    );
    for (state, bucket) in [
        ("true", "exported"),
        ("false", "non_exported"),
        ("unresolved", "unresolved_exported"),
    ] {
        let mut args = base.clone();
        args["exported_state"] = json!(state);
        args["limit"] = json!(500);
        let page = data(&args);
        assert_eq!(page["format"], "records");
        assert_eq!(page["total"], components[bucket], "{state}");
        for item in page["items"].as_array().unwrap() {
            assert_eq!(item["record_type"], "component");
            let effective = &item["exported_state"]["effective"];
            match state {
                "true" => assert_eq!(effective, &json!(true)),
                "false" => assert_eq!(effective, &json!(false)),
                _ => assert!(effective.is_null()),
            }
        }
        assert_eq!(page["coverage"]["filters"]["exported_state"], state);
        assert_eq!(
            page["coverage"]["filters"]["effective_matching"]["exported_state"]["mode"],
            "exact"
        );
        assert_eq!(page["coverage"]["total"], counts["coverage"]["total"]);
        let mut filtered = base.clone();
        filtered["exported_state"] = json!(state);
        filtered["format"] = json!("counts");
        let filtered = data(&filtered);
        assert_eq!(filtered["components"]["total"], components[bucket]);
        assert_eq!(filtered["components"][bucket], components[bucket]);
        assert_eq!(filtered["permissions"]["total"], 0);
        assert_eq!(filtered["total"], page["total"]);
        assert_eq!(filtered["source_hash"], page["source_hash"]);
    }
    let mut combined = base.clone();
    combined["exported_state"] = json!("true");
    combined["component_type"] = json!("activity");
    combined["format"] = json!("counts");
    let combined = data(&combined);
    assert_eq!(
        combined["components"]["total"],
        components["by_type"]["activity"]["exported"]
    );
    assert!(
        combined["components"]["by_type"]
            .as_object()
            .unwrap()
            .keys()
            .all(|kind| kind == "activity")
    );
    assert_eq!(
        combined["coverage"]["filters"]["component_type"],
        "activity"
    );
    counts
}

#[test]
fn manifest_counts_and_exported_filter_agree_with_records() {
    let dir = Scratch::new();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
    let (_server, record, base) = manifest_server(fixture, &dir);
    let counts = check_manifest_counts(&record, &base);
    assert_eq!(counts["components"]["total"], 3, "{counts}");
    assert_eq!(counts["components"]["non_exported"], 3, "{counts}");
    assert_eq!(counts["permissions"]["total"], 0, "{counts}");
}

#[test]
fn manifest_counts_split_exported_and_non_exported_declarations() {
    use std::io::Write;
    let dir = Scratch::new();
    let path = dir.0.join("components.apk");
    let mut archive = zip::ZipWriter::new(fs::File::create(&path).unwrap());
    let options = zip::write::SimpleFileOptions::default();
    archive.start_file("AndroidManifest.xml", options).unwrap();
    archive
        .write_all(&super::tests::component_manifest_binary())
        .unwrap();
    archive.start_file("classes.dex", options).unwrap();
    archive
        .write_all(include_bytes!("../tests/fixtures/hello.dex"))
        .unwrap();
    archive.finish().unwrap();
    let (_server, record, base) = manifest_server(path, &dir);
    let counts = check_manifest_counts(&record, &base);
    let components = &counts["components"];
    assert_eq!(components["total"], 2, "{components}");
    assert_eq!(components["non_exported"], 1, "{components}");
    assert_eq!(components["by_type"]["activity"]["non_exported"], 1);
    assert_eq!(components["by_type"]["activity-alias"]["total"], 1);
    assert_eq!(components["by_type"]["activity-alias"]["non_exported"], 0);
    let mut args = base.clone();
    args["exported_state"] = json!("false");
    args["fields"] = json!("name,exported_state");
    let page = remote(&record, "get_manifest_summary", &args).unwrap()["data"].clone();
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["name"], "sample.Entry");
    assert_eq!(page["items"][0]["exported_state"]["effective"], false);
    assert_eq!(page["items"][0].as_object().unwrap().len(), 2);
}

#[test]
fn manifest_record_pages_roundtrip_with_canonical_server_identity() {
    let dir = Scratch::new();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
    let alias = dir.0.join("navigation.apk");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&fixture, &alias).unwrap();
    #[cfg(not(unix))]
    fs::copy(&fixture, &alias).unwrap();
    let server = Server::start_in(alias.clone(), dir.0.clone(), random_id().unwrap()).unwrap();
    let record: Registration =
        serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        let status = server.status();
        assert_ne!(status.state, "Failed", "{}", status.last_error);
        if status.state == "Running" {
            break status;
        }
        assert!(std::time::Instant::now() < deadline, "project did not load");
        thread::sleep(Duration::from_millis(10));
    };
    let info = remote(&record, "get_instance_info", &json!({})).unwrap();
    assert_eq!(info["apk_path"], json!(alias.canonicalize().unwrap()));
    let mut args = json!({"instance_id":server.instance_id,"project_id":status.project_id,"format":"records","limit":500});
    let all = remote(&record, "get_manifest_summary", &args).unwrap();
    let expected = all["data"]["items"].as_array().unwrap();
    assert!(expected.len() > 1, "fixture must exercise multiple pages");
    let mut found = Vec::new();
    args["limit"] = json!(1);
    for offset in 0..expected.len() {
        args["offset"] = json!(offset);
        let response = remote(&record, "get_manifest_summary", &args).unwrap();
        assert_eq!(response["identity"]["project_id"], args["project_id"]);
        assert_eq!(response["data"]["source_hash"], all["data"]["source_hash"]);
        assert_eq!(response["data"]["offset_unit"], "matching records");
        assert_eq!(
            response["data"]["next_offset"],
            json!((offset + 1 < expected.len()).then_some(offset + 1))
        );
        found.extend(
            response["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .cloned(),
        );
    }
    assert_eq!(&found, expected);
    args["offset"] = json!(expected.len() + 1);
    assert!(remote(&record, "get_manifest_summary", &args).is_err());
}

#[test]
fn discovery_registration_batches_are_stable_across_record_pagination() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let entries: Vec<_> = (0..18)
        .map(|index| Registration {
            instance_id: format!("instance-{index}"),
            address,
            token: "batch-token".into(),
            owner_pid: None,
            apk_path: None,
            registered_at_unix_ms: None,
            instance_mode: InstanceMode::Unknown,
        })
        .collect();
    let peer = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        for _ in 0..18 {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "missing batch request"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            };
            // Darwin inherits the listener's nonblocking mode on accept.
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let request = read_frame(&mut BufReader::new(&mut stream))
                .unwrap()
                .unwrap();
            write_frame(&mut stream, &json!({"result":{"instance_id":request["instance_id"],"state":"Running","package_name":"example"}})).unwrap();
        }
    });
    let first = discover(
        &entries,
        &json!({"registration_offset":0,"offset":15,"limit":1,"package_name":"example"}),
    )
    .unwrap();
    assert_eq!(first["total"], 16);
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    assert_eq!(first["items"][0]["instance_id"], "instance-15");
    assert_eq!(first["items"][0]["reachability"], "reachable");
    assert!(first["items"][0]["last_seen_unix_ms"].is_u64());
    assert_eq!(first["next_registration_offset"], 16);
    assert_eq!(first["discovery_complete"], false);
    assert_eq!(first["next_offset"], Value::Null);
    let second = discover(
        &entries,
        &json!({"registration_offset":16,"offset":1,"limit":1}),
    )
    .unwrap();
    peer.join().unwrap();
    assert_eq!(second["total"], 2);
    assert_eq!(second["items"][0]["instance_id"], "instance-17");
    assert_eq!(second["next_registration_offset"], Value::Null);
    assert_eq!(second["discovery_complete"], true);
    assert_eq!(second["registered_instances"], 18);
}

#[test]
fn manifest_grouped_relative_paths_are_searchable_and_preserve_nested_declarations() {
    let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example"><application><activity android:name=".Grouped"><intent-filter><data android:scheme="https" android:host="example.com"/><uri-relative-filter-group android:allow="false"><data android:pathPrefix="/private"/></uri-relative-filter-group></intent-filter></activity></application></manifest>"#;
    let records = crate::manifest_summary::query(
        xml,
        &json!({"scheme":"https","host":"example.com","path":"/private"}),
    )
    .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["matching_filter_indexes"], json!([0]));
    let elements = records[0]["intent_filters"][0]["elements"]
        .as_array()
        .unwrap();
    let group = elements
        .iter()
        .find(|element| element["tag"] == "uri-relative-filter-group")
        .unwrap();
    assert!(
        group["attributes"]
            .as_array()
            .unwrap()
            .contains(&json!(["allow", "false"]))
    );
    assert_eq!(group["children"][0]["tag"], "data");
    assert!(
        group["children"][0]["attributes"]
            .as_array()
            .unwrap()
            .contains(&json!(["pathPrefix", "/private"]))
    );
}

#[test]
fn manifest_record_limits_and_markdown_character_limits_are_validated_separately() {
    let base =
        json!({"instance_id":"instance","project_id":"project","format":"records","limit":501});
    assert!(validate("get_manifest_summary", &base).is_err());
    let mut args = base.clone();
    args["limit"] = json!(500);
    validate("get_manifest_summary", &args).unwrap();
    args["format"] = json!("markdown");
    args["limit"] = json!(128000);
    validate("get_manifest_summary", &args).unwrap();
    args["host"] = json!("example.com");
    assert!(validate("get_manifest_summary", &args).is_err());
}

#[test]
fn oversized_gui_response_becomes_small_error_and_next_frame_remains_readable() {
    let oversized = json!({"result":{"text":"x".repeat(MAX_FRAME as usize)}});
    let following = json!({"result":{"state":"Running"}});
    let mut wire = Vec::new();
    write_response(&mut wire, &oversized).unwrap();
    write_response(&mut wire, &following).unwrap();
    assert!(wire.len() < 1024, "oversized payload reached the transport");
    let mut reader = BufReader::new(wire.as_slice());
    let error = read_frame(&mut reader).unwrap().unwrap();
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .starts_with("RESPONSE_TOO_LARGE:")
    );
    assert_eq!(read_frame(&mut reader).unwrap(), Some(following));
    assert_eq!(read_frame(&mut reader).unwrap(), None);
}

#[test]
fn final_mcp_envelope_size_accounts_for_both_content_representations() {
    let data = json!({"text":"x".repeat(MAX_FRAME as usize / 2)});
    assert!(serde_json::to_vec(&data).unwrap().len() < MAX_FRAME as usize);
    let envelope = json!({"jsonrpc":"2.0","id":42,"result":{
        "content":[{"type":"text","text":data.to_string()}],
        "structuredContent":data,"isError":false
    }});
    assert!(serde_json::to_vec(&envelope).unwrap().len() > MAX_FRAME as usize);
    let following = json!({"jsonrpc":"2.0","id":43,"result":{}});
    let mut wire = Vec::new();
    write_response(&mut wire, &envelope).unwrap();
    write_response(&mut wire, &following).unwrap();
    assert!(
        wire.len() < 1024,
        "oversized MCP envelope reached the transport"
    );
    let mut reader = BufReader::new(wire.as_slice());
    let error = read_frame(&mut reader).unwrap().unwrap();
    assert_eq!(error["jsonrpc"], "2.0");
    assert_eq!(error["id"], 42);
    assert_eq!(error["result"]["isError"], true);
    assert!(
        error["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("RESPONSE_TOO_LARGE:")
    );
    assert_eq!(read_frame(&mut reader).unwrap(), Some(following));
    assert_eq!(read_frame(&mut reader).unwrap(), None);
}

#[test]
fn manifest_permissions_cover_own_inherited_and_top_level_declarations() {
    let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example"><permission android:name="example.ACCESS" android:protectionLevel="signature"/><uses-permission android:name="example.READ"/><application android:permission="example.ACCESS"><activity android:name=".Inherited"/><activity android:name=".Own" android:permission="example.OWN"/><service android:name=".Worker"/></application></manifest>"#;
    let inherited =
        crate::manifest_summary::query(xml, &json!({"permission":"example.ACCESS"})).unwrap();
    assert_eq!(inherited.len(), 3);
    assert!(
        inherited
            .iter()
            .any(|record| record["record_type"] == "permission"
                && record["name"] == "example.ACCESS")
    );
    let activity = inherited
        .iter()
        .find(|record| record["name"] == "example.Inherited")
        .unwrap();
    assert!(activity["details"].as_array().unwrap().contains(&json!([
        "Inherited application permission",
        "example.ACCESS"
    ])));
    let own = crate::manifest_summary::query(xml, &json!({"permission":"example.OWN"})).unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0]["name"], "example.Own");
    assert!(
        own[0]["details"]
            .as_array()
            .unwrap()
            .contains(&json!(["permission", "example.OWN"]))
    );
    let declaration =
        crate::manifest_summary::query(xml, &json!({"permission":"example.READ"})).unwrap();
    assert_eq!(declaration.len(), 1);
    assert_eq!(declaration[0]["record_type"], "permission");
    assert_eq!(declaration[0]["declaration"], "uses-permission");
}

#[test]
fn manifest_combines_record_filters_and_case_insensitive_query() {
    let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example"><application android:permission="example.ACCESS"><activity android:name=".RouteActivity"><intent-filter><data android:scheme="https" android:host="routes.example" android:pathPrefix="/Open"/></intent-filter></activity><activity android:name=".OtherActivity"><intent-filter><data android:scheme="https" android:host="other.example" android:pathPrefix="/Open"/></intent-filter></activity><service android:name=".RouteService"/></application></manifest>"#;
    let filters = json!({"format":"records","component_type":"activity","component":"Route","host":"routes.example","scheme":"https","path":"/Open","permission":"example.ACCESS","query":"rOuTeAcTiViTy"});
    let records = crate::manifest_summary::query(xml, &filters).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["record_type"], "component");
    assert_eq!(records[0]["component_type"], "activity");
    assert_eq!(records[0]["name"], "example.RouteActivity");
    assert_eq!(records[0]["matching_filter_indexes"], json!([0]));
    let mut mismatch = filters.clone();
    mismatch["permission"] = json!("example.OTHER");
    assert!(
        crate::manifest_summary::query(xml, &mismatch)
            .unwrap()
            .is_empty()
    );
    mismatch = filters;
    mismatch["query"] = json!("absent");
    assert!(
        crate::manifest_summary::query(xml, &mismatch)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn accepted_nonblocking_socket_is_configured_for_complete_large_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let accepted = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "connection was not accepted"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accept: {error}"),
        }
    };
    accepted.set_nonblocking(true).unwrap();
    configure_stream(&accepted).unwrap();
    assert_eq!(
        accepted.read_timeout().unwrap(),
        Some(Duration::from_secs(2))
    );
    assert_eq!(
        accepted.write_timeout().unwrap(),
        Some(Duration::from_secs(5))
    );
    let expected = json!({"result":{"text":"x".repeat(2 * 1024 * 1024)}});
    let outgoing = expected.clone();
    let writer = thread::spawn(move || {
        let mut stream = accepted;
        write_response(&mut stream, &outgoing)
    });
    let actual = read_frame(&mut BufReader::new(&mut client))
        .unwrap()
        .unwrap();
    writer.join().unwrap().unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn short_class_selection_requires_unique_exact_simple_name() {
    let p = Project {
        classes: vec![
            "one.ReceiptPdfViewerArgs".into(),
            "one.Shared".into(),
            "two.Shared".into(),
            "Root".into(),
        ],
        resources: vec![],
    };
    assert_eq!(
        resolve_class_id(&p, "ReceiptPdfViewerArgs").unwrap(),
        "one.ReceiptPdfViewerArgs"
    );
    assert_eq!(resolve_class_id(&p, "one.Shared").unwrap(), "one.Shared");
    assert_eq!(resolve_class_id(&p, "Root").unwrap(), "Root");
    assert!(
        resolve_class_id(&p, "Shared")
            .unwrap_err()
            .to_string()
            .contains("AMBIGUOUS_CLASS")
    );
    assert!(
        resolve_class_id(&p, "stale.ReceiptPdfViewerArgs")
            .unwrap_err()
            .to_string()
            .contains("requested_class_id=stale.ReceiptPdfViewerArgs")
    );
}

#[test]
fn method_source_is_paged_by_default_and_unicode_pages_reassemble() {
    let source = "𐐀switch λ\n".repeat(20000);
    let all = method_source_page(source.clone(), &json!({}), "java").unwrap();
    assert_eq!(all["text"].as_str().unwrap().chars().count(), 32000);
    assert_eq!(all["next_offset"], 32000);
    assert_eq!(all["full_text_in_response"], false);
    assert!(
        all["export_hint"]
            .as_str()
            .unwrap()
            .contains("export_source")
    );
    let mut got = String::new();
    let mut offset = 0;
    loop {
        let page = method_source_page(
            source.clone(),
            &json!({"offset":offset,"limit":12345}),
            "java",
        )
        .unwrap();
        assert_eq!(page["source_hash"], all["source_hash"]);
        got.push_str(page["text"].as_str().unwrap());
        let Some(next) = page["next_offset"].as_u64() else {
            break;
        };
        offset = next;
    }
    assert_eq!(got, source);
    assert!(
        validate(
            "get_method_source",
            &json!({"method_id":"one.C.m()V","instance_id":"i","project_id":"p"})
        )
        .is_ok()
    );
    assert!(
        validate(
            "get_method_source",
            &json!({"method_id":"one.C.m()V","instance_id":"i"})
        )
        .is_err()
    );
}

#[test]
fn method_source_resolves_raw_signature_and_short_class_recovers_after_error() {
    let mut engine = NativeEngine::start().unwrap();
    let project = engine
        .open(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk"))
        .unwrap();
    let cancel = AtomicBool::new(false);
    let methods = dispatch(
        &mut engine,
        &project,
        "get_methods_of_class",
        &json!({"class_id":"Target"}),
        &cancel,
    )
    .unwrap();
    assert_eq!(methods["class_id"], "sample.Target");
    let id = methods["items"][0]["method_id"].as_str().unwrap();
    let result = dispatch(
        &mut engine,
        &project,
        "get_method_source",
        &json!({"method_id":id}),
        &cancel,
    )
    .unwrap();
    assert_eq!(result["method_id"], id);
    let (owner, member) = id.split_once('(').unwrap().0.rsplit_once('.').unwrap();
    let smali = format!(
        "L{};->{}{}",
        owner.replace('.', "/"),
        member,
        &id[id.find('(').unwrap()..]
    );
    let alias = dispatch(
        &mut engine,
        &project,
        "get_method_source",
        &json!({"method_id":smali}),
        &cancel,
    )
    .unwrap();
    assert_eq!(alias["method_id"], id);
    assert_eq!(alias["text"], result["text"]);
    let wrong_return = format!("{}Lmissing/Return;", &id[..=id.find(')').unwrap()]);
    let error = dispatch(
        &mut engine,
        &project,
        "get_method_source",
        &json!({"method_id":wrong_return}),
        &cancel,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains(id), "{error}");
    assert!(error.contains("candidates"), "{error}");
    assert!(result["next_offset"].is_null());
    assert_eq!(
        result["source_hash"],
        crate::engine::source_identity(result["text"].as_str().unwrap())
    );
    assert!(
        dispatch(
            &mut engine,
            &project,
            "get_class_source",
            &json!({"class_id":"Missing"}),
            &cancel
        )
        .unwrap_err()
        .to_string()
        .contains("requested_class_id=Missing")
    );
    assert!(
        dispatch(
            &mut engine,
            &project,
            "get_class_source",
            &json!({"class_id":"Target"}),
            &cancel
        )
        .is_ok()
    );
    assert!(
        dispatch(
            &mut engine,
            &project,
            "get_method_source",
            &json!({"method_id":"sample.Target.missing()V"}),
            &cancel
        )
        .is_err()
    );
    assert_eq!(
        engine
            .decompile_method_source(id, &AtomicBool::new(true))
            .unwrap_err()
            .to_string(),
        "CANCELLED"
    );
}

#[test]
fn stale_class_request_keeps_discovery_running_and_method_pages_pin_identity() {
    let dir = Scratch::new();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
    let server = Server::start_in(path, dir.0.clone(), random_id().unwrap()).unwrap();
    let record: Registration =
        serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        let status = server.status();
        assert_ne!(status.state, "Failed", "{}", status.last_error);
        if status.state == "Running" {
            break status;
        }
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    };
    let scope = json!({"instance_id":server.instance_id,"project_id":status.project_id});
    let mut args = scope.clone();
    args["class_id"] = json!("StaleSelection");
    assert!(
        remote(&record, "get_class_source", &args)
            .unwrap_err()
            .to_string()
            .contains("requested_class_id=StaleSelection")
    );
    let discovered = discover(std::slice::from_ref(&record), &json!({})).unwrap();
    let info = &discovered["items"][0];
    assert_eq!(info["state"], "Running");
    assert_eq!(info["error"], "");
    assert_eq!(
        info["last_request_error"]["requested_class_id"],
        "StaleSelection"
    );
    assert_eq!(info["last_request_error"]["tool"], "get_class_source");
    assert_eq!(info["project_id"], scope["project_id"]);
    args["class_id"] = json!("Target");
    let methods = remote(&record, "get_methods_of_class", &args).unwrap();
    assert_eq!(methods["data"]["class_id"], "sample.Target");
    assert_eq!(methods["data"]["requested_class_id"], "Target");
    let info = remote(&record, "get_instance_info", &json!({})).unwrap();
    assert!(info["last_request_error"].is_null());
    let mut args = scope;
    args["method_id"] = json!("sample.Target.doubleValue(I)I");
    let full = remote(&record, "get_method_source", &args).unwrap();
    assert_eq!(full["identity"], methods["identity"]);
    let source = full["data"]["text"].as_str().unwrap();
    assert!(source.contains("doubleValue"));
    assert!(
        !source.contains("String"),
        "selected overload must be isolated: {source}"
    );
    assert!(full["data"]["next_offset"].is_null());
    args["limit"] = json!(7);
    let mut rebuilt = String::new();
    loop {
        let page = remote(&record, "get_method_source", &args).unwrap();
        assert_eq!(page["identity"], full["identity"]);
        assert_eq!(page["data"]["source_hash"], full["data"]["source_hash"]);
        rebuilt.push_str(page["data"]["text"].as_str().unwrap());
        let Some(next) = page["data"]["next_offset"].as_u64() else {
            break;
        };
        args["offset"] = json!(next);
    }
    assert_eq!(rebuilt, source);
    args["project_id"] = json!("stale-project");
    assert!(
        remote(&record, "get_method_source", &args)
            .unwrap_err()
            .to_string()
            .contains("PROJECT_CHANGED")
    );
}

#[test]
#[ignore = "root runs pinned Airbnb MCP validation serially with RDX_REVIEW_APK"]
fn airbnb_short_selection_and_large_method_source_roundtrip() {
    let dir = Scratch::new();
    let path = PathBuf::from(std::env::var_os("RDX_REVIEW_APK").unwrap());
    let server = Server::start_in(path, dir.0.clone(), random_id().unwrap()).unwrap();
    let record: Registration =
        serde_json::from_slice(&fs::read(&server.registration).unwrap()).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(180);
    let status = loop {
        let status = server.status();
        assert_ne!(status.state, "Failed", "{}", status.last_error);
        if status.state == "Running" {
            break status;
        }
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        status.apk_sha256,
        "cc74899171c8e84a2c4b6d5e0f307ccbbfbb5d61911fb3113250ca17217d07ad"
    );
    let scope = json!({"instance_id":server.instance_id,"project_id":status.project_id});
    let mut args = scope.clone();
    args["class_id"] = json!("ReceiptPdfViewerArgs");
    let resolved = remote(&record, "get_methods_of_class", &args).unwrap();
    assert!(
        resolved["data"]["class_id"]
            .as_str()
            .unwrap()
            .ends_with(".ReceiptPdfViewerArgs")
    );
    assert_eq!(
        resolved["data"]["requested_class_id"],
        "ReceiptPdfViewerArgs"
    );
    let mut largest = 0;
    for name in ["f9o", "peu0", "t8v0", "ylr0"] {
        let mut args = scope.clone();
        args["class_id"] = json!(name);
        args["limit"] = json!(500);
        let methods = remote(&record, "get_methods_of_class", &args).unwrap();
        assert!(methods["data"]["next_offset"].is_null());
        for method in methods["data"]["items"].as_array().unwrap() {
            let mut args = scope.clone();
            args["method_id"] = method["method_id"].clone();
            let all = remote(&record, "get_method_source", &args).unwrap();
            assert_eq!(all["identity"], resolved["identity"]);
            assert_eq!(all["data"]["method_id"], method["method_id"]);
            assert!(all["data"]["next_offset"].is_null());
            let source = all["data"]["text"].as_str().unwrap();
            let length = source.chars().count();
            largest = largest.max(length);
            assert_eq!(all["data"]["total_chars"], length);
            assert_eq!(
                all["data"]["source_hash"],
                crate::engine::source_identity(source)
            );
            if length > 50000 {
                args["offset"] = json!(50000);
                let tail = remote(&record, "get_method_source", &args).unwrap();
                assert_eq!(tail["data"]["source_hash"], all["data"]["source_hash"]);
                assert_eq!(
                    tail["data"]["text"],
                    source.chars().skip(50000).collect::<String>()
                );
                println!(
                    "{}",
                    json!({"method_id":method["method_id"],"total_chars":length,"format":all["data"]["format"],"source_hash":all["data"]["source_hash"]})
                );
            }
        }
    }
    assert!(
        largest > 50000,
        "corpus must exercise reported truncation threshold"
    );
    assert_eq!(server.status().state, "Running");
}

#[test]
fn manifest_projection_preserves_filtered_pagination_and_validates_fields() {
    let xml = r#"<manifest xmlns:a="http://schemas.android.com/apk/res/android" package="example"><application><activity a:name=".A" a:exported="true"/><activity a:name=".B" a:exported="true"/><service a:name=".C" a:exported="false"/></application></manifest>"#;
    let args = json!({"component_type":"activity","projection":"compact","offset":1,"limit":1});
    let mut records = crate::manifest_summary::query_resolved(
        xml,
        &args,
        &crate::resource_table::ResourceTable::default(),
        true,
    )
    .unwrap();
    crate::manifest_summary::project_records(&mut records, &args);
    let result = page(records, &args).unwrap();
    assert_eq!(result["total"], 2);
    assert_eq!(result["items"][0]["name"], "example.B");
    assert!(result["next_offset"].is_null());
    let base = json!({"instance_id":"fixture","project_id":"fixture","format":"records","fields":"name,exported"});
    validate("get_manifest_summary", &base).unwrap();
    let mut bad = base;
    bad["fields"] = json!("name,unknown");
    assert!(validate("get_manifest_summary", &bad).is_err());
}

#[test]
fn request_contracts_document_launch_and_search_and_direct_call_sites() {
    let tools = tools_list();
    let tool = |name: &str| {
        tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()
    };
    assert!(
        tool("open_apk")["inputSchema"]["properties"]["request_key"]["description"]
            .as_str()
            .unwrap()
            .contains("gateway connection")
    );
    assert!(
        tool("get_call_graph")["inputSchema"]["properties"]["depth"]
            .get("default")
            .is_none()
    );
    validate("search_code", &json!({"instance_id":"i","project_id":"p","query":"parseUri","pagination":"hits","limit":500})).unwrap();
    validate("forget_instance", &json!({"instance_id":"i"})).unwrap();
    assert_eq!(
        tool("forget_instance")["annotations"]["readOnlyHint"],
        false
    );
    assert_eq!(
        tool("forget_instance")["annotations"]["destructiveHint"],
        true
    );
}

#[test]
fn forget_instance_checks_reachability_and_preserves_other_records() {
    let dir = Scratch::new();
    let id = random_id().unwrap();
    let path = dir.0.join(format!("{id}.json"));
    let other = dir.0.join("unrelated.json");
    fs::write(&other, b"preserve").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let entry = Registration {
        instance_id: id.clone(),
        address: listener.local_addr().unwrap(),
        token: "test-token".into(),
        owner_pid: None,
        apk_path: None,
        registered_at_unix_ms: None,
        instance_mode: InstanceMode::Unknown,
    };
    fs::write(&path, serde_json::to_vec(&entry).unwrap()).unwrap();
    let reply_id = id.clone();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let request = read_frame(&mut BufReader::new(stream.try_clone().unwrap())).unwrap();
        let request = request.unwrap();
        assert_eq!(request["name"], "get_instance_info");
        write_frame(
            &mut stream,
            &json!({"result":{"instance_id":reply_id,"state":"Running"}}),
        )
        .unwrap();
    });
    assert!(
        forget_instance_in(&dir.0, &id)
            .unwrap_err()
            .to_string()
            .contains("INSTANCE_REACHABLE")
    );
    peer.join().unwrap();
    assert!(path.exists());
    assert_eq!(forget_instance_in(&dir.0, &id).unwrap()["forgotten"], true);
    assert!(!path.exists());
    assert_eq!(fs::read(other).unwrap(), b"preserve");
    assert!(forget_instance_in(&dir.0, "../escape").is_err());
}

#[test]
fn config_and_hierarchy_tool_schemas_expose_evidence_contracts() {
    validate(
        "find_config_key_consumers",
        &json!({"instance_id":"i","project_id":"p","key":"hosts.key","limit":100}),
    )
    .unwrap();
    assert!(
        validate(
            "find_config_key_consumers",
            &json!({"instance_id":"i","project_id":"p","key":"hosts.key","limit":101})
        )
        .is_err()
    );
    validate(
        "get_class_hierarchy",
        &json!({"instance_id":"i","project_id":"p","class_name":"Landroid/webkit/WebView;"}),
    )
    .unwrap();
}

#[test]
fn smali_field_alias_normalizes_without_changing_owner_or_type() {
    let engine = NativeEngine::default();
    let project = Project {
        classes: vec![],
        resources: vec![],
    };
    for key in ["field", "field_id"] {
        let args =
            json!({key:"Lpkg/Owner;->value:Ljava/lang/String;","instance_id":"i","project_id":"p"});
        validate("find_field_references", &args).unwrap();
        assert_eq!(
            review::member_selector(&engine, &project, &args, false).unwrap(),
            "pkg.Owner.value:Ljava/lang/String;"
        );
    }
    assert!(
        review::member_selector(
            &engine,
            &project,
            &json!({"field":"Lpkg/A;->x:I","field_id":"pkg.B.x:I"}),
            false
        )
        .is_err()
    );
    assert_eq!(
        source_search::page_status(true, true, false)["complete"],
        false
    );
    assert!(
        source_search::page_status(true, true, false)["message"]
            .as_str()
            .unwrap()
            .contains("next_cursor as resume_cursor")
    );
    assert!(
        source_search::identifier_hint("Target", true, false)
            .as_str()
            .unwrap()
            .contains("mode=identifiers")
    );
    assert_eq!(
        source_search::page_status(true, false, true)["complete"],
        false
    );
}

#[test]
fn semantic_edges_flag_validates_and_reports_metadata() {
    let dir = Scratch::new();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
    let (_server, record, base) = manifest_server(fixture, &dir);
    let mut args = base.clone();
    args["method_id"] = json!("sample.Target.doubleValue(I)I");
    args["direction"] = json!("callers");
    args["semantic_edges"] = json!(true);
    validate("get_call_graph", &args).unwrap();
    let mut both = args.clone();
    both["direction"] = json!("both");
    let error = validate("get_call_graph", &both).unwrap_err().to_string();
    assert!(error.contains("direction=callers"), "{error}");
    let mut conflict = args.clone();
    conflict["dispatch_through_interfaces"] = json!(true);
    let error = validate("get_call_graph", &conflict)
        .unwrap_err()
        .to_string();
    assert!(error.contains("omit dispatch_through"), "{error}");
    let mut text_flag = args.clone();
    text_flag["semantic_edges"] = json!("true");
    assert!(validate("get_call_graph", &text_flag).is_err());

    let graph = remote(&record, "get_call_graph", &args).unwrap()["data"].clone();
    assert_eq!(graph["semantic_edges"]["enabled"], true, "{graph}");
    assert_eq!(graph["semantic_edges"]["complete"], true);
    assert_eq!(graph["semantic_edges"]["method_budget"], 2048);
    assert!(
        graph["edges"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["semantic_edges"].is_number())
    );
    let mut sites = args.clone();
    sites["projection"] = json!("call_sites");
    sites["depth"] = json!(3);
    sites["include_const_args"] = json!(true);
    sites["include_forwarders"] = json!(true);
    sites["include_source_locations"] = json!(true);
    let page = remote(&record, "get_call_graph", &sites).unwrap()["data"].clone();
    let total = |key: &str| page[key].as_u64().unwrap();
    assert_eq!(
        total("semantic_edge_total")
            + total("exact_matching_total")
            + total("possible_dispatch_total"),
        total("matching_total"),
        "{page}"
    );
    assert!(page["semantic_edge_kinds"].is_object());
    assert!(total("matching_total") > 0, "{page}");
    for row in page["call_sites"].as_array().unwrap() {
        assert!(row["constant_arguments"]["status"].is_string(), "{row}");
        assert!(row["source_mapping"]["status"].is_string(), "{row}");
        assert!(row["relationship"].is_string(), "{row}");
    }
    let mut plain = base.clone();
    plain["method_id"] = json!("sample.Target.doubleValue(I)I");
    plain["direction"] = json!("callers");
    let plain = remote(&record, "get_call_graph", &plain).unwrap()["data"].clone();
    assert_eq!(plain["semantic_edges"], json!({"enabled":false}));

    let mut batch = base.clone();
    batch["method_ids"] = json!(["sample.Target.doubleValue(I)I"]);
    batch["semantic_edges"] = json!(true);
    validate("get_call_graph_batch", &batch).unwrap();
    let result = remote(&record, "get_call_graph_batch", &batch).unwrap();
    assert_eq!(
        result["data"]["results"][0]["data"]["semantic_edges"]["enabled"], true,
        "{result}"
    );
    batch["direction"] = json!("callees");
    assert!(validate("get_call_graph_batch", &batch).is_err());
}
