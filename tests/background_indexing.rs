//! Integration tests for cross-process background indexing permits, forced-termination
//! recovery, and GUI-only default behavior (CLI and headless MCP remain on-demand).

use rdx::background_index::PermitPool;
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk")
}

/// Helper entrypoint invoked by child subprocesses via `current_exe() --exact permit_worker_helper`.
/// Does nothing when run directly by `cargo test` without `RDX_BG_PERMIT_HELPER_MODE`.
#[test]
fn permit_worker_helper() {
    let Ok(mode) = std::env::var("RDX_BG_PERMIT_HELPER_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var("RDX_BG_PERMIT_ROOT").expect("RDX_BG_PERMIT_ROOT"));
    let max_permits: usize = std::env::var("RDX_BG_PERMIT_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let pool = PermitPool::in_sessions_root(&root, max_permits);

    match mode.as_str() {
        "hold_until_killed" => {
            let deadline = Instant::now() + Duration::from_secs(5);
            let permit = loop {
                if let Some(permit) = pool.try_acquire(std::process::id() as usize) {
                    break permit;
                }
                assert!(Instant::now() < deadline, "failed to acquire permit");
                thread::sleep(Duration::from_millis(10));
            };
            println!("\nACQUIRED slot={}", permit.slot());
            let _ = std::io::stdout().flush();
            // Hold lock until parent terminates us (or timeout safety net).
            thread::sleep(Duration::from_secs(30));
            drop(permit);
        }
        "fair_quanta" => {
            let worker_id = std::env::var("RDX_BG_WORKER_ID").unwrap_or_else(|_| "0".into());
            let target_quanta: usize = std::env::var("RDX_BG_TARGET_QUANTA")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(4);
            let log_path = PathBuf::from(std::env::var("RDX_BG_LOG_FILE").expect("log file"));
            let mut hint = worker_id.parse::<usize>().unwrap_or(0);
            let mut completed = 0usize;
            let deadline = Instant::now() + Duration::from_secs(15);

            while completed < target_quanta && Instant::now() < deadline {
                if let Some(permit) = pool.try_acquire(hint) {
                    hint = hint.wrapping_add(1);
                    let active_now = pool.active_permit_count();
                    assert!(
                        active_now <= max_permits,
                        "concurrent permits {active_now} exceeded cap {max_permits}"
                    );
                    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path)
                    {
                        let _ = writeln!(
                            f,
                            "worker={worker_id} slot={} active={active_now}",
                            permit.slot()
                        );
                    }
                    // Hold one short quantum, then release and yield fairly.
                    thread::sleep(Duration::from_millis(35));
                    drop(permit);
                    completed += 1;
                    thread::sleep(Duration::from_millis(25));
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            assert_eq!(
                completed, target_quanta,
                "worker {worker_id} starved before completing {target_quanta} quanta"
            );
        }
        other => panic!("unknown helper mode: {other}"),
    }
}

fn spawn_helper(mode: &str, root: &Path, extra_env: &[(&str, String)]) -> Child {
    let exe = std::env::current_exe().expect("test binary path");
    let mut cmd = Command::new(exe);
    cmd.arg("--exact")
        .arg("permit_worker_helper")
        .arg("--nocapture")
        .env("RDX_BG_PERMIT_HELPER_MODE", mode)
        .env("RDX_BG_PERMIT_ROOT", root)
        .env("RDX_BG_PERMIT_MAX", "2")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.spawn().expect("spawn permit worker helper")
}

#[test]
fn scenario_11_multiple_independent_processes_share_permits_fairly() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions_root = tmp.path().join("sessions");
    let worker_count = 4usize;
    let target_quanta = 4usize;

    let mut children = Vec::with_capacity(worker_count);
    for id in 0..worker_count {
        let worker_log = tmp.path().join(format!("quanta-{id}.log"));
        children.push(spawn_helper(
            "fair_quanta",
            &sessions_root,
            &[
                ("RDX_BG_WORKER_ID", id.to_string()),
                ("RDX_BG_TARGET_QUANTA", target_quanta.to_string()),
                ("RDX_BG_LOG_FILE", worker_log.to_string_lossy().into_owned()),
            ],
        ));
    }

    let pool = PermitPool::in_sessions_root(&sessions_root, 2);
    let mut max_observed_active = 0usize;
    let deadline = Instant::now() + Duration::from_secs(20);

    loop {
        max_observed_active = max_observed_active.max(pool.active_permit_count());
        assert!(
            max_observed_active <= 2,
            "observed {max_observed_active} concurrent permits > cap 2"
        );
        let mut all_done = true;
        for child in &mut children {
            if child.try_wait().unwrap().is_none() {
                all_done = false;
            }
        }
        if all_done {
            break;
        }
        if Instant::now() >= deadline {
            for child in &mut children {
                let _ = child.kill();
                let _ = child.wait();
            }
            panic!("multi-process permit test timed out");
        }
        thread::sleep(Duration::from_millis(10));
    }

    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "helper failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // All permits must be released once workers finish.
    assert_eq!(pool.active_permit_count(), 0);

    // Every one of the 4 independent processes must have completed all `target_quanta` rounds.
    for id in 0..worker_count {
        let worker_log = tmp.path().join(format!("quanta-{id}.log"));
        let log = fs::read_to_string(&worker_log).unwrap();
        let needle = format!("worker={id} ");
        let count = log.lines().filter(|line| line.starts_with(&needle)).count();
        assert_eq!(
            count, target_quanta,
            "expected worker {id} to complete {target_quanta} quanta, got {count}"
        );
    }
}

#[test]
fn scenario_12_forced_termination_releases_os_permit_automatically() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions_root = tmp.path().join("sessions");
    let pool = PermitPool::in_sessions_root(&sessions_root, 2);

    let mut c1 = spawn_helper("hold_until_killed", &sessions_root, &[]);
    let mut c2 = spawn_helper("hold_until_killed", &sessions_root, &[]);

    let wait_ready = |child: &mut Child| {
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "helper exited before printing ACQUIRED slot=");
            if line.contains("ACQUIRED slot=") {
                return;
            }
        }
    };
    wait_ready(&mut c1);
    wait_ready(&mut c2);

    // Both permit slots are now held by live processes; a 3rd acquire must fail non-blockingly.
    assert_eq!(pool.active_permit_count(), 2);
    assert!(pool.try_acquire(0).is_none());

    // Forcefully kill child 1 (SIGKILL on Unix / TerminateProcess on Windows) and reap it.
    c1.kill().unwrap();
    let _ = c1.wait().unwrap();

    // OS must immediately release child 1's file lock without manual intervention.
    let recovered = pool
        .try_acquire(0)
        .expect("permit slot must recover immediately after forced termination");
    assert_eq!(pool.active_permit_count(), 2); // child 2 + our recovered permit
    drop(recovered);
    assert_eq!(pool.active_permit_count(), 1); // only child 2 remains

    // Clean up child 2 and confirm both slots are free.
    c2.kill().unwrap();
    let _ = c2.wait().unwrap();
    assert_eq!(pool.active_permit_count(), 0);
}

#[test]
fn cli_and_headless_mcp_do_not_start_background_indexing() {
    let tmp = tempfile::tempdir().unwrap();
    let isolated_tmp = tmp.path().join("tmp");
    let isolated_home = tmp.path().join("home");
    fs::create_dir_all(&isolated_tmp).unwrap();
    fs::create_dir_all(&isolated_home).unwrap();

    // 1. Short-lived CLI command (--list) must not create background indexing permits.
    let status = Command::new(env!("CARGO_BIN_EXE_rdx"))
        .arg("--list")
        .arg(fixture_apk())
        .env("TMPDIR", &isolated_tmp)
        .env("TMP", &isolated_tmp)
        .env("TEMP", &isolated_tmp)
        .env("HOME", &isolated_home)
        .env("USERPROFILE", &isolated_home)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let permits_dir = PermitPool::in_sessions_root(&isolated_tmp.join("rdx-sessions"), 2)
        .dir()
        .to_path_buf();
    assert!(
        !permits_dir.exists(),
        "CLI --list must not acquire background indexing permits"
    );

    // 2. Headless MCP open_apk must remain on-demand (no background indexing permits created).
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_rdx"))
        .arg("mcp")
        .env("TMPDIR", &isolated_tmp)
        .env("TMP", &isolated_tmp)
        .env("TEMP", &isolated_tmp)
        .env("HOME", &isolated_home)
        .env("USERPROFILE", &isolated_home)
        .env("XDG_RUNTIME_DIR", &isolated_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = mcp.stdin.take().unwrap();
    let mut stdout = BufReader::new(mcp.stdout.take().unwrap());

    let send_recv = |stdin: &mut std::process::ChildStdin,
                     stdout: &mut BufReader<std::process::ChildStdout>,
                     id: u64,
                     req: Value|
     -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        loop {
            let mut line = String::new();
            let n = stdout.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF from rdx mcp");
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg["id"] == id {
                return msg;
            }
        }
    };

    let init = send_recv(
        &mut stdin,
        &mut stdout,
        1,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "bg-test", "version": "1.0" }
            }
        }),
    );
    assert!(init.get("result").is_some());

    let opened = send_recv(
        &mut stdin,
        &mut stdout,
        2,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "open_apk",
                "arguments": { "path": fixture_apk().to_string_lossy() }
            }
        }),
    );
    assert!(
        opened["result"]["isError"] != true,
        "open_apk failed: {opened}"
    );
    thread::sleep(Duration::from_millis(200));

    assert!(
        !permits_dir.exists(),
        "headless MCP must remain on-demand without background indexing"
    );

    drop(stdin);
    let exit = mcp.wait().unwrap();
    assert!(exit.success());
}

#[cfg(unix)]
fn process_cpu_ms() -> f64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return 0.0;
    }
    let user_ms = usage.ru_utime.tv_sec as f64 * 1000.0 + usage.ru_utime.tv_usec as f64 / 1000.0;
    let sys_ms = usage.ru_stime.tv_sec as f64 * 1000.0 + usage.ru_stime.tv_usec as f64 / 1000.0;
    user_ms + sys_ms
}

#[cfg(not(unix))]
fn process_cpu_ms() -> f64 {
    0.0
}

fn build_benchmark_dex(app_classes: usize, std_classes: usize) -> Vec<u8> {
    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn push_uleb128(bytes: &mut Vec<u8>, mut value: u32) {
        loop {
            let next = (value & 0x7f) as u8;
            value >>= 7;
            bytes.push(next | if value != 0 { 0x80 } else { 0 });
            if value == 0 {
                break;
            }
        }
    }
    fn align4(bytes: &mut Vec<u8>) {
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }

    let mut class_descs: Vec<String> = Vec::with_capacity(app_classes + std_classes);
    for i in 0..std_classes {
        class_descs.push(format!("Landroidx/core/Lib{i:04};"));
    }
    for i in 0..app_classes {
        class_descs.push(format!("Lcom/example/app/Bench{i:04};"));
    }
    class_descs.sort();

    let mut strings: Vec<String> = Vec::with_capacity(class_descs.len() + 6);
    strings.push("L".into());
    strings.push("Ljava/lang/Object;".into());
    strings.push("Ljava/lang/String;".into());
    strings.extend(class_descs.iter().cloned());
    strings.push("compute".into());
    strings.push("bench_needle_token".into());
    strings.sort();
    strings.dedup();

    let str_idx = |s: &str| strings.binary_search_by(|v| v.as_str().cmp(s)).unwrap() as u32;
    let mut type_strings: Vec<u32> = Vec::with_capacity(class_descs.len() + 2);
    type_strings.push(str_idx("Ljava/lang/Object;"));
    type_strings.push(str_idx("Ljava/lang/String;"));
    for desc in &class_descs {
        type_strings.push(str_idx(desc));
    }
    type_strings.sort();
    type_strings.dedup();

    let type_idx = |s: &str| {
        let sid = str_idx(s);
        type_strings.binary_search(&sid).unwrap() as u32
    };
    let obj_type = type_idx("Ljava/lang/Object;");
    let str_type = type_idx("Ljava/lang/String;");
    let method_name = str_idx("compute");
    let needle_str = str_idx("bench_needle_token");
    let mut method_classes: Vec<u32> = class_descs.iter().map(|d| type_idx(d)).collect();
    method_classes.sort();

    let strings_offset = 112usize;
    let types_offset = strings_offset + strings.len() * 4;
    let proto_offset = types_offset + type_strings.len() * 4;
    let method_offset = proto_offset + 12;
    let class_offset = method_offset + method_classes.len() * 8;
    let data_start = class_offset + method_classes.len() * 32;

    let mut bytes = vec![0u8; data_start];
    bytes[..8].copy_from_slice(b"dex\n039\0");
    put_u32(&mut bytes, 36, 112);
    put_u32(&mut bytes, 40, 0x1234_5678);
    for (header, count, offset) in [
        (56, strings.len(), strings_offset),
        (64, type_strings.len(), types_offset),
        (72, 1, proto_offset),
        (80, 0, 0),
        (88, method_classes.len(), method_offset),
        (96, method_classes.len(), class_offset),
    ] {
        put_u32(&mut bytes, header, count as u32);
        put_u32(
            &mut bytes,
            header + 4,
            if count == 0 { 0 } else { offset as u32 },
        );
    }
    put_u32(&mut bytes, 108, data_start as u32);

    for (i, s) in strings.iter().enumerate() {
        let off = bytes.len() as u32;
        put_u32(&mut bytes, strings_offset + i * 4, off);
        push_uleb128(&mut bytes, s.len() as u32);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
    }
    for (i, &sid) in type_strings.iter().enumerate() {
        put_u32(&mut bytes, types_offset + i * 4, sid);
    }
    put_u32(&mut bytes, proto_offset, str_idx("L"));
    put_u32(&mut bytes, proto_offset + 4, str_type);
    put_u32(&mut bytes, proto_offset + 8, 0);
    for (i, &cid) in method_classes.iter().enumerate() {
        let p = method_offset + i * 8;
        bytes[p..p + 2].copy_from_slice(&(cid as u16).to_le_bytes());
        bytes[p + 2..p + 4].copy_from_slice(&0u16.to_le_bytes());
        put_u32(&mut bytes, p + 4, method_name);
    }
    for (i, &cid) in method_classes.iter().enumerate() {
        align4(&mut bytes);
        let code_off = bytes.len() as u32;
        for w in [1u16, 0, 0, 0] {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        for u in [
            0x001bu16,
            (needle_str & 0xffff) as u16,
            (needle_str >> 16) as u16,
            0x0011u16,
        ] {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let class_data_off = bytes.len() as u32;
        bytes.extend_from_slice(&[0, 0, 1, 0]);
        push_uleb128(&mut bytes, i as u32);
        push_uleb128(&mut bytes, 0x0009);
        push_uleb128(&mut bytes, code_off);
        let cp = class_offset + i * 32;
        put_u32(&mut bytes, cp, cid);
        put_u32(&mut bytes, cp + 4, 0x0001);
        put_u32(&mut bytes, cp + 8, obj_type);
        put_u32(&mut bytes, cp + 12, 0);
        put_u32(&mut bytes, cp + 16, u32::MAX);
        put_u32(&mut bytes, cp + 20, 0);
        put_u32(&mut bytes, cp + 24, class_data_off);
        put_u32(&mut bytes, cp + 28, 0);
    }
    let len = bytes.len() as u32;
    put_u32(&mut bytes, 32, len);
    put_u32(&mut bytes, 104, len - data_start as u32);
    bytes
}

#[test]
#[ignore = "Performance benchmark (run explicitly with --ignored --nocapture)"]
fn benchmark_synthetic_fixture() {
    use rdx::background_index::{BackgroundIndexConfig, BackgroundIndexer, process_memory_bytes};
    use rdx::engine::{DecompilerEngine, NativeEngine};
    use rdx::search::{
        CompiledQuery, ScanOptions, SearchCache, SearchQuery, run_search_interactive,
    };
    use std::sync::atomic::AtomicBool;

    let tmp = tempfile::tempdir().unwrap();
    let dex_path = tmp.path().join("bench_2000.dex");
    fs::write(&dex_path, build_benchmark_dex(1500, 500)).unwrap();

    let query = CompiledQuery::new(SearchQuery {
        text: "bench_needle_token".into(),
        excluded_packages: vec![],
        ..Default::default()
    })
    .unwrap();

    // 1. Init time (background indexing disabled) + empty-cache first search baseline.
    let t0 = Instant::now();
    let mut base_engine = NativeEngine::start().unwrap();
    let base_project = base_engine.open(&dex_path).unwrap();
    let init_disabled = t0.elapsed();
    assert_eq!(base_project.classes.len(), 2000);

    let mut base_cache = SearchCache::default();
    let cancel = AtomicBool::new(false);
    let t_empty = Instant::now();
    let empty_summary = run_search_interactive(
        &mut base_engine,
        &mut base_cache,
        1,
        &base_project.classes,
        None,
        &query,
        &cancel,
        |_| {},
        |_, _| {},
        &ScanOptions::default(),
    );
    let empty_search_ms = t_empty.elapsed().as_secs_f64() * 1000.0;
    let empty_renders = base_engine.search_index().renders();
    assert_eq!(empty_summary.hits, 2000);

    // 2. Init time with background indexing enabled (async startup, zero sync renders).
    let permits_root = tmp.path().join("sessions");
    let t1 = Instant::now();
    let mut bg_engine = NativeEngine::start().unwrap();
    let bg_project = bg_engine.open(&dex_path).unwrap();
    let cfg = BackgroundIndexConfig {
        enabled: true,
        permits_root: Some(permits_root.clone()),
        ..Default::default()
    };
    let cpu_before_bg = process_cpu_ms();
    let rss_before = process_memory_bytes().unwrap_or(0);
    let indexer = BackgroundIndexer::start(&bg_engine, bg_project.classes.clone(), 1, cfg, None);
    let init_enabled = t1.elapsed();
    let sync_renders_at_init = bg_engine.search_index().renders();

    // 3. Interactive class-opening latency while background indexing is active.
    let mut interactive_latencies_ms = Vec::new();
    let mut interactive_engine = bg_engine.clone();
    for i in (0..2000).step_by(100) {
        let ts = Instant::now();
        let code = interactive_engine
            .decompile_shared(&bg_project.classes[i])
            .unwrap();
        assert!(code.source.contains("bench_needle_token"));
        interactive_latencies_ms.push(ts.elapsed().as_secs_f64() * 1000.0);
    }
    interactive_latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let interactive_median_ms = interactive_latencies_ms[interactive_latencies_ms.len() / 2];
    let interactive_max_ms = *interactive_latencies_ms.last().unwrap();

    // 4. Wait for full completion, measure CPU, RSS, disk-cache bytes, and fully cached search.
    assert!(indexer.wait_finished(Duration::from_secs(60)));
    let cpu_bg_delta_ms = process_cpu_ms() - cpu_before_bg;
    let rss_after = process_memory_bytes().unwrap_or(0);
    let snap = indexer.snapshot();
    let (_, cached_payloads, metadata_bytes, disk_bytes) = bg_engine.search_index().stats();
    let total_renders_full = bg_engine.search_index().renders();
    let duplicate_renders = total_renders_full.saturating_sub(bg_project.classes.len() as u64);

    let mut full_cache = SearchCache::default();
    let t_full = Instant::now();
    let full_summary = run_search_interactive(
        &mut bg_engine,
        &mut full_cache,
        1,
        &bg_project.classes,
        None,
        &query,
        &cancel,
        |_| {},
        |_, _| {},
        &ScanOptions::default(),
    );
    let full_search_ms = t_full.elapsed().as_secs_f64() * 1000.0;
    let full_search_delta_renders = bg_engine.search_index().renders() - total_renders_full;
    assert_eq!(full_summary.hits, 2000);
    assert_eq!(full_search_delta_renders, 0);

    // 5. Partial (~50%) background indexing search benchmark.
    let mut partial_engine = NativeEngine::start().unwrap();
    let partial_project = partial_engine.open(&dex_path).unwrap();
    let partial_subset = partial_project.classes[..1000].to_vec();
    let partial_indexer = BackgroundIndexer::start(
        &partial_engine,
        partial_subset,
        2,
        BackgroundIndexConfig {
            enabled: true,
            permits_root: Some(permits_root),
            ..Default::default()
        },
        None,
    );
    assert!(partial_indexer.wait_finished(Duration::from_secs(60)));
    let renders_before_partial_search = partial_engine.search_index().renders();
    let mut partial_cache = SearchCache::default();
    let t_partial = Instant::now();
    let partial_summary = run_search_interactive(
        &mut partial_engine,
        &mut partial_cache,
        2,
        &partial_project.classes,
        None,
        &query,
        &cancel,
        |_| {},
        |_, _| {},
        &ScanOptions::default(),
    );
    let partial_search_ms = t_partial.elapsed().as_secs_f64() * 1000.0;
    let partial_search_delta_renders =
        partial_engine.search_index().renders() - renders_before_partial_search;
    assert_eq!(partial_summary.hits, 2000);

    // 6. Verify zero sustained background CPU after completion.
    let cpu_idle_start = process_cpu_ms();
    thread::sleep(Duration::from_millis(300));
    let cpu_idle_delta_ms = process_cpu_ms() - cpu_idle_start;

    println!("=== SYNTHETIC 2,000-CLASS BENCHMARK ===");
    println!(
        "init_disabled_ms: {:.2}",
        init_disabled.as_secs_f64() * 1000.0
    );
    println!(
        "init_enabled_ms: {:.2}",
        init_enabled.as_secs_f64() * 1000.0
    );
    println!("sync_renders_at_init: {sync_renders_at_init}");
    println!("interactive_open_median_ms: {interactive_median_ms:.3}");
    println!("interactive_open_max_ms: {interactive_max_ms:.3}");
    println!("empty_cache_search_ms: {empty_search_ms:.2} (renders={empty_renders})");
    println!(
        "partial_50pct_search_ms: {partial_search_ms:.2} (delta_renders={partial_search_delta_renders})"
    );
    println!(
        "full_cached_search_ms: {full_search_ms:.2} (delta_renders={full_search_delta_renders})"
    );
    println!(
        "bg_indexed: {}/{} (rendered_by_bg={}, duplicate_renders={duplicate_renders})",
        snap.indexed, snap.total, snap.rendered_by_background
    );
    println!(
        "disk_cache_bytes: {disk_bytes} (metadata_bytes={metadata_bytes}, payloads={cached_payloads})"
    );
    println!(
        "rss_before_mb: {:.1}, rss_after_mb: {:.1}",
        rss_before as f64 / (1024.0 * 1024.0),
        rss_after as f64 / (1024.0 * 1024.0)
    );
    println!(
        "cpu_bg_delta_ms: {cpu_bg_delta_ms:.1}, cpu_post_complete_300ms: {cpu_idle_delta_ms:.2}"
    );
}

#[test]
#[ignore = "Bounded Instagram APK benchmark (run sequentially with --ignored --nocapture)"]
fn benchmark_instagram_apk_bounded() {
    use rdx::background_index::{BackgroundIndexConfig, BackgroundIndexer, process_memory_bytes};
    use rdx::engine::NativeEngine;
    use rdx::load_limits::LoadLimits;
    use rdx::search::{
        CompiledQuery, ScanOptions, SearchCache, SearchQuery, run_search_interactive,
    };
    use std::sync::atomic::AtomicBool;

    let apk = Path::new("/Users/ch0pin/Desktop/BugBounty/mango-db/com.instagram.android.apk");
    if !apk.is_file() {
        println!("SKIP: Instagram APK not present at {}", apk.display());
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let permits_root = tmp.path().join("sessions");

    // 1. APK initialization time (disabled baseline).
    let t_disabled = Instant::now();
    let mut eng_disabled = NativeEngine::start().unwrap();
    let proj_disabled = eng_disabled
        .open_with_limits(apk, LoadLimits::Large)
        .unwrap();
    let init_disabled_s = t_disabled.elapsed().as_secs_f64();
    let total_classes = proj_disabled.classes.len();
    drop(eng_disabled);

    // 2. APK initialization time with background indexing enabled.
    let rss_before_open = process_memory_bytes().unwrap_or(0);
    let t_enabled = Instant::now();
    let mut engine = NativeEngine::start().unwrap();
    let project = engine.open_with_limits(apk, LoadLimits::Large).unwrap();
    let indexer = BackgroundIndexer::start(
        &engine,
        project.classes.clone(),
        1,
        BackgroundIndexConfig {
            enabled: true,
            permits_root: Some(permits_root),
            ..Default::default()
        },
        None,
    );
    let init_enabled_s = t_enabled.elapsed().as_secs_f64();
    let sync_renders = engine.search_index().renders();
    let rss_after_open = process_memory_bytes().unwrap_or(0);

    // 3. Let background indexing run for a bounded 8-second window.
    let cpu_start = process_cpu_ms();
    thread::sleep(Duration::from_secs(8));
    let cpu_window_ms = process_cpu_ms() - cpu_start;
    let snap_after_window = indexer.snapshot();
    let (_, cached_payloads, metadata_bytes, disk_bytes) = engine.search_index().stats();
    let rss_after_bg = process_memory_bytes().unwrap_or(0);

    // 4. Measure interactive class-opening latency (10 classes) during active background indexing.
    let mut latencies_ms = Vec::new();
    let mut interactive_engine = engine.clone();
    let stride = (project.classes.len() / 12).max(1);
    for i in (0..project.classes.len()).step_by(stride).take(10) {
        let ts = Instant::now();
        let _ = interactive_engine.decompile_shared(&project.classes[i]);
        latencies_ms.push(ts.elapsed().as_secs_f64() * 1000.0);
    }
    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let median_open_ms = latencies_ms[latencies_ms.len() / 2];
    let max_open_ms = *latencies_ms.last().unwrap();

    // 5. Measure bounded search over the first 2,000 app-ordered classes (partially cached vs cold).
    let sample_classes: Vec<String> = project
        .classes
        .iter()
        .filter(|c| engine.search_index().has_complete_class(c))
        .take(500)
        .cloned()
        .collect();
    let query = CompiledQuery::new(SearchQuery {
        text: "return".into(),
        excluded_packages: vec![],
        ..Default::default()
    })
    .unwrap();
    let cancel = AtomicBool::new(false);
    let mut cache = SearchCache::default();
    let renders_before_cached_search = engine.search_index().renders();
    let t_cached_search = Instant::now();
    let cached_summary = run_search_interactive(
        &mut engine,
        &mut cache,
        1,
        &sample_classes,
        None,
        &query,
        &cancel,
        |_| {},
        |_, _| {},
        &ScanOptions::default(),
    );
    let cached_search_ms = t_cached_search.elapsed().as_secs_f64() * 1000.0;
    let cached_search_delta_renders =
        engine.search_index().renders() - renders_before_cached_search;

    // 6. Stop background indexer and verify bounded shutdown.
    let t_stop = Instant::now();
    indexer.stop();
    let stop_ms = t_stop.elapsed().as_secs_f64() * 1000.0;
    let rss_peak = process_memory_bytes().unwrap_or(0).max(rss_after_bg);

    println!("=== BOUNDED INSTAGRAM APK BENCHMARK ===");
    println!("total_classes: {total_classes}");
    println!("init_disabled_s: {init_disabled_s:.3}");
    println!("init_enabled_s: {init_enabled_s:.3} (sync_renders_at_init={sync_renders})");
    println!(
        "bg_8s_window: indexed={} failed={} skipped={} payloads={} disk_mb={:.2} metadata_mb={:.2} cpu_ms={:.0}",
        snap_after_window.indexed,
        snap_after_window.failed,
        snap_after_window.skipped,
        cached_payloads,
        disk_bytes as f64 / (1024.0 * 1024.0),
        metadata_bytes as f64 / (1024.0 * 1024.0),
        cpu_window_ms
    );
    println!("interactive_open_during_bg: median_ms={median_open_ms:.2} max_ms={max_open_ms:.2}");
    println!(
        "cached_subset_search ({} classes): {:.2} ms, hits={}, delta_renders={cached_search_delta_renders}",
        sample_classes.len(),
        cached_search_ms,
        cached_summary.hits
    );
    println!(
        "rss_mb: before_open={:.1} after_open={:.1} after_8s_bg={:.1} peak={:.1}",
        rss_before_open as f64 / (1024.0 * 1024.0),
        rss_after_open as f64 / (1024.0 * 1024.0),
        rss_after_bg as f64 / (1024.0 * 1024.0),
        rss_peak as f64 / (1024.0 * 1024.0)
    );
    println!("stop_ms: {stop_ms:.2} (finished={})", indexer.is_finished());
}
