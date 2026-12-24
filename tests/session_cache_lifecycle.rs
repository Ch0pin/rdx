use rdx::session_cache::{CacheCategory, SessionManager, SessionMode, is_valid_session_id};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, Instant},
};

fn fixture_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk")
}

#[cfg(unix)]
#[test]
fn blocked_cli_exits_on_the_first_signal() {
    use std::os::unix::process::ExitStatusExt;

    // Opening a FIFO without a writer keeps --list in input loading. A
    // handler that merely sets the cancellation flag would leave it stuck.
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("waiting.apk");
    assert!(
        Command::new("mkfifo")
            .arg(&input)
            .status()
            .unwrap()
            .success()
    );
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rdx"))
            .arg("--list")
            .arg(&input)
            .env("TMPDIR", tmp.path())
            .env("HOME", tmp.path())
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(500));
        assert!(
            child.try_wait().unwrap().is_none(),
            "expected blocked --list"
        );
        // SAFETY: this is our own child, which has not been reaped.
        let sent = unsafe { libc::kill(child.id() as libc::pid_t, signal) };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(status.signal(), Some(signal));
                break;
            }
            if sent != 0 || Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("--list did not exit on first signal {signal}");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn spawn(isolated_tmp: &Path, isolated_home: &Path) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rdx"));
        cmd.arg("mcp")
            .env("TMPDIR", isolated_tmp)
            .env("TMP", isolated_tmp)
            .env("TEMP", isolated_tmp)
            .env("HOME", isolated_home)
            .env("USERPROFILE", isolated_home)
            .env("XDG_RUNTIME_DIR", isolated_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut client = Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        };
        client.initialize();
        client
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    fn read_response(&mut self, id: u64) -> Value {
        loop {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF from rdx mcp");
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg["id"] == id {
                return msg;
            }
        }
    }

    fn initialize(&mut self) {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "session-cache-test", "version": "1.0"}
            }
        }));
        let reply = self.read_response(id);
        assert!(reply.get("result").is_some(), "init failed: {reply}");
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }));
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args}
        }));
        let reply = self.read_response(id);
        assert_eq!(
            reply["result"]["isError"], false,
            "tool {name} returned error: {reply}"
        );
        reply["result"]["structuredContent"].clone()
    }

    fn open_headless(&mut self, request_key: &str) -> (String, String) {
        let opened = self.call(
            "open_apk",
            json!({
                "path": fixture_apk(),
                "headless": true,
                "request_key": request_key
            }),
        );
        let instance_id = opened["instance_id"].as_str().unwrap().to_owned();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let info = self.call("get_instance_info", json!({"instance_id": instance_id}));
            if info["state"] == "Running" {
                let project_id = info["project_id"].as_str().unwrap().to_owned();
                return (instance_id, project_id);
            }
            assert!(
                Instant::now() < deadline,
                "headless instance failed to start: {info}"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn close_eof(mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "rdx mcp exited non-zero: {status}");
                return;
            }
            assert!(Instant::now() < deadline, "rdx mcp did not exit on EOF");
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn kill_forcefully(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn session_dirs(sessions_root: &Path) -> Vec<PathBuf> {
    if !sessions_root.exists() {
        return Vec::new();
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(sessions_root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_valid_session_id)
        })
        .collect();
    dirs.sort();
    dirs
}

#[test]
fn forced_termination_releases_os_lock_and_next_recovery_removes_abandoned_session() {
    let isolated_tmp = tempfile::tempdir().unwrap();
    let isolated_home = tempfile::tempdir().unwrap();
    let sessions_root = isolated_tmp.path().join("rdx-sessions");

    let mut client = McpClient::spawn(isolated_tmp.path(), isolated_home.path());
    let (instance_id, project_id) = client.open_headless("kill-test-1");

    // Populate search index, invoke index, and a background source-search spool inside the session.
    let search_res = client.call(
        "search_code",
        json!({
            "instance_id": instance_id,
            "project_id": project_id,
            "query": "doubleValue"
        }),
    );
    assert!(!search_res["data"]["items"].as_array().unwrap().is_empty());

    let graph_res = client.call(
        "get_call_graph",
        json!({
            "instance_id": instance_id,
            "project_id": project_id,
            "method_id": "sample.Target.doubleValue(I)I",
            "direction": "callers"
        }),
    );
    assert!(!graph_res["data"]["edges"].as_array().unwrap().is_empty());

    let job = client.call(
        "start_source_search",
        json!({
            "instance_id": instance_id,
            "project_id": project_id,
            "query": "doubleValue"
        }),
    );
    let job_id = job["data"]["job_id"].as_str().unwrap().to_owned();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st = client.call(
            "get_source_search_status",
            json!({"instance_id": instance_id, "project_id": project_id, "job_id": job_id}),
        );
        if st["data"]["status"] == "complete" {
            break;
        }
        assert!(Instant::now() < deadline, "source job stuck: {st}");
        thread::sleep(Duration::from_millis(25));
    }

    let before_kill = session_dirs(&sessions_root);
    assert_eq!(
        before_kill.len(),
        1,
        "expected 1 session dir: {before_kill:?}"
    );
    let abandoned_dir = before_kill[0].clone();
    assert!(abandoned_dir.join("search").is_dir());
    assert!(abandoned_dir.join("invokes").is_dir());
    assert!(abandoned_dir.join("source-search").is_dir());

    // Forcefully kill the process (SIGKILL / TerminateProcess) — no Rust Drop runs.
    client.kill_forcefully();
    assert!(
        abandoned_dir.exists(),
        "abandoned dir should remain after SIGKILL"
    );

    // Launching a new RDX MCP process triggers startup recovery off-thread and removes it.
    let recovery_client = McpClient::spawn(isolated_tmp.path(), isolated_home.path());
    let deadline = Instant::now() + Duration::from_secs(10);
    while abandoned_dir.exists() {
        assert!(
            Instant::now() < deadline,
            "startup recovery did not remove abandoned session {}",
            abandoned_dir.display()
        );
        thread::sleep(Duration::from_millis(25));
    }
    recovery_client.close_eof();
}

#[test]
fn concurrent_rdx_mcp_instances_preserve_each_others_caches_and_clean_abandoned() {
    let isolated_tmp = tempfile::tempdir().unwrap();
    let isolated_home1 = tempfile::tempdir().unwrap();
    let isolated_home2 = tempfile::tempdir().unwrap();
    let sessions_root = isolated_tmp.path().join("rdx-sessions");

    // Pre-create one abandoned session in the isolated root.
    let pre_abandoned = {
        let mgr = SessionManager::new_in(sessions_root.clone(), SessionMode::Gui);
        let d = mgr.allocate_dir(CacheCategory::Search).unwrap();
        fs::write(d.join("stale.pack"), vec![b'S'; 1024]).unwrap();
        mgr.session_dir().unwrap()
    };
    assert!(pre_abandoned.exists());

    // Instance 1 starts, opens navigation.apk, populates search + invoke caches.
    let mut c1 = McpClient::spawn(isolated_tmp.path(), isolated_home1.path());
    let (inst1, proj1) = c1.open_headless("concurrent-1");
    let first_page = c1.call(
        "search_code",
        json!({
            "instance_id": inst1,
            "project_id": proj1,
            "query": "doubleValue",
            "limit": 1
        }),
    );
    assert_eq!(first_page["data"]["items"].as_array().unwrap().len(), 1);
    let cursor = first_page["data"]["next_cursor"]
        .as_str()
        .map(str::to_owned);

    // Wait for instance 1's startup recovery to remove the abandoned session.
    let deadline = Instant::now() + Duration::from_secs(10);
    while pre_abandoned.exists() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    let dirs_after_1 = session_dirs(&sessions_root);
    assert_eq!(dirs_after_1.len(), 1);
    let c1_session = dirs_after_1[0].clone();

    // Instance 2 starts in the SAME isolated TMPDIR, opens the SAME APK, triggers recovery.
    let mut c2 = McpClient::spawn(isolated_tmp.path(), isolated_home2.path());
    let (inst2, proj2) = c2.open_headless("concurrent-2");
    let c2_search = c2.call(
        "search_code",
        json!({
            "instance_id": inst2,
            "project_id": proj2,
            "query": "doubleValue"
        }),
    );
    assert!(!c2_search["data"]["items"].as_array().unwrap().is_empty());

    // Both independent sessions must coexist intact.
    let dirs_both = session_dirs(&sessions_root);
    assert_eq!(
        dirs_both.len(),
        2,
        "expected 2 active sessions: {dirs_both:?}"
    );
    let c2_session = dirs_both
        .iter()
        .find(|p| *p != &c1_session)
        .unwrap()
        .clone();

    // Explicit recovery sweep from a third manager must preserve BOTH active sessions.
    let third = SessionManager::new_in(sessions_root.clone(), SessionMode::Cli);
    let report = third.recover_abandoned(&AtomicBool::new(false));
    assert_eq!(report.removed_sessions, 0);
    assert_eq!(report.active_skipped, 2);
    assert!(c1_session.exists());
    assert!(c2_session.exists());

    // Instance 2 exits cleanly -> removes ONLY its own session; Instance 1 keeps working & paginating!
    c2.close_eof();
    assert!(
        !c2_session.exists(),
        "instance 2 normal shutdown must remove its session"
    );
    assert!(
        c1_session.exists(),
        "instance 1 session must survive instance 2 shutdown"
    );

    if let Some(cur) = cursor {
        let second_page = c1.call(
            "search_code",
            json!({
                "instance_id": inst1,
                "project_id": proj1,
                "query": "doubleValue",
                "limit": 1,
                "resume_cursor": cur
            }),
        );
        assert!(second_page["data"]["items"].is_array());
    }

    // Instance 1 closes project and exits cleanly -> zero sessions left.
    c1.call(
        "close_project",
        json!({"instance_id": inst1, "project_id": proj1}),
    );
    c1.close_eof();
    assert!(!c1_session.exists());
    assert!(session_dirs(&sessions_root).is_empty());
}

#[test]
fn mcp_lifecycle_background_searches_headless_close_and_graceful_sigterm() {
    let isolated_tmp = tempfile::tempdir().unwrap();
    let isolated_home = tempfile::tempdir().unwrap();
    let sessions_root = isolated_tmp.path().join("rdx-sessions");

    let mut client = McpClient::spawn(isolated_tmp.path(), isolated_home.path());
    let (instance_id, project_id) = client.open_headless("lifecycle-1");

    // Background source search creates a spool under `<session>/source-search/`,
    // serves results, and releases its spool early on `release_source_search`.
    let started = client.call(
        "start_source_search",
        json!({
            "instance_id": instance_id,
            "project_id": project_id,
            "query": "compute"
        }),
    );
    let job_id = started["data"]["job_id"].as_str().unwrap().to_owned();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = client.call(
            "get_source_search_status",
            json!({"instance_id": instance_id, "project_id": project_id, "job_id": job_id}),
        );
        if status["data"]["status"] == "complete" {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(25));
    }
    let results = client.call(
        "get_source_search_results",
        json!({"instance_id": instance_id, "project_id": project_id, "job_id": job_id}),
    );
    assert!(!results["data"]["items"].as_array().unwrap().is_empty());

    let dirs = session_dirs(&sessions_root);
    assert_eq!(dirs.len(), 1);
    let session_dir = dirs[0].clone();

    client.call(
        "release_source_search",
        json!({"instance_id": instance_id, "project_id": project_id, "job_id": job_id}),
    );
    // Early job-level cleanup removes the spool subdirectory while session remains active.
    let deadline = Instant::now() + Duration::from_secs(5);
    while fs::read_dir(session_dir.join("source-search"))
        .map(|mut d| d.next().is_some())
        .unwrap_or(false)
    {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    assert!(session_dir.exists());

    // On Unix, send SIGTERM and verify graceful shutdown removes the session directory cleanly.
    #[cfg(unix)]
    {
        let pid = client.child.id() as libc::pid_t;
        unsafe {
            assert_eq!(libc::kill(pid, libc::SIGTERM), 0);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(_status) = client.child.try_wait().unwrap() {
                break;
            }
            assert!(Instant::now() < deadline, "rdx mcp did not exit on SIGTERM");
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !session_dir.exists(),
            "SIGTERM graceful shutdown should remove {}",
            session_dir.display()
        );
    }
    #[cfg(not(unix))]
    {
        client.close_eof();
        assert!(!session_dir.exists());
    }
}

#[cfg(unix)]
#[test]
fn exec_child_does_not_retain_session_lock_after_owner_drops() {
    let isolated_tmp = tempfile::tempdir().unwrap();
    let sessions_root = isolated_tmp.path().join("rdx-sessions");
    let mgr = SessionManager::new_in(sessions_root.clone(), SessionMode::Gui);
    let dir = mgr.ensure_initialized().unwrap();

    // Both commands are shell builtins. Signal that exec has completed, then
    // keep the same child alive until the parent closes the pipe.
    let ready = isolated_tmp.path().join("child-ready");
    let mut child = Command::new("/bin/sh")
        .args(["-c", r#": > "$1"; read -r line"#, "rdx-test"])
        .arg(&ready)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "child exited before ready"
        );
        assert!(Instant::now() < deadline, "child did not signal readiness");
        thread::sleep(Duration::from_millis(10));
    }
    drop(mgr);

    // Other tests can briefly hold a copy of the owner's descriptor between
    // fork and exec. Retry only that busy lock. A descriptor retained by our
    // child will stay locked throughout the entire observation period.
    let cleaner = SessionManager::new_in(sessions_root, SessionMode::Mcp);
    let deadline = Instant::now() + Duration::from_secs(5);
    let report = loop {
        let report = cleaner.recover_abandoned_startup(&AtomicBool::new(false));
        if report.active_skipped != 1
            || report.failures != 0
            || report.skipped_uncertain != 0
            || Instant::now() >= deadline
        {
            break report;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let still_running = child.try_wait().unwrap().is_none();
    drop(child.stdin.take());
    child.wait().unwrap();
    assert!(still_running, "child exited before recovery finished");

    assert_eq!(
        report.removed_sessions, 1,
        "child process inherited session.lock! report={report:?}"
    );
    assert!(!dir.exists());
}

#[test]
fn cleanup_overhead_benchmark_isolated_fixture() {
    let isolated_tmp = tempfile::tempdir().unwrap();
    let sessions_root = isolated_tmp.path().join("rdx-sessions");

    // 5 active sessions (with simulated large cache files) + 50 abandoned sessions.
    let active_sessions: Vec<_> = (0..5)
        .map(|i| {
            let mgr = SessionManager::new_in(sessions_root.clone(), SessionMode::Gui);
            let d = mgr.allocate_dir(CacheCategory::Search).unwrap();
            fs::write(d.join(format!("active-{i}.pack")), vec![b'A'; 64 * 1024]).unwrap();
            mgr
        })
        .collect();

    for i in 0..50 {
        let mgr = SessionManager::new_in(sessions_root.clone(), SessionMode::Mcp);
        let d = mgr.allocate_dir(CacheCategory::Search).unwrap();
        fs::write(d.join(format!("abandoned-{i}.pack")), vec![b'X'; 32 * 1024]).unwrap();
        let inv = mgr.allocate_dir(CacheCategory::Invokes).unwrap();
        fs::write(inv.join("shard-0.bin"), vec![b'Y'; 4 * 1024]).unwrap();
        // Drop without shutdown() -> abandoned.
    }

    let cleaner = SessionManager::new_in(sessions_root.clone(), SessionMode::Gui);
    let startup = cleaner.recover_abandoned_startup(&AtomicBool::new(false));
    assert_eq!(startup.removed_sessions, 50);
    assert_eq!(startup.active_skipped, 5);
    assert_eq!(startup.failures, 0);
    assert!(startup.reclaimed_bytes >= 50 * 36 * 1024);

    // Subsequent steady-state periodic sweep with 5 active, 0 abandoned sessions.
    let steady = cleaner.recover_abandoned(&AtomicBool::new(false));
    assert_eq!(steady.removed_sessions, 0);
    assert_eq!(steady.active_skipped, 5);
    assert_eq!(steady.failures, 0);

    eprintln!(
        "session_cleanup_benchmark: startup_50_abandoned_5_active_ms={:.2} reclaimed_bytes={} steady_5_active_0_abandoned_ms={:.2}",
        startup.duration.as_secs_f64() * 1000.0,
        startup.reclaimed_bytes,
        steady.duration.as_secs_f64() * 1000.0
    );

    for mgr in active_sessions {
        mgr.shutdown();
    }
}
