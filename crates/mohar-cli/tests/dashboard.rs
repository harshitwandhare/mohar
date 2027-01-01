//! `mohar dashboard` in front of a real daemon with a known log, over real sockets.
//!
//! The same run records the page and the `/api/log` answer the site's browser tests drive the four
//! views with (e2e/fixtures). Set MOHAR_WRITE_DASHBOARD_FIXTURE=1 to write them again.
#![allow(clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use mohar_core::{ChainVerifier, Receipt, parse_public_key};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_mohar");
const FIXTURE_PAGE: &str = "../../e2e/fixtures/dashboard-live.html";
const FIXTURE_LOG: &str = "../../e2e/fixtures/dashboard-live.json";

fn fresh_log(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mohar-dash-{name}-{}", std::process::id()));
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

/// A running `mohar` server that prints `listening on ...` first; stopped when dropped.
struct Server {
    child: Child,
    port: u16,
}

impl Server {
    fn start(dir: &Path, args: &[&str]) -> Self {
        let mut child = Command::new(BIN)
            .arg("--dir")
            .arg(dir)
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("listening line");
        let port = line
            .trim()
            .trim_end_matches('/')
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("no port in {line:?}"));
        Self { child, port }
    }

    fn daemon(dir: &Path) -> Self {
        Self::start(
            dir,
            &["daemon", "--addr", "127.0.0.1:0", "--exit-on-stdin-eof"],
        )
    }

    fn dashboard(dir: &Path, daemon: &str) -> Self {
        Self::start(
            dir,
            &["dashboard", "--addr", "127.0.0.1:0", "--daemon", daemon],
        )
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Send a raw request and return the status, the headers (lowercased names) and the body.
fn raw(port: u16, request: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("timeout");
    s.write_all(request.as_bytes()).expect("write");
    let mut out = Vec::new();
    s.read_to_end(&mut out).expect("read");
    let split = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http answer");
    let head = String::from_utf8(out[..split].to_vec()).expect("utf8 head");
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .expect("status");
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect();
    (status, headers, out[split + 4..].to_vec())
}

fn get(port: u16, path: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    raw(
        port,
        &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )
}

fn get_json(port: u16, path: &str) -> (u16, Value) {
    let (status, _, body) = get(port, path);
    (status, serde_json::from_slice(&body).expect("json body"))
}

fn post(port: u16, path: &str, body: &Value) -> Value {
    let text = body.to_string();
    let (status, _, out) = raw(
        port,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
            text.len()
        ),
    );
    let v: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(status, 200, "{path} {v}");
    v
}

fn ask(port: u16, agent: &str, tool: &str, target: &str, args: &str) -> Value {
    post(
        port,
        "/v1/decide",
        &json!({"agent": agent, "tool": tool, "target": target, "args_sha256": args.repeat(32)}),
    )
}

fn outcome(port: u16, seq: &Value, result: &str) {
    post(
        port,
        "/v1/outcome",
        &json!({"receipt_seq": seq, "verifier": "tests", "result": result, "evidence_sha256": "e1".repeat(32)}),
    );
}

fn answer(url: &str, act: &str, seq: &Value, by: &str, extra: &[&str]) {
    let out = Command::new(BIN)
        .args([act, &seq.to_string(), "--by", by, "--daemon", url, "--yes"])
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .expect("answer");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Docs edits go to the developer who delegated them, other edits and migrations to the owner. Names,
/// titles and the developer's team come from a SCIM export beside the log directory; the owner has no
/// department and no manager, so no team, and the app agent runs under no delegation.
fn policy(dir: &Path) -> Value {
    let export = json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "Resources": [
        {"id": "1", "userName": "user:dev-1", "displayName": "Sam Okafor", "title": "Developer",
         "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Docs"}},
        {"id": "2", "userName": "user:owner-1", "displayName": "Asha Rao", "title": "Engineering manager"}]});
    let name = format!(
        "{}-users.json",
        dir.file_name().and_then(|n| n.to_str()).expect("name")
    );
    std::fs::write(dir.parent().expect("root").join(&name), export.to_string()).expect("export");
    json!({"version": 1,
        "capabilities": {
            "fs.read": {"risk": "none", "reversible": true, "ceiling": 2},
            "fs.edit.docs": {"risk": "medium", "reversible": true, "ceiling": 2},
            "fs.edit.code": {"risk": "medium", "reversible": true, "ceiling": 2},
            "db.migrate": {"risk": "high", "reversible": false, "ceiling": 1}},
        "rules": [
            {"tools": ["Read"], "paths": ["**"], "capability": "fs.read"},
            {"tools": ["Edit"], "paths": ["docs/**"], "capability": "fs.edit.docs"},
            {"tools": ["Edit"], "paths": ["**"], "capability": "fs.edit.code"},
            {"tools": ["Bash"], "commands": ["migrate*"], "capability": "db.migrate"}],
        "people": {
            "owners": ["user:owner-1"],
            "directory": name,
            "members": {"user:dev-1": {"holds": ["fs.edit.docs"]}},
            "delegations": [{"agent": "agent:claude-code/docs-*", "from": "user:dev-1"}]}})
}

const DOCS: &str = "agent:claude-code/docs-writer";
const APP: &str = "agent:claude-code/app";

/// The known log: reads, an approved edit that passed its tests, one that failed them, a refusal
/// marked a mistake, and two questions still open.
fn known_log(port: u16, url: &str) {
    ask(port, DOCS, "Read", "README.md", "a1");
    for (target, args, result) in [("docs/a.md", "b2", "pass"), ("docs/c.md", "c3", "fail")] {
        let q = ask(port, DOCS, "Edit", target, args);
        assert_eq!(q["result"], "escalate");
        answer(url, "approve", &q["receipt_seq"], "user:dev-1", &[]);
        let ran = ask(port, DOCS, "Edit", target, args);
        assert_eq!(ran["result"], "allow", "{ran}");
        outcome(port, &ran["receipt_seq"], result);
    }
    let q = ask(port, DOCS, "Edit", "docs/b.md", "d4");
    answer(url, "refuse", &q["receipt_seq"], "user:dev-1", &["--wrong"]);
    ask(port, APP, "Read", "src/lib.rs", "e5");
    assert_eq!(
        ask(port, APP, "Edit", "src/a.rs", "f6")["result"],
        "escalate"
    );
    assert_eq!(
        ask(port, APP, "Bash", "migrate up", "a7")["result"],
        "escalate"
    );
}

/// What a receipt says, without the parts that differ between runs (times, keys, hashes).
fn shape(r: &Value) -> Value {
    json!([
        r["seq"],
        r["agent"]["id"],
        r["action"]["capability"],
        r["action"]["target"],
        r["decision"]["result"],
        r["decision"]["by"],
        r["decision"]["to"],
        r["person"]["act"],
        r["person"]["by"],
        r["verification"]["result"]
    ])
}

/// Every line hashes to the next one's `prev`, from the genesis, and every signature verifies.
fn check_lines(lines: &[String], key: &str) {
    let key = parse_public_key(key).expect("key");
    let mut chain = ChainVerifier::new(&key);
    let mut prev = format!("sha256:{}", "0".repeat(64));
    for line in lines {
        let r: Receipt = serde_json::from_str(line).expect("receipt");
        assert_eq!(r.prev, prev, "receipt {}", r.seq);
        chain.push(&r).expect("verifies");
        prev = format!("sha256:{}", hex(&Sha256::digest(line.as_bytes())));
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_dashboard_serves_the_live_log_checked_and_says_when_the_daemon_is_gone() {
    let dir = fresh_log("live");
    std::fs::write(dir.join("policy.json"), policy(&dir).to_string()).expect("policy");
    let daemon = Server::daemon(&dir);
    known_log(daemon.port, &daemon.url());
    let dash = Server::dashboard(&dir, &daemon.url());

    let (status, headers, page) = get(dash.port, "/");
    assert_eq!(status, 200);
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        header("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    let vercel: Value =
        serde_json::from_str(include_str!("../../../vercel.json")).expect("vercel.json");
    let csp = vercel["headers"][0]["headers"]
        .as_array()
        .expect("headers")
        .iter()
        .find(|h| h["key"] == "Content-Security-Policy")
        .and_then(|h| h["value"].as_str())
        .expect("csp");
    assert_eq!(header("content-security-policy").as_deref(), Some(csp));
    let page = String::from_utf8(page).expect("utf8");
    assert!(page.contains("<body data-source=\"live\">"));
    let (status, _, js) = get(dash.port, "/dashboard.js");
    assert_eq!(
        (status, js.as_slice()),
        (200, include_bytes!("../../../site/dashboard.js").as_slice())
    );

    let (status, log) = get_json(dash.port, "/api/log");
    assert_eq!(status, 200, "{log}");
    let lines: Vec<String> = serde_json::from_value(log["receipts"].clone()).expect("lines");
    assert_eq!(
        lines.len() as u64,
        log["log"]["receipts"].as_u64().expect("count")
    );
    assert_eq!(lines.len(), 14);
    check_lines(&lines, log["key"].as_str().expect("key"));
    let last: Value = serde_json::from_str(lines.last().expect("last")).expect("json");
    let last_hash = format!(
        "sha256:{}",
        hex(&Sha256::digest(lines.last().expect("last").as_bytes()))
    );
    assert_eq!(log["log"]["head"], json!(last_hash));
    assert_eq!(last["action"]["capability"], "db.migrate");
    let name = dir.file_name().and_then(|n| n.to_str()).expect("name");
    assert!(
        log["dir"].as_str().expect("dir").ends_with(name),
        "{}",
        log["dir"]
    );
    let docs = log["trust"]
        .as_array()
        .expect("trust")
        .iter()
        .find(|t| t["agent"] == DOCS && t["capability"] == "fs.edit.docs")
        .expect("docs standing");
    assert_eq!(
        (docs["passed"].as_u64(), docs["failed"].as_u64()),
        (Some(1), Some(2))
    );
    // Each standing says what kind of capability it is, so the page never shows a read as unearned.
    let standing = |agent: &str, cap: &str| {
        log["trust"]
            .as_array()
            .expect("trust")
            .iter()
            .find(|t| t["agent"] == agent && t["capability"] == cap)
            .cloned()
            .expect("standing")
    };
    let read = standing(APP, "fs.read");
    assert_eq!(
        (read["risk"].as_str(), read["reversible"].as_bool()),
        (Some("none"), Some(true))
    );
    let migrate = standing(APP, "db.migrate");
    assert_eq!(
        (
            migrate["risk"].as_str(),
            migrate["reversible"].as_bool(),
            migrate["ceiling"].as_u64()
        ),
        (Some("high"), Some(false), Some(1))
    );

    // Who is who comes from the directory through the daemon, and none of it is in a receipt.
    assert_eq!(
        log["people"],
        json!({"strict": false,
            "people": [
                {"id": "user:owner-1", "name": "Asha Rao", "title": "Engineering manager", "team": null},
                {"id": "user:dev-1", "name": "Sam Okafor", "title": "Developer", "team": "Docs"}],
            "agents": [{"id": APP, "runs_for": null}, {"id": DOCS, "runs_for": "user:dev-1"}]})
    );
    for line in &lines {
        for name in [
            "Sam Okafor",
            "Asha Rao",
            "Developer",
            "Engineering manager",
            "\"Docs\"",
        ] {
            assert!(!line.contains(name), "{name} in {line}");
        }
    }

    // The fixture the browser tests use is this page and an answer of this same scenario.
    if std::env::var_os("MOHAR_WRITE_DASHBOARD_FIXTURE").is_some() {
        std::fs::write(FIXTURE_PAGE, &page).expect("write page");
        std::fs::write(FIXTURE_LOG, format!("{log}\n")).expect("write log");
    }
    assert_eq!(
        std::fs::read_to_string(FIXTURE_PAGE)
            .expect("fixture page")
            .replace("\r\n", "\n"),
        page,
        "e2e/fixtures/dashboard-live.html is out of date: run with MOHAR_WRITE_DASHBOARD_FIXTURE=1"
    );
    let fixture: Value =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE_LOG).expect("fixture log"))
            .expect("json");
    let fixture_lines: Vec<String> =
        serde_json::from_value(fixture["receipts"].clone()).expect("lines");
    check_lines(&fixture_lines, fixture["key"].as_str().expect("key"));
    let fixture_shapes: Vec<Value> = fixture_lines
        .iter()
        .map(|l| shape(&serde_json::from_str(l).expect("json")))
        .collect();
    let shapes: Vec<Value> = lines
        .iter()
        .map(|l| shape(&serde_json::from_str(l).expect("json")))
        .collect();
    assert_eq!(
        fixture_shapes, shapes,
        "the fixture log is not this scenario's"
    );
    assert_eq!(
        fixture["people"], log["people"],
        "the fixture's people are not this scenario's"
    );

    // Only this server's own name is accepted, only GET, and only the pages it has.
    let evil = format!(
        "GET /api/log HTTP/1.1\r\nHost: evil.example:{}\r\n\r\n",
        dash.port
    );
    assert_eq!(raw(dash.port, &evil).0, 403);
    let none = "GET /api/log HTTP/1.1\r\n\r\n";
    assert_eq!(raw(dash.port, none).0, 403);
    let local = format!(
        "GET /api/log HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        dash.port
    );
    assert_eq!(raw(dash.port, &local).0, 200);
    let posted = format!(
        "POST /api/log HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\n\r\n",
        dash.port
    );
    assert_eq!(raw(dash.port, &posted).0, 405);
    assert_eq!(get(dash.port, "/../vercel.json").0, 404);
    assert_eq!(get(dash.port, "/api/log?x=1").0, 200);

    // With the daemon gone the answer is an error, never the last figures.
    drop(daemon);
    let (status, gone) = get_json(dash.port, "/api/log");
    assert_eq!(status, 502);
    assert!(gone["receipts"].is_null());
    assert!(
        gone["error"]
            .as_str()
            .expect("error")
            .contains("did not answer"),
        "{gone}"
    );
}

#[test]
fn receipts_signed_by_another_log_are_refused() {
    let dir = fresh_log("theirs");
    let other = fresh_log("mine");
    let daemon = Server::daemon(&dir);
    ask(daemon.port, DOCS, "Read", "README.md", "a1");
    // The dashboard holds the other log's public key, so nothing the daemon sends verifies.
    let dash = Server::dashboard(&other, &daemon.url());
    let (status, v) = get_json(dash.port, "/api/log");
    assert_eq!(status, 502);
    let msg = v["error"].as_str().expect("error");
    assert!(
        msg.contains("doesn't verify") && msg.contains("another log"),
        "{msg}"
    );
}

/// Run a command that must refuse to start. One that starts serving instead is killed after ten
/// seconds, so the test fails on its exit code and never hangs.
fn refused(cmd: &mut Command) -> std::process::Output {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while child.try_wait().expect("wait").is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = child.kill();
    child.wait_with_output().expect("output")
}

#[test]
fn an_empty_log_is_an_empty_list_and_only_loopback_is_served() {
    let dir = fresh_log("empty");
    let daemon = Server::daemon(&dir);
    let dash = Server::dashboard(&dir, &daemon.url());
    let (status, v) = get_json(dash.port, "/api/log");
    assert_eq!((status, v["receipts"].clone()), (200, json!([])));
    let out = refused(Command::new(BIN).arg("--dir").arg(&dir).args([
        "dashboard",
        "--addr",
        "0.0.0.0:0",
    ]));
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a loopback address"));
    let none = fresh_log("nokey");
    std::fs::remove_file(none.join("public.key")).expect("remove key");
    let out = refused(Command::new(BIN).arg("--dir").arg(&none).args([
        "dashboard",
        "--addr",
        "127.0.0.1:0",
    ]));
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("public.key"));
}

fn export_get(port: u16, query: &str, header: bool) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let extra = if header { "X-Mohar-Export: 1\r\n" } else { "" };
    raw(
        port,
        &format!("GET /api/export?{query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n"),
    )
}

fn checkpoints(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("checkpoints.jsonl")).map_or(0, |t| t.lines().count())
}

fn header<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn the_lead_downloads_an_export_that_verifies_on_its_own() {
    let dir = fresh_log("export");
    let daemon = Server::daemon(&dir);
    ask(daemon.port, DOCS, "Read", "README.md", "a1");
    ask(daemon.port, APP, "Read", "src/lib.rs", "b2");
    let dash = Server::dashboard(&dir, &daemon.url());
    let (_, log) = get_json(dash.port, "/api/log");
    let first: Value =
        serde_json::from_str(log["receipts"][0].as_str().expect("line")).expect("receipt");
    let day = first["ts"].as_str().expect("ts")[..10].to_string();
    let range = format!("from={day}&to={day}");

    // A plain GET, as a page elsewhere could make a browser send, gets nothing and writes nothing.
    let (status, _, _) = export_get(dash.port, &range, false);
    assert_eq!(status, 403);
    let (status, _, _) = raw(
        dash.port,
        &format!(
            "GET /api/export?{range} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Mohar-Export: yes\r\n\r\n",
            dash.port
        ),
    );
    assert_eq!(status, 403, "only the value the page sends counts");
    assert_eq!(checkpoints(&dir), 0);
    for bad in [
        format!("from={day}"),
        format!("from=../{day}&to={day}"),
        format!("{range}&to={day}"),
        format!("{range}&at=1"),
    ] {
        let (status, _, body) = export_get(dash.port, &bad, true);
        assert_eq!(status, 400, "{bad}: {}", String::from_utf8_lossy(&body));
    }
    assert_eq!(
        checkpoints(&dir),
        0,
        "a refused request asks for no checkpoint"
    );

    let (status, headers, body) = export_get(dash.port, &range, true);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(header(&headers, "content-type"), Some("application/x-tar"));
    let name = format!("mohar-evidence-{day}-to-{day}");
    assert_eq!(
        header(&headers, "content-disposition"),
        Some(format!("attachment; filename=\"{name}.tar\"").as_str())
    );
    assert_eq!(checkpoints(&dir), 1, "the daemon signed a checkpoint first");
    // Unpacked by the system's own tar, then checked by `mohar verify` with nothing else.
    let base = std::env::temp_dir().join(format!("mohar-dash-download-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir");
    std::fs::write(base.join("evidence.tar"), &body).expect("write tar");
    let unpacked = Command::new("tar")
        .args(["-xf", "evidence.tar"])
        .current_dir(&base)
        .status()
        .expect("tar");
    assert!(unpacked.success());
    let folder = base.join(&name);
    let verify = Command::new(BIN)
        .arg("--dir")
        .arg(&folder)
        .arg("verify")
        .output()
        .expect("verify");
    let said = String::from_utf8_lossy(&verify.stdout);
    assert!(verify.status.success() && said.starts_with("ok"), "{said}");
    let readme = std::fs::read_to_string(folder.join("README.md")).expect("readme");
    assert!(readme.contains("It is not legal advice"));
    let held = std::fs::read_to_string(folder.join("receipts.jsonl")).expect("receipts");
    assert_eq!(held.lines().count(), 2);

    // The receipts since then get a checkpoint of their own on the next download.
    ask(daemon.port, DOCS, "Read", "docs/a.md", "c3");
    let (status, _, body) = export_get(dash.port, &range, true);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(checkpoints(&dir), 2);

    // A range with nothing in it, and a log that no longer verifies: a reason, and no file.
    let (status, headers, body) = export_get(dash.port, "from=2020-01-01&to=2020-01-02", true);
    let v: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(status, 409);
    assert!(header(&headers, "content-disposition").is_none());
    assert!(
        v["error"]
            .as_str()
            .expect("error")
            .contains("no receipts dated"),
        "{v}"
    );
    let other = fresh_log("export-other");
    std::fs::copy(other.join("public.key"), dir.join("public.key")).expect("swap key");
    let (status, headers, body) = export_get(dash.port, &range, true);
    let v: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(status, 409);
    assert!(header(&headers, "content-disposition").is_none());
    assert!(
        v["error"]
            .as_str()
            .expect("error")
            .contains("does not verify"),
        "{v}"
    );

    // With the daemon gone there is no checkpoint, so no export.
    drop(daemon);
    let (status, _, body) = export_get(dash.port, &range, true);
    assert_eq!(status, 502, "{}", String::from_utf8_lossy(&body));
}
