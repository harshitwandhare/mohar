//! `mohar mcp-proxy` end to end: a real daemon, the proxy, and the example MCP server over
//! stdio and over HTTP.
#![allow(clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_mohar");

/// The echo server, a test target built beside this one as `echo_mcp_server-<hash>` (the newest, if an
/// older build is still there). Cargo gives test targets no path variable, so it is looked up.
fn echo_server() -> PathBuf {
    let me = std::env::current_exe().expect("own path");
    let deps = me.parent().expect("deps dir");
    let suffix = std::env::consts::EXE_SUFFIX;
    std::fs::read_dir(deps)
        .expect("read deps")
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.strip_prefix("echo_mcp_server-")
                .and_then(|rest| rest.strip_suffix(suffix))
                .is_some_and(|hash| hash.bytes().all(|b| b.is_ascii_alphanumeric()))
        })
        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
        .map(|e| e.path())
        .expect("echo_mcp_server is built by `cargo test --tests`")
}

/// A log directory whose policy allows the echo tool and nothing else, and a daemon serving it.
fn daemon(name: &str) -> (PathBuf, Child, String) {
    let dir = std::env::temp_dir().join(format!("mohar-mcp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        Command::new(BIN)
            .arg("--dir")
            .arg(&dir)
            .arg("init")
            .status()
            .expect("init")
            .success()
    );
    // Echo is allowed outright; any other tool is unclassified and escalates.
    let policy = json!({"version": 1,
        "capabilities": {"mcp.echo": {"risk": "none", "reversible": true, "ceiling": 2}},
        "rules": [{"tools": ["mcp__echo__echo"], "commands": ["*"], "capability": "mcp.echo"}]});
    std::fs::write(dir.join("policy.json"), policy.to_string()).expect("policy");

    let mut daemon = Command::new(BIN)
        .arg("--dir")
        .arg(&dir)
        .args(["daemon", "--addr", "127.0.0.1:0", "--exit-on-stdin-eof"])
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("daemon");
    let mut listening = String::new();
    BufReader::new(daemon.stdout.take().expect("stdout"))
        .read_line(&mut listening)
        .expect("listening line");
    let port = listening
        .trim()
        .rsplit(':')
        .next()
        .expect("port")
        .to_string();
    (dir, daemon, port)
}

#[test]
fn allowed_calls_reach_the_server_and_refused_ones_never_do() {
    let (dir, mut daemon, port) = daemon("stdio");
    let seen = dir.join("server-saw.jsonl");
    let mut proxy = Command::new(BIN)
        .args(["mcp-proxy", "--server", "echo", "--agent", "agent:test"])
        .args(["--daemon", &format!("http://127.0.0.1:{port}"), "--"])
        .arg(echo_server())
        .env("MOHAR_ECHO_SERVER", "1")
        .env("MOHAR_ECHO_LOG", &seen)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("proxy");
    let mut to_proxy = proxy.stdin.take().expect("stdin");
    let mut from_proxy = BufReader::new(proxy.stdout.take().expect("stdout"));
    let mut ask = |msg: Value| -> Value {
        writeln!(to_proxy, "{msg}").expect("write");
        to_proxy.flush().expect("flush");
        let mut line = String::new();
        from_proxy.read_line(&mut line).expect("read");
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("not JSON: {line:?}"))
    };

    let init = ask(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2026-07-28", "capabilities": {},
                                     "clientInfo": {"name": "test", "version": "1"}}}));
    assert_eq!(init["result"]["serverInfo"]["name"], "echo");
    let echoed = ask(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                            "params": {"name": "echo", "arguments": {"text": "hello"}}}));
    assert_eq!(echoed["result"]["content"][0]["text"], "hello");
    let refused = ask(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                             "params": {"name": "delete_everything", "arguments": {}}}));
    assert_eq!(refused["id"], 3);
    assert_eq!(refused["result"]["isError"], true);
    let why = refused["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(why.contains("can't ask anyone"), "{why}");

    // Closing the client's side stops the server and then the proxy, with the server's status.
    drop(to_proxy);
    assert!(proxy.wait().expect("proxy exit").success());
    drop(daemon.stdin.take());
    let _ = daemon.wait();

    check_what_happened(&dir);
}

/// The echo call reached the server, the other didn't, and the log says so.
fn check_what_happened(dir: &Path) {
    let seen = dir.join("server-saw.jsonl");
    let saw = std::fs::read_to_string(&seen).expect("server log");
    assert!(saw.contains("\"echo\""), "{saw}");
    assert!(
        !saw.contains("delete_everything"),
        "a refused call reached the server: {saw}"
    );
    let receipts = std::fs::read_to_string(dir.join("receipts.jsonl")).expect("log");
    let receipts: Vec<Value> = receipts
        .lines()
        .map(|l| serde_json::from_str(l).expect("receipt"))
        .collect();
    let tools: Vec<(&str, &str)> = receipts
        .iter()
        .filter(|r| r.get("verification").is_none())
        .map(|r| {
            (
                r["action"]["tool"].as_str().unwrap_or(""),
                r["decision"]["result"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        tools,
        [
            ("mcp__echo__echo", "allow"),
            ("mcp__echo__delete_everything", "escalate")
        ],
        "{receipts:?}"
    );
    let outcomes: Vec<&Value> = receipts
        .iter()
        .filter_map(|r| r.get("verification"))
        .collect();
    assert_eq!(outcomes.len(), 1, "only the echo call ran: {receipts:?}");
    assert_eq!(outcomes[0]["kind"], "host");
    assert_eq!(outcomes[0]["of"], 0, "recorded against the echo decision");
    let _ = std::fs::remove_dir_all(dir);
}

/// POST one message to the proxy and read the status and body of the answer.
fn post(port: &str, msg: &Value) -> (String, String) {
    let body = msg.to_string();
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
    write!(
        s,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\n\
         Mcp-Method: {}\r\nContent-Length: {}\r\n\r\n{body}",
        msg["method"].as_str().expect("method"),
        body.len()
    )
    .expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    let (head, body) = out.split_once("\r\n\r\n").expect("an HTTP answer");
    (head[9..12].to_string(), body.to_string())
}

#[test]
fn the_same_holds_for_a_server_over_http() {
    let (dir, mut daemon, port) = daemon("http");
    let first_line = |child: &mut Child| {
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("line");
        line.trim().to_string()
    };
    let mut server = Command::new(echo_server())
        .env("MOHAR_ECHO_SERVER", "http")
        .env("MOHAR_ECHO_LOG", dir.join("server-saw.jsonl"))
        .stdout(Stdio::piped())
        .spawn()
        .expect("server");
    let url = format!("http://{}/mcp", first_line(&mut server));
    let mut proxy = Command::new(BIN)
        .args(["mcp-proxy", "--server", "echo", "--agent", "agent:test"])
        .args(["--daemon", &format!("http://127.0.0.1:{port}")])
        .args(["--listen", "127.0.0.1:0", "--url", &url])
        .arg("--exit-on-stdin-eof")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("proxy");
    let listening = first_line(&mut proxy);
    let port = listening
        .strip_prefix("listening on http://127.0.0.1:")
        .and_then(|l| l.strip_suffix("/mcp"))
        .expect("the address to give the client");

    let (status, list) = post(
        port,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    );
    assert_eq!(status, "200");
    assert!(list.contains("Returns its text argument."), "{list}");
    let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    assert_eq!(post(port, &note), ("202".to_string(), String::new()));
    let (status, echoed) = post(
        port,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "echo", "arguments": {"text": "hello"}}}),
    );
    assert_eq!(status, "200");
    assert!(echoed.starts_with("data: "), "an event stream: {echoed}");
    assert!(echoed.contains("hello"), "{echoed}");
    let (status, refused) = post(
        port,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "delete_everything", "arguments": {}}}),
    );
    assert_eq!(status, "200");
    let refused: Value = serde_json::from_str(&refused).expect("json");
    assert_eq!(refused["id"], 3);
    assert_eq!(refused["result"]["isError"], true);

    // The outcome is recorded just after the answer is passed on, so wait for its receipt.
    let log = dir.join("receipts.jsonl");
    for _ in 0..100 {
        if std::fs::read_to_string(&log).is_ok_and(|t| t.contains("\"verification\"")) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    drop(proxy.stdin.take());
    assert!(proxy.wait().expect("proxy exit").success());
    let _ = server.kill();
    let _ = server.wait();
    drop(daemon.stdin.take());
    let _ = daemon.wait();
    check_what_happened(&dir);
}

#[test]
fn the_two_transports_do_not_mix() {
    for args in [
        &["--listen", "127.0.0.1:0"][..],
        &["--url", "http://127.0.0.1:1/"],
        &["--listen", "127.0.0.1:0", "--", "x"],
        &[
            "--listen",
            "127.0.0.1:0",
            "--url",
            "http://127.0.0.1:1/",
            "--",
            "x",
        ],
        &["--exit-on-stdin-eof", "--", "x"],
        &["--listen", "127.0.0.1:0", "--url", "https://127.0.0.1:1/"],
        &[],
    ] {
        let out = Command::new(BIN)
            .args(["mcp-proxy", "--server", "x"])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn a_server_that_cannot_start_is_an_error() {
    let out = Command::new(BIN)
        .args(["mcp-proxy", "--server", "x", "--", "/no/such/mohar-server"])
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("could not start"));
    let out = Command::new(BIN)
        .args(["mcp-proxy", "--server", "bad name", "--", "x"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
}
