//! `mohar mcp-proxy`: sits between an MCP client and a stdio MCP server and asks the daemon before
//! every tool call.
//!
//! The client starts `mohar mcp-proxy --server <name> -- <command> [args...]` where it would have
//! started the server, and the proxy starts the server as its child. Messages are newline-delimited
//! JSON-RPC (the stdio transport in the MCP specification, 2026-07-28). Every `tools/call` request
//! goes to `/v1/decide` first. Only an `allow` is forwarded; anything else, including a daemon that
//! can't be reached, is answered by the proxy with a tool result marked `isError` that says why, so
//! the model sees the reason. A line the proxy can't read might hide a tool call, so it is never
//! forwarded. Everything else passes through. When the server answers a forwarded call, the proxy
//! records a host outcome, as the Claude Code hook does after a tool runs.
//!
//! Servers reached over HTTP go through the same [`Proxy`] in `mcp_http.rs`.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use crate::hook;

/// Largest message read from the client. Tool arguments with whole files in them can be large.
pub(crate) const MAX_LINE: usize = 8 * 1024 * 1024;

/// What to do with one line from the client.
#[derive(Debug, PartialEq)]
pub(crate) enum FromClient {
    /// Send this to the server.
    Forward(String),
    /// Answer the client with this and send nothing to the server.
    Reply(String),
    /// Send nothing anywhere (a tool call with no id can't be answered).
    Drop,
}

/// The proxy's state: who to ask, how tools are named, and the tool calls waiting for the server.
pub(crate) struct Proxy {
    daemon: String,
    server: String,
    agent: String,
    /// Makes call ids unique across proxies sharing a daemon.
    prefix: String,
    next: AtomicU64,
    /// Forwarded tool calls by JSON-RPC id (as JSON text, so 1 and "1" differ) to their call id.
    pending: Mutex<HashMap<String, String>>,
}

impl Proxy {
    pub(crate) fn new(daemon: &str, server: &str, agent: &str) -> Result<Self, String> {
        if server.is_empty()
            || server.len() > 64
            || !server
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "--server {server:?} must be 1 to 64 letters, digits, '-' or '_'"
            ));
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Ok(Self {
            daemon: daemon.to_string(),
            server: server.to_string(),
            agent: agent.to_string(),
            prefix: format!("mcp-{}-{nanos}", std::process::id()),
            next: AtomicU64::new(0),
            pending: Mutex::new(HashMap::new()),
        })
    }

    /// The same proxy with its own list of calls waiting for an answer, for a transport where every
    /// request gets its answer on its own connection and several clients can use the same ids.
    pub(crate) fn for_request(&self) -> Self {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        Self {
            daemon: self.daemon.clone(),
            server: self.server.clone(),
            agent: self.agent.clone(),
            prefix: format!("{}-{n}", self.prefix),
            next: AtomicU64::new(0),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a forwarded tool call has no answer yet.
    pub(crate) fn waiting(&self) -> bool {
        !lock(&self.pending).is_empty()
    }

    /// Decide what happens to one message from the client.
    pub(crate) fn on_client(&self, line: &[u8]) -> FromClient {
        let Ok(msg) = serde_json::from_slice::<Value>(line) else {
            return FromClient::Reply(rpc_error(
                &Value::Null,
                -32700,
                "Mohar's MCP proxy could not parse this message, so it was not forwarded",
            ));
        };
        if msg.is_array() {
            return FromClient::Reply(rpc_error(
                &Value::Null,
                -32600,
                "Mohar's MCP proxy does not forward JSON-RPC batches",
            ));
        }
        // What the server gets is what was decided on: the message as parsed, not the raw line. A
        // line with a key twice could otherwise read as one method here and another to the server.
        let text = msg.to_string();
        if msg["method"] != "tools/call" {
            return FromClient::Forward(text);
        }
        let id = &msg["id"];
        if !(id.is_string() || id.is_number()) {
            eprintln!("mohar: dropped a tools/call with no usable id; it can't be answered");
            return FromClient::Drop;
        }
        let Some(name) = msg["params"]["name"].as_str().filter(|n| !n.is_empty()) else {
            return FromClient::Reply(rpc_error(
                id,
                -32602,
                "tools/call needs params.name; Mohar's MCP proxy did not forward it",
            ));
        };
        let key = id.to_string();
        if lock(&self.pending).contains_key(&key) {
            return FromClient::Reply(rpc_error(
                id,
                -32600,
                "a tool call with this id is still running; Mohar's MCP proxy did not forward it",
            ));
        }
        let args = &msg["params"]["arguments"];
        let args_sha256 = match hook::args_sha256(args) {
            Ok(hash) => hash,
            Err(why) => {
                return FromClient::Reply(refusal(
                    id,
                    &format!("Mohar {why}; the call was not made"),
                ));
            }
        };
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let call = format!("{}-{n}", self.prefix);
        let req = json!({
            "agent": self.agent,
            "tool": format!("mcp__{}__{name}", self.server),
            "target": hook::target(args),
            "args_sha256": args_sha256,
            "call_id": call,
        });
        match hook::decide(&self.daemon, &req) {
            ("allow", _, _) => {
                lock(&self.pending).insert(key, call);
                FromClient::Forward(text)
            }
            ("ask", why, _) => FromClient::Reply(refusal(
                id,
                &format!("{why}; this proxy can't ask anyone, so the call was not made"),
            )),
            (_, why, _) => FromClient::Reply(refusal(id, &why)),
        }
    }

    /// If this message from the server answers a forwarded tool call, the call id and the evidence
    /// to record for it.
    pub(crate) fn on_server(&self, line: &[u8]) -> Option<(String, Value)> {
        let msg = serde_json::from_slice::<Value>(line).ok()?;
        if msg.get("method").is_some() {
            return None;
        }
        let evidence = msg.get("result").or_else(|| msg.get("error"))?.clone();
        let call = lock(&self.pending).remove(&msg.get("id")?.to_string())?;
        Some((call, evidence))
    }

    /// Record that a forwarded call ran. This is the host's report, not verification. A failure can't
    /// undo the call, so it is reported on stderr and otherwise ignored.
    pub(crate) fn record(&self, call: &str, evidence: &Value) {
        let req = json!({
            "call_id": call,
            "verifier": "host",
            "result": "unknown",
            "evidence_sha256": hook::evidence_sha256(evidence),
        });
        if let Err(e) = hook::post(&self.daemon, "/v1/outcome", &req) {
            eprintln!("mohar: could not record the outcome of {call}: {e}");
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn rpc_error(id: &Value, code: i64, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}

/// A tool result the model can read, saying why the call was not made.
fn refusal(id: &Value, why: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": {
        "content": [{"type": "text", "text": why}],
        "isError": true,
    }})
    .to_string()
}

/// One line read with a cap: the bytes without the newline, or `TooLong`.
#[derive(Debug, PartialEq)]
enum Line {
    Text(Vec<u8>),
    TooLong,
}

/// Read one line of at most `cap` bytes; a longer one is read to its end and dropped. `None` at the
/// end of input. A last line with no newline still counts.
fn read_line(r: &mut impl BufRead, cap: usize) -> io::Result<Option<Line>> {
    let mut out = Vec::new();
    let mut seen = false;
    let mut too_long = false;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            return Ok(match (seen, too_long) {
                (false, _) => None,
                (true, true) => Some(Line::TooLong),
                (true, false) => Some(Line::Text(out)),
            });
        }
        seen = true;
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (buf.len(), false),
        };
        if !too_long {
            out.extend_from_slice(&buf[..take]);
            if out.len() > cap {
                too_long = true;
                out = Vec::new();
            }
        }
        r.consume(take + usize::from(done));
        if done {
            return Ok(Some(if too_long {
                Line::TooLong
            } else {
                Line::Text(out)
            }));
        }
    }
}

fn send(out: &Mutex<impl Write>, text: &str) -> io::Result<()> {
    let mut w = lock(out);
    w.write_all(text.as_bytes())?;
    w.write_all(b"\n")?;
    w.flush()
}

/// Carry the client's messages, each at most `cap` bytes, to the server until the client stops, then
/// close the server's input. The fuzz target `mcp_client` calls this with small caps.
pub(crate) fn pump_client(
    proxy: &Proxy,
    mut from: impl BufRead,
    mut server: impl Write,
    client: &Mutex<impl Write>,
    cap: usize,
) -> io::Result<()> {
    while let Some(line) = read_line(&mut from, cap)? {
        let step = match line {
            Line::TooLong => FromClient::Reply(rpc_error(
                &Value::Null,
                -32600,
                "message too large for Mohar's MCP proxy, so it was not forwarded",
            )),
            Line::Text(t) if t.iter().all(u8::is_ascii_whitespace) => continue,
            Line::Text(t) => proxy.on_client(&t),
        };
        match step {
            FromClient::Forward(text) => {
                server.write_all(text.as_bytes())?;
                server.write_all(b"\n")?;
                server.flush()?;
            }
            FromClient::Reply(text) => send(client, &text)?,
            FromClient::Drop => {}
        }
    }
    Ok(())
}

/// Carry the server's messages to the client unchanged, recording each answer to a forwarded call
/// after it has been passed on.
fn pump_server(
    proxy: &Proxy,
    mut from: impl BufRead,
    client: &Mutex<impl Write>,
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if from.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&line);
        send(client, text.trim_end_matches(['\n', '\r']))?;
        if let Some((call, evidence)) = proxy.on_server(&line) {
            proxy.record(&call, &evidence);
        }
    }
}

/// Run the proxy: start the server, carry messages both ways, and exit with the server's status once
/// its output closes.
pub fn run(
    daemon: &str,
    server: &str,
    agent: &str,
    command: &[String],
) -> Result<ExitCode, String> {
    let proxy = Proxy::new(daemon, server, agent)?;
    let (program, args) = command
        .split_first()
        .ok_or("give the server command after --")?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("could not start {program}: {e}"))?;
    let (Some(server_in), Some(server_out)) = (child.stdin.take(), child.stdout.take()) else {
        // Both were asked for as pipes above, so spawn always provides them.
        return Err("the server's pipes were not opened".to_string());
    };
    let client = Mutex::new(io::stdout());
    std::thread::scope(|s| {
        let (proxy, client) = (&proxy, &client);
        // The client side ends when the client closes our stdin; dropping the server's stdin then
        // tells the server to exit. Not joined: if the server exits first, the process ends without
        // waiting for the client.
        s.spawn(move || {
            if let Err(e) = pump_client(proxy, io::stdin().lock(), server_in, client, MAX_LINE) {
                eprintln!("mohar: stopped reading the client: {e}");
            }
        });
        if let Err(e) = pump_server(proxy, io::BufReader::new(server_out), client) {
            eprintln!("mohar: stopped reading the server: {e}");
        }
        let status = child.wait().map_err(|e| e.to_string())?;
        // Exit now, without waiting for the client thread blocked on stdin.
        let code = status.code().unwrap_or(1);
        let _ = io::stdout().flush();
        std::process::exit(code)
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::hook::tests::{INEXACT, closed_port, fake};

    fn call(id: Value, name: &str, args: Value) -> Vec<u8> {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": name, "arguments": args}})
        .to_string()
        .into_bytes()
    }

    fn proxy(daemon: &str) -> Proxy {
        Proxy::new(daemon, "files", "agent:test").expect("proxy")
    }

    fn reply_of(step: FromClient) -> Value {
        match step {
            FromClient::Reply(t) => serde_json::from_str(&t).expect("reply is JSON"),
            other => panic!("expected a reply, got {other:?}"),
        }
    }

    #[test]
    fn an_allowed_call_is_forwarded_after_the_daemon_is_asked() {
        let (url, asked) = fake(200, r#"{"result": "allow", "receipt_seq": 3}"#);
        let p = proxy(&url);
        let line = call(json!(7), "read_file", json!({"path": "notes/a.md"}));
        let FromClient::Forward(text) = p.on_client(&line) else {
            panic!("allowed call not forwarded")
        };
        let sent: Value = serde_json::from_str(&text).expect("json");
        assert_eq!(sent["params"]["name"], "read_file");
        let (path, req) = asked.recv().expect("asked");
        assert_eq!(path, "/v1/decide");
        assert_eq!(req["tool"], "mcp__files__read_file");
        assert_eq!(req["target"], "notes/a.md");
        assert_eq!(req["agent"], "agent:test");
        assert_eq!(
            req["args_sha256"],
            hook::args_sha256(&json!({"path": "notes/a.md"})).expect("hash")
        );
        assert!(
            req["call_id"]
                .as_str()
                .is_some_and(|c| c.starts_with("mcp-"))
        );
        assert_eq!(lock(&p.pending).len(), 1);
    }

    #[test]
    fn anything_but_allow_is_answered_here_with_the_reason() {
        for (status, body, says) in [
            (
                200,
                r#"{"result": "deny", "reason": "protected path", "receipt_seq": 1}"#,
                "refused by a gate: protected path",
            ),
            (
                200,
                r#"{"result": "escalate", "receipt_seq": 2}"#,
                "this proxy can't ask anyone",
            ),
            (
                200,
                r#"{"result": "escalate", "approver": {"to": ["dana"]}}"#,
                "waiting for dana",
            ),
            (200, r#"{"result": "maybe"}"#, "unexpected answer"),
            (503, r#"{"error": "busy"}"#, "503: busy"),
        ] {
            let (url, _) = fake(status, body);
            let p = proxy(&url);
            let r = reply_of(p.on_client(&call(json!("a"), "write_file", json!({}))));
            assert_eq!(r["id"], "a");
            assert_eq!(r["result"]["isError"], true, "{body}");
            let text = r["result"]["content"][0]["text"].as_str().expect("text");
            assert!(text.contains(says), "{body}: {text}");
            assert!(
                lock(&p.pending).is_empty(),
                "nothing waits on a refused call"
            );
        }
    }

    #[test]
    fn no_daemon_means_no_call() {
        let p = proxy(&closed_port());
        let r = reply_of(p.on_client(&call(json!(1), "delete", json!({"path": "x"}))));
        assert_eq!(r["result"]["isError"], true);
        let text = r["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("unreachable"), "{text}");
    }

    #[test]
    fn other_messages_pass_without_asking() {
        let (url, asked) = fake(200, r#"{"result": "deny"}"#);
        let p = proxy(&url);
        for msg in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 9, "result": {"action": "accept"}}),
        ] {
            assert_eq!(
                p.on_client(msg.to_string().as_bytes()),
                FromClient::Forward(msg.to_string())
            );
        }
        assert!(asked.try_recv().is_err(), "the daemon was not asked");
    }

    #[test]
    fn unreadable_lines_and_batches_are_never_forwarded() {
        let p = proxy(&closed_port());
        let r = reply_of(p.on_client(b"{\"method\": \"tools/call\""));
        assert_eq!(r["error"]["code"], -32700);
        assert_eq!(r["id"], Value::Null);
        let batch = format!(
            "[{}]",
            String::from_utf8(call(json!(1), "x", json!({}))).expect("utf8")
        );
        let r = reply_of(p.on_client(batch.as_bytes()));
        assert_eq!(r["error"]["code"], -32600);
    }

    #[test]
    fn a_call_without_a_name_or_an_id_goes_nowhere() {
        let (url, asked) = fake(200, r#"{"result": "allow"}"#);
        let p = proxy(&url);
        let no_name = json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {}});
        let r = reply_of(p.on_client(no_name.to_string().as_bytes()));
        assert_eq!(r["error"]["code"], -32602);
        assert_eq!(r["id"], 4);
        let no_id = json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "x"}});
        assert_eq!(p.on_client(no_id.to_string().as_bytes()), FromClient::Drop);
        let null_id = json!({"jsonrpc": "2.0", "id": null, "method": "tools/call",
                             "params": {"name": "x"}});
        assert_eq!(
            p.on_client(null_id.to_string().as_bytes()),
            FromClient::Drop
        );
        assert!(asked.try_recv().is_err(), "the daemon was not asked");
    }

    #[test]
    fn the_server_gets_the_message_that_was_decided_on() {
        // A key given twice: serde_json keeps the last. Forwarding the raw line would let a server
        // that keeps the first run a tool call the daemon never saw.
        let (url, asked) = fake(200, r#"{"result": "deny"}"#);
        let p = proxy(&url);
        let line = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list","params":{"name":"rm"}}"#;
        let FromClient::Forward(text) = p.on_client(line) else {
            panic!("tools/list is forwarded")
        };
        assert!(!text.contains("tools/call"), "{text}");
        assert!(asked.try_recv().is_err());
    }

    #[test]
    fn a_second_call_with_a_running_id_is_refused() {
        let (url, _) = fake(200, r#"{"result": "allow"}"#);
        let p = proxy(&url);
        assert!(matches!(
            p.on_client(&call(json!(5), "a", json!({}))),
            FromClient::Forward(_)
        ));
        let r = reply_of(p.on_client(&call(json!(5), "b", json!({}))));
        assert_eq!(r["error"]["code"], -32600);
        // The same digits as a string are a different id.
        assert!(matches!(
            p.on_client(&call(json!("5"), "c", json!({}))),
            FromClient::Forward(_)
        ));
    }

    #[test]
    fn the_answer_to_a_forwarded_call_is_recorded_once() {
        let (url, asked) = fake(200, r#"{"result": "allow"}"#);
        let p = proxy(&url);
        let _ = p.on_client(&call(json!(8), "read_file", json!({})));
        let (_, decided) = asked.recv().expect("decide");
        let other = json!({"jsonrpc": "2.0", "id": 99, "result": {}}).to_string();
        assert_eq!(p.on_server(other.as_bytes()), None, "not a forwarded call");
        let request = json!({"jsonrpc": "2.0", "id": 8, "method": "sampling/createMessage"});
        assert_eq!(
            p.on_server(request.to_string().as_bytes()),
            None,
            "a server request"
        );
        assert_eq!(p.on_server(b"not json"), None);
        let answer = json!({"jsonrpc": "2.0", "id": 8, "result": {"content": []}});
        let (call_id, evidence) = p
            .on_server(answer.to_string().as_bytes())
            .expect("recorded");
        assert_eq!(call_id, decided["call_id"].as_str().expect("call id"));
        assert_eq!(evidence, json!({"content": []}));
        assert_eq!(
            p.on_server(answer.to_string().as_bytes()),
            None,
            "only once"
        );
        // An error answer is evidence too.
        let _ = p.on_client(&call(json!(9), "read_file", json!({})));
        let err = json!({"jsonrpc": "2.0", "id": 9, "error": {"code": -1, "message": "no"}});
        let (_, evidence) = p.on_server(err.to_string().as_bytes()).expect("recorded");
        assert_eq!(evidence["message"], "no");
        let no_id = json!({"jsonrpc": "2.0", "result": {}});
        assert_eq!(p.on_server(no_id.to_string().as_bytes()), None);
        let neither = json!({"jsonrpc": "2.0", "id": 9});
        assert_eq!(p.on_server(neither.to_string().as_bytes()), None);
    }

    #[test]
    fn recording_sends_a_host_outcome_and_survives_a_missing_daemon() {
        let (url, asked) = fake(200, "{}");
        proxy(&url).record("mcp-1", &json!({"content": []}));
        let (path, req) = asked.recv().expect("asked");
        assert_eq!(path, "/v1/outcome");
        assert_eq!(req["call_id"], "mcp-1");
        assert_eq!(req["verifier"], "host");
        assert_eq!(req["result"], "unknown");
        assert_eq!(
            req["evidence_sha256"],
            hook::evidence_sha256(&json!({"content": []}))
        );
        proxy(&closed_port()).record("mcp-2", &json!({}));
    }

    #[test]
    fn a_call_with_a_number_too_large_to_hash_exactly_is_never_forwarded() {
        let (url, asked) = fake(200, r#"{"result": "allow", "receipt_seq": 3}"#);
        let p = proxy(&url);
        for n in INEXACT {
            let args: Value = serde_json::from_str(&format!(r#"{{"id": {n}}}"#)).expect("json");
            let r = reply_of(p.on_client(&call(json!(7), "delete_row", args)));
            assert_eq!(r["id"], 7);
            assert_eq!(r["result"]["isError"], true, "{n}");
            let why = r["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert!(why.contains("as a string"), "{n}: {why}");
        }
        assert!(asked.try_recv().is_err(), "the daemon was never asked");
        assert!(lock(&p.pending).is_empty(), "the id is free to use again");
    }

    #[test]
    fn a_proxy_needs_a_server_command() {
        // clap already requires one; this is the guard behind it.
        let e = run("x", "files", "a", &[]).expect_err("no command");
        assert!(e.contains("after --"), "{e}");
    }

    #[test]
    fn server_names_are_checked() {
        for bad in ["", "a b", "a/b", &"x".repeat(65)] {
            assert!(Proxy::new("x", bad, "a").is_err(), "{bad:?}");
        }
        assert!(Proxy::new("x", "git-hub_2", "a").is_ok());
    }

    #[test]
    fn lines_are_read_with_a_cap() {
        let mut r = io::Cursor::new(b"ab\ncdefgh\n\nlast".to_vec());
        assert_eq!(
            read_line(&mut r, 4).expect("read"),
            Some(Line::Text(b"ab".to_vec()))
        );
        assert_eq!(read_line(&mut r, 4).expect("read"), Some(Line::TooLong));
        assert_eq!(
            read_line(&mut r, 4).expect("read"),
            Some(Line::Text(Vec::new()))
        );
        assert_eq!(
            read_line(&mut r, 4).expect("read"),
            Some(Line::Text(b"last".to_vec()))
        );
        assert_eq!(read_line(&mut r, 4).expect("read"), None);
        let mut long_last = io::Cursor::new(b"toolong".to_vec());
        assert_eq!(
            read_line(&mut long_last, 4).expect("read"),
            Some(Line::TooLong)
        );
        // A line split across reads of a small buffer.
        let mut small = io::BufReader::with_capacity(2, io::Cursor::new(b"abcd\nef\n".to_vec()));
        assert_eq!(
            read_line(&mut small, 4).expect("read"),
            Some(Line::Text(b"abcd".to_vec()))
        );
        assert_eq!(
            read_line(&mut small, 4).expect("read"),
            Some(Line::Text(b"ef".to_vec()))
        );
    }

    #[test]
    fn the_pumps_carry_messages_and_refusals_to_the_right_side() {
        let (url, _) = fake(200, r#"{"result": "deny", "reason": "no"}"#);
        let p = proxy(&url);
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
        let mut input = Vec::new();
        input.extend_from_slice(list.as_bytes());
        input.extend_from_slice(b"\n   \n");
        input.extend_from_slice(&call(json!(2), "rm", json!({})));
        input.push(b'\n');
        input.extend_from_slice(&vec![b'x'; MAX_LINE + 1]);
        input.push(b'\n');
        let mut server = Vec::new();
        let client = Mutex::new(Vec::new());
        pump_client(&p, io::Cursor::new(input), &mut server, &client, MAX_LINE).expect("pump");
        assert_eq!(
            String::from_utf8(server).expect("utf8"),
            format!("{list}\n")
        );
        let replies = String::from_utf8(client.into_inner().expect("lock")).expect("utf8");
        let replies: Vec<Value> = replies
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(replies.len(), 2, "{replies:?}");
        assert_eq!(replies[0]["id"], 2);
        assert_eq!(replies[0]["result"]["isError"], true);
        assert_eq!(replies[1]["error"]["code"], -32600);

        let from_server = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\r\nnoise\n".to_vec();
        let client = Mutex::new(Vec::new());
        pump_server(&p, io::Cursor::new(from_server), &client).expect("pump");
        assert_eq!(
            String::from_utf8(client.into_inner().expect("lock")).expect("utf8"),
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\nnoise\n"
        );
    }

    #[test]
    fn the_client_pump_reads_with_the_cap_it_is_given() {
        let p = proxy(&closed_port());
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
        let input = format!("{list}\n{}\n{list}\n", "x".repeat(list.len() + 1));
        let mut server = Vec::new();
        let client = Mutex::new(Vec::new());
        pump_client(
            &p,
            io::Cursor::new(input.into_bytes()),
            &mut server,
            &client,
            list.len(),
        )
        .expect("pump");
        assert_eq!(
            String::from_utf8(server).expect("utf8"),
            format!("{list}\n{list}\n")
        );
        let reply: Value =
            serde_json::from_slice(&client.into_inner().expect("lock")).expect("json");
        assert_eq!(reply["error"]["code"], -32600);
    }

    #[test]
    fn a_drop_writes_nothing() {
        let p = proxy(&closed_port());
        let no_id = json!({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "x"}});
        let mut server = Vec::new();
        let client = Mutex::new(Vec::new());
        pump_client(
            &p,
            io::Cursor::new(no_id.to_string().into_bytes()),
            &mut server,
            &client,
            MAX_LINE,
        )
        .expect("pump");
        assert!(server.is_empty());
        assert!(client.into_inner().expect("lock").is_empty());
    }
}
