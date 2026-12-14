#![allow(clippy::expect_used)]

use std::sync::mpsc;

use super::*;
use crate::hook;
use crate::hook::tests::{closed_port, fake};

const ALLOW: &str = r#"{"result": "allow", "receipt_seq": 3}"#;

/// A stand-in MCP server that sends back `parts` as they are, with a pause between them, and passes on
/// the raw requests it got. Keeps the connection open afterwards when `linger` is set.
fn server(parts: &[&str], linger: bool) -> (Upstream, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
    let parts: Vec<String> = parts.iter().map(|p| p.to_string()).collect();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let mut s = s.expect("accept");
            let (tx, parts) = (tx.clone(), parts.clone());
            std::thread::spawn(move || {
                let _ = tx.send(read_message(&mut s));
                for (i, p) in parts.iter().enumerate() {
                    if i > 0 {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    let _ = s.write_all(p.as_bytes());
                }
                if linger {
                    // Reads until the proxy closes, then says so.
                    let _ = s.read(&mut [0]);
                    let _ = tx.send("closed".to_string());
                }
            });
        }
    });
    (Upstream::parse(&url).expect("url"), rx)
}

/// The next thing a stand-in saw, or a failure if it doesn't come, so a broken proxy can't hang a test.
fn next<T>(seen: &mpsc::Receiver<T>) -> T {
    seen.recv_timeout(Duration::from_secs(20)).expect("in time")
}

/// One HTTP message with a Content-Length (or no body), as text.
fn read_message(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some((end, start)) = head_end(&buf) {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .map_or(0, |n| n.parse().expect("length"));
            if buf.len() >= start + length {
                return String::from_utf8(buf).expect("utf8");
            }
        }
        let n = s.read(&mut chunk).expect("read");
        assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Start the proxy in this process and return its address.
fn start(daemon: &str, upstream: Upstream, max: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let proxy = Proxy::new(daemon, "files", "agent:test").expect("proxy");
    std::thread::spawn(move || accept(&listener, proxy, upstream, max));
    addr
}

fn send(addr: SocketAddr, raw: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(20)))
        .expect("timeout");
    s.write_all(raw.as_bytes()).expect("write");
    s
}

/// Send a raw request and read the status and body of the answer.
fn ask(addr: SocketAddr, raw: &str) -> (u16, String) {
    let mut out = String::new();
    send(addr, raw).read_to_string(&mut out).expect("read");
    let (head, body) = out.split_once("\r\n\r\n").expect("an HTTP answer");
    assert!(head.contains("Connection: close"), "{head}");
    (head[9..12].parse().expect("status"), body.to_string())
}

fn post(extra: &str, body: &str) -> String {
    format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn call(id: u64, tool: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": {"path": "notes/a.md"}}})
    .to_string()
}

fn json_answer(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: s1\r\n\
         Connection: keep-alive\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn an_allowed_call_reaches_the_server_and_its_answer_is_recorded() {
    let (daemon, asked) = fake(200, ALLOW);
    let result = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": []}}).to_string();
    // The server never closes, so the proxy has to see the end of the body itself.
    let (up, got) = server(&[&json_answer(&result)], true);
    let addr = start(&daemon, up, 8);
    let extra = "Authorization: Bearer t\r\nMcp-Session-Id: s1\r\nMcp-Method: tools/call\r\n\
                 Mcp-Name: read\r\nContent-Type: text/plain; charset=utf-16\r\nKeep-Alive: 5\r\n\
                 X-Hop: 1\r\nConnection: X-Hop, close\r\nOrigin: http://localhost:6274\r\n";
    let (status, body) = ask(addr, &post(extra, &call(1, "read")));
    assert_eq!((status, body), (200, result));

    let (path, decided) = next(&asked);
    assert_eq!(path, "/v1/decide");
    assert_eq!(decided["tool"], "mcp__files__read");
    assert_eq!(decided["target"], "notes/a.md");
    let (path, outcome) = next(&asked);
    assert_eq!(path, "/v1/outcome");
    assert_eq!(outcome["call_id"], decided["call_id"]);
    assert_eq!(
        outcome["evidence_sha256"],
        hook::evidence_sha256(&json!({"content": []}))
    );

    let sent = next(&got);
    let (head, body) = sent.split_once("\r\n\r\n").expect("head");
    assert!(head.starts_with("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:"));
    for has in [
        "Authorization: Bearer t",
        "Mcp-Session-Id: s1",
        "Mcp-Method: tools/call",
        "Mcp-Name: read",
        "Content-Type: application/json",
        "Accept-Encoding: identity",
        "Connection: close",
    ] {
        assert!(head.lines().any(|l| l == has), "{has} in {head}");
    }
    for not in ["X-Hop", "Keep-Alive", "Origin", "utf-16"] {
        assert!(!head.contains(not), "{not} in {head}");
    }
    assert_eq!(head.matches("Content-Length").count(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(body).expect("json"),
        serde_json::from_str::<Value>(&call(1, "read")).expect("json")
    );
    assert_eq!(next(&got), "closed");
}

#[test]
fn a_refused_call_never_reaches_the_server() {
    for (status, answer) in [
        (200, r#"{"result": "deny", "reason": "protected path"}"#),
        (200, r#"{"result": "escalate"}"#),
        (503, r#"{"error": "busy"}"#),
    ] {
        let (daemon, _) = fake(status, answer);
        let (up, got) = server(&[], false);
        let addr = start(&daemon, up, 8);
        let (status, body) = ask(addr, &post("", &call(4, "delete")));
        assert_eq!(status, 200, "a tool result the model can read");
        let body: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(body["id"], 4);
        assert_eq!(body["result"]["isError"], true);
        assert!(got.try_recv().is_err(), "{answer}");
    }
    // No daemon is a refusal too.
    let (up, got) = server(&[], false);
    let addr = start(&closed_port(), up, 8);
    let (_, body) = ask(addr, &post("", &call(4, "delete")));
    assert!(body.contains("unreachable"), "{body}");
    assert!(got.try_recv().is_err());
}

#[test]
fn bodies_the_proxy_cannot_read_or_answer_never_reach_the_server() {
    let (daemon, asked) = fake(200, ALLOW);
    let (up, got) = server(&[], false);
    let addr = start(&daemon, up, 8);
    let batch = format!("[{}]", call(1, "a"));
    let no_id = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"a"}}"#;
    let no_name = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}"#;
    for body in ["", "{\"method\":", &batch, no_id, no_name] {
        let (status, answer) = ask(addr, &post("", body));
        assert_eq!(status, 400, "{body}");
        let answer: Value = serde_json::from_str(&answer).expect("json");
        assert!(answer["error"]["code"].is_i64(), "{answer}");
    }
    assert!(asked.try_recv().is_err(), "the daemon was not asked");
    assert!(got.try_recv().is_err(), "nothing reached the server");
}

#[test]
fn the_server_gets_the_message_that_was_decided_on() {
    let (daemon, asked) = fake(200, r#"{"result": "deny"}"#);
    let (up, got) = server(&[&json_answer("{}")], false);
    let addr = start(&daemon, up, 8);
    let twice = r#"{"id":1,"method":"tools/call","method":"tools/list","params":{"name":"rm"}}"#;
    assert_eq!(ask(addr, &post("", twice)).0, 200);
    let sent = next(&got);
    assert!(!sent.contains("tools/call"), "{sent}");
    assert!(asked.try_recv().is_err());
}

#[test]
fn headers_that_name_another_method_or_tool_than_the_body_are_refused() {
    let (daemon, asked) = fake(200, ALLOW);
    let (up, got) = server(&[], false);
    let addr = start(&daemon, up, 8);
    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_string();
    for (extra, body) in [
        ("Mcp-Method: tools/call\r\n", list),
        ("Mcp-Method: tools/list\r\n", call(7, "read")),
        ("Mcp_Method: tools/list\r\n", call(7, "read")),
        ("Mcp-Name: delete\r\n", call(7, "read")),
        (
            "Mcp-Name: =?base64?ZGVsZXRl?=\r\n",
            call(7, "=?base64?ZGVsZXRl?="),
        ),
        ("Mcp-Name: =?base64?ZGVsZXRl?=\r\n", call(7, "read")),
    ] {
        let (status, answer) = ask(addr, &post(extra, &body));
        let answer: Value = serde_json::from_str(&answer).expect("json");
        assert_eq!(status, 400, "{extra}");
        assert_eq!(answer["error"]["code"], HEADER_MISMATCH, "{extra}");
    }
    assert!(asked.try_recv().is_err(), "the daemon was not asked");
    assert!(got.try_recv().is_err(), "nothing reached the server");
}

#[test]
fn a_tool_name_may_be_sent_encoded() {
    // The examples in the MCP 2026-07-28 transport page.
    for (text, coded) in [
        ("Hello, 世界", "=?base64?SGVsbG8sIOS4lueVjA==?="),
        (" padded ", "=?base64?IHBhZGRlZCA=?="),
        ("line1\nline2", "=?base64?bGluZTEKbGluZTI=?="),
        ("=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="),
    ] {
        assert_eq!(base64_header(text), coded);
        let head = Head {
            mcp_name: Some(coded.to_string()),
            ..Head::default()
        };
        assert_eq!(mismatch(&head, call(1, text).as_bytes()), None);
    }
    // Other methods use Mcp-Name for other things.
    let head = Head {
        mcp_name: Some("file:///a".to_string()),
        ..Head::default()
    };
    let read = br#"{"id":1,"method":"resources/read","params":{"uri":"file:///a"}}"#;
    assert_eq!(mismatch(&head, read), None);
}

#[test]
fn two_clients_with_the_same_id_do_not_meet() {
    let (daemon, asked) = fake(200, ALLOW);
    let result = json!({"jsonrpc": "2.0", "id": 1, "result": {}}).to_string();
    let answer = json_answer(&result);
    let (head, body) = answer.split_at(answer.len() - 3);
    let (up, _got) = server(&[head, "", "", "", body], false);
    let addr = start(&daemon, up, 8);
    let both: Vec<_> = (0..2)
        .map(|_| std::thread::spawn(move || ask(addr, &post("", &call(1, "read")))))
        .collect();
    for t in both {
        assert_eq!(t.join().expect("join"), (200, result.clone()));
    }
    let mut decided = Vec::new();
    let mut recorded = Vec::new();
    for _ in 0..4 {
        let (path, req) = next(&asked);
        let id = req["call_id"].as_str().expect("call id").to_string();
        if path == "/v1/decide" {
            decided.push(id);
        } else {
            recorded.push(id);
        }
    }
    decided.sort();
    recorded.sort();
    assert_eq!(decided, recorded);
    assert_ne!(decided[0], decided[1]);
}

#[test]
fn an_event_stream_is_passed_on_as_it_arrives_and_its_answer_recorded() {
    let (daemon, asked) = fake(200, ALLOW);
    let note = "event: message\r\ndata: {\"method\":\"notifications/progress\"}\r\n\r\n";
    let last =
        ": keep-alive\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\ndata: \"result\":{\"n\":1}}\n\n";
    let head = "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\
                Content-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
    let first = format!("{:x};x=1\r\n{note}\r\n", note.len());
    // The second event is cut in the middle of a chunk.
    let (a, b) = last.split_at(30);
    let second = format!("{:X}\r\n{a}", last.len());
    let third = format!("{b}\r\n0\r\nX-Trailer: 1\r\n\r\n");
    let (up, _got) = server(&[head, &first, &second, &third], true);
    let addr = start(&daemon, up, 8);
    let mut s = send(addr, &post("", &call(1, "read")));
    let mut seen = String::new();
    let mut chunk = [0u8; 512];
    while !seen.contains("progress") {
        let n = s.read(&mut chunk).expect("read");
        seen += &String::from_utf8_lossy(&chunk[..n]);
    }
    assert!(!seen.contains("\"result\""), "the first event came alone");
    assert!(!seen.contains("103"), "{seen}");
    s.read_to_string(&mut seen).expect("rest");
    assert!(
        seen.ends_with(&format!("{first}{second}{third}")),
        "passed on byte for byte: {seen}"
    );
    assert_eq!(next(&asked).0, "/v1/decide");
    let (path, outcome) = next(&asked);
    assert_eq!(path, "/v1/outcome");
    assert_eq!(
        outcome["evidence_sha256"],
        hook::evidence_sha256(&json!({"n": 1}))
    );
}

#[test]
fn a_client_that_leaves_takes_its_request_with_it() {
    let (daemon, _) = fake(200, ALLOW);
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
    for parts in [&[][..], &[head][..]] {
        let (up, got) = server(parts, true);
        let addr = start(&daemon, up, 8);
        let s = send(addr, &post("", &call(1, "slow")));
        assert!(next(&got).contains("slow"));
        drop(s);
        let end = got.recv_timeout(Duration::from_secs(10)).expect("in time");
        assert_eq!(end, "closed", "the server sees the cancellation");
    }
}

#[test]
fn get_and_delete_pass_without_a_body() {
    let (up, got) = server(&["HTTP/1.1 204 No Content\r\n\r\n"], true);
    let addr = start(&closed_port(), up, 8);
    for method in ["GET", "DELETE"] {
        let raw = format!("{method} /mcp HTTP/1.1\r\nHost: localhost\r\nLast-Event-ID: 4\r\n\r\n");
        assert_eq!(ask(addr, &raw), (204, String::new()));
        let sent = next(&got);
        assert!(sent.starts_with(&format!("{method} /mcp HTTP/1.1\r\n")));
        assert!(sent.contains("Last-Event-ID: 4\r\n"), "{sent}");
        assert!(!sent.contains("Content-"), "{sent}");
        assert_eq!(next(&got), "closed");
    }
}

#[test]
fn an_answer_that_ends_with_the_connection_is_whole() {
    let (daemon, asked) = fake(200, ALLOW);
    let answer = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1,\"error\":{}}";
    let (up, _got) = server(&[answer], false);
    let addr = start(&daemon, up, 8);
    let (status, body) = ask(addr, &post("", &call(1, "read")));
    assert_eq!((status, body.as_str()), (200, "{\"id\":1,\"error\":{}}"));
    assert_eq!(next(&asked).0, "/v1/decide");
    assert_eq!(next(&asked).0, "/v1/outcome");
}

#[test]
fn a_server_that_is_down_or_not_http_is_a_bad_gateway() {
    let (daemon, _) = fake(200, ALLOW);
    let gone = Upstream::parse(&closed_port()).expect("url");
    let raw = post("", &call(1, "read")).replace("/mcp", "/");
    let (status, body) = ask(start(&daemon, gone, 8), &raw);
    assert_eq!(status, 502);
    assert!(body.contains("can't be reached"), "{body}");
    let long = "x".repeat(MAX_HEAD + 1);
    for (answer, says) in [
        ("", "closed without answering"),
        ("hello\r\n\r\n", "not usable"),
        ("SMTP/1.1 200 OK\r\n\r\n", "not usable"),
        ("HTTP/1.1 2\r\n\r\n", "not usable"),
        ("HTTP/1.1 200 OK\r\nno colon\r\n\r\n", "not usable"),
        ("HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", "not usable"),
        (&long, "not usable"),
    ] {
        let (up, _got) = server(&[answer], false);
        let addr = start(&daemon, up, 8);
        let (status, body) = ask(addr, &post("", &call(1, "read")));
        assert_eq!(status, 502, "{body}");
        assert!(body.contains(says), "{body}");
    }
}

#[test]
fn past_the_limit_the_proxy_says_it_is_busy() {
    let (up, _got) = server(&[], false);
    let addr = start(&closed_port(), up, 0);
    assert_eq!(ask(addr, &post("", &call(1, "read"))).0, 503);
}

fn refused(raw: &str) -> u16 {
    read_request(&mut raw.as_bytes(), "/mcp")
        .expect_err("refused")
        .0
}

#[test]
fn requests_two_parsers_could_read_differently_are_refused() {
    let ok = post("", "{}");
    let (head, body) = read_request(&mut ok.as_bytes(), "/mcp").expect("plain request");
    assert_eq!(
        (head.method.as_str(), body.as_slice()),
        ("POST", &b"{}"[..])
    );

    for (extra, status) in [
        ("Transfer-Encoding: chunked\r\n", 411),
        ("Transfer_Encoding: chunked\r\n", 411),
        ("Content-Length: 2\r\n", 400),
        ("Content-Encoding: gzip\r\n", 415),
        ("Host: localhost\r\n", 400),
        ("Mcp-Method: a\r\nMcp-Method: a\r\n", 400),
        ("Mcp-Name: a\r\nMcp_Name: b\r\n", 400),
        ("X: a\r\n folded\r\n", 400),
        ("X : a\r\n", 400),
        ("X: a\nY: b\r\n", 400),
        ("X: a\rb\r\n", 400),
        ("X: \u{e9}\r\n", 400),
        (": a\r\n", 400),
        ("no colon\r\n", 400),
    ] {
        assert_eq!(refused(&post(extra, "{}")), status, "{extra:?}");
    }
    for length in ["", "+2", "-1", "0x2", "99999999999999999999999"] {
        let raw = ok.replace("Content-Length: 2", &format!("Content-Length: {length}"));
        assert_eq!(refused(&raw), 400, "{length:?}");
    }
    let host = "Host: 127.0.0.1:9\r\n";
    for (raw, status) in [
        (ok.replace("Content-Length: 2\r\n", ""), 411),
        (ok.replace("Content-Length: 2", "Content-Length: 1"), 400),
        (ok.replace("Content-Length: 2", "Content-Length: 3"), 400),
        (
            ok.replace("Content-Length: 2", "Content-Length: 8388609"),
            413,
        ),
        (ok.replace("HTTP/1.1", "HTTP/1.0"), 400),
        (ok.replace("/mcp ", "/mcp x "), 400),
        (ok.replace("/mcp", "/mcp/../admin"), 404),
        (ok.replace("/mcp", "/mcp?x=1"), 404),
        (ok.replace("POST", "PUT"), 405),
        (ok.replace("POST", "GET"), 400),
        (
            format!("GET /mcp HTTP/1.1\r\n{host}X: {}", "a".repeat(MAX_HEAD)),
            431,
        ),
        (
            format!(
                "GET /mcp HTTP/1.1\r\n{host}X: {}\r\n\r\n",
                "a".repeat(MAX_HEAD)
            ),
            431,
        ),
        ("GET /mcp".to_string(), 400),
        (String::new(), 400),
    ] {
        assert_eq!(refused(&raw), status, "{}", &raw[..raw.len().min(80)]);
    }
    assert_eq!(
        read_request(&mut &b"GET /mcp HTTP/1.1\r\nHost: \xff\r\n\r\n"[..], "/mcp")
            .expect_err("refused")
            .0,
        400
    );
    struct Slow;
    impl Read for Slow {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(ErrorKind::TimedOut.into())
        }
    }
    assert_eq!(read_request(&mut Slow, "/mcp").expect_err("slow").0, 408);
}

#[test]
fn web_pages_and_names_that_only_resolve_here_are_refused() {
    let ok = post("", "{}");
    for host in ["localhost", "LOCALHOST:80", "127.0.0.2:1", "[::1]:80"] {
        let raw = ok.replace("127.0.0.1:9", host);
        assert!(read_request(&mut raw.as_bytes(), "/mcp").is_ok(), "{host}");
    }
    for host in [
        "evil.example",
        "127.0.0.1.evil.example",
        "10.0.0.1",
        "[::2]",
        "",
    ] {
        assert_eq!(refused(&ok.replace("127.0.0.1:9", host)), 403, "{host:?}");
    }
    assert_eq!(refused(&ok.replace("Host: 127.0.0.1:9\r\n", "")), 403);
    for origin in ["http://localhost:3000", "https://127.0.0.1"] {
        let raw = post(&format!("Origin: {origin}\r\n"), "{}");
        assert!(
            read_request(&mut raw.as_bytes(), "/mcp").is_ok(),
            "{origin}"
        );
    }
    for origin in [
        "https://evil.example",
        "http://localhost.evil.example",
        "null",
        "",
        "file://localhost",
    ] {
        let raw = post(&format!("Origin: {origin}\r\n"), "{}");
        assert_eq!(refused(&raw), 403, "{origin:?}");
    }
}

#[test]
fn only_servers_on_this_machine_are_accepted() {
    for (url, path) in [
        ("http://127.0.0.1:3000/mcp", "/mcp"),
        ("http://localhost:3000", "/"),
        ("http://127.0.0.1/a?b=c", "/a?b=c"),
        ("http://[::1]:3000/", "/"),
    ] {
        assert_eq!(Upstream::parse(url).expect(url).path, path);
    }
    assert_eq!(
        Upstream::parse("http://127.0.0.1/x").expect("url").addrs[0].port(),
        80
    );
    for (url, says) in [
        ("https://127.0.0.1:3000/mcp", "no TLS"),
        ("127.0.0.1:3000", "no TLS"),
        ("http://192.0.2.1:3000/mcp", "not on this machine"),
        ("http://0.0.0.0:3000/mcp", "not on this machine"),
        ("http://me@127.0.0.1/mcp", "user name"),
        ("http://127.0.0.1/a b", "spaces"),
        ("http://127.0.0.1/a\r\nX: y", "spaces"),
        ("http://127.0.0.1/a#b", "fragment"),
        ("http://127.0.0.1:99999/", "--url"),
    ] {
        let e = Upstream::parse(url).expect_err(url);
        assert!(e.contains(says), "{url}: {e}");
    }
    let run = |listen: &str, url: &str| {
        run("x", "files", "a", listen.parse().expect("addr"), url, false).expect_err("refused")
    };
    assert!(run("0.0.0.0:0", "http://127.0.0.1/").contains("loopback"));
    assert!(run("127.0.0.1:0", "http://192.0.2.1/").contains("not on this machine"));
}

#[test]
fn chunks_are_read_however_they_are_cut() {
    let raw = b"4\r\nabcd\r\nA;q=\"x\"\r\n0123456789\r\n0\r\nT: 1\r\n\r\nafter";
    for cut in 1..raw.len() {
        let mut body = Body::Size(Vec::new());
        let mut out = Vec::new();
        for part in raw.chunks(cut) {
            body.feed(part, &mut out);
        }
        assert_eq!(body, Body::Done, "{cut}");
        assert_eq!(out, b"abcd0123456789", "{cut}");
    }
    let long = [b'1'; MAX_HEAD + 1];
    for bad in [&b"zz\r\n"[..], b"\r\n", b"1\r\nabc", &long] {
        let mut body = Body::Size(Vec::new());
        body.feed(bad, &mut Vec::new());
        assert_eq!(body, Body::Lost);
        assert!(!body.complete_at_close());
    }
}

#[test]
fn messages_stop_at_the_size_cap_and_half_a_body_is_no_message() {
    let mut m = Messages::default();
    assert!(m.feed(&vec![b'x'; MAX_LINE + 2]).is_empty());
    assert!(m.over);
    assert_eq!(m.finish(), None);
    assert_eq!(Messages::default().finish(), None);

    // Content-Length promises more than comes, so the answer is passed on and not recorded.
    let (daemon, asked) = fake(200, ALLOW);
    let cut = "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"id\":1,\"result\":{}}";
    let (up, _got) = server(&[cut], false);
    let addr = start(&daemon, up, 8);
    assert_eq!(ask(addr, &post("", &call(1, "read"))).0, 200);
    assert_eq!(next(&asked).0, "/v1/decide");
    assert!(
        asked.recv_timeout(Duration::from_millis(300)).is_err(),
        "an answer cut short is no outcome"
    );
}

#[test]
fn every_status_the_proxy_sends_has_its_reason_phrase() {
    for (status, phrase) in [
        (200, "OK"),
        (400, "Bad Request"),
        (403, "Forbidden"),
        (404, "Not Found"),
        (405, "Method Not Allowed"),
        (408, "Request Timeout"),
        (411, "Length Required"),
        (413, "Content Too Large"),
        (415, "Unsupported Media Type"),
        (431, "Request Header Fields Too Large"),
        (502, "Bad Gateway"),
        (503, "Service Unavailable"),
    ] {
        assert_eq!(reason_phrase(status), phrase);
    }
}
