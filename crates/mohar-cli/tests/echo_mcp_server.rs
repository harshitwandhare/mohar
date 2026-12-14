//! A tiny MCP server that tests/mcp.rs puts behind `mohar mcp-proxy`. It has one tool, `echo`, which
//! returns its `text` argument. If MOHAR_ECHO_LOG names a file, every message received is appended to
//! it, so a test can see exactly what reached the server.
//!
//! Cargo runs every test target, this one included, so it serves only when MOHAR_ECHO_SERVER is set
//! (`1` for stdio, `http` for Streamable HTTP on a free port, printed first) and otherwise exits at
//! once.
#![allow(clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

use serde_json::{Value, json};

fn main() {
    let Some(transport) = std::env::var_os("MOHAR_ECHO_SERVER") else {
        return;
    };
    if transport == "http" {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        println!("{}", listener.local_addr().expect("addr"));
        for stream in listener.incoming().filter_map(Result::ok) {
            let _ = serve_one(stream);
        }
        return;
    }
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { return };
        if let Some(text) = answer(&line) {
            let _ = writeln!(out, "{text}");
            let _ = out.flush();
        }
    }
}

/// One POST, answered as an event stream for a tool call and as plain JSON otherwise.
fn serve_one(mut stream: TcpStream) -> std::io::Result<()> {
    let mut from = BufReader::new(stream.try_clone()?);
    let mut length = 0;
    loop {
        let mut line = String::new();
        from.read_line(&mut line)?;
        if line.trim().is_empty() {
            break;
        }
        if let Some(n) = line.strip_prefix("Content-Length: ") {
            length = n.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body)?;
    let body = String::from_utf8_lossy(&body);
    let Some(text) = answer(&body) else {
        return write!(stream, "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n");
    };
    let (kind, text) = if body.contains("tools/call") {
        ("text/event-stream", format!("data: {text}\n\n"))
    } else {
        ("application/json", text)
    };
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    )
}

/// Log one message and work out the answer, if it gets one.
fn answer(line: &str) -> Option<String> {
    if let Some(path) = std::env::var_os("MOHAR_ECHO_LOG")
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    {
        let _ = writeln!(f, "{line}");
    }
    let msg = serde_json::from_str::<Value>(line).ok()?;
    // Notifications get no answer.
    let id = msg.get("id")?;
    let result = match msg["method"].as_str() {
        Some("initialize") => json!({
            "protocolVersion": msg["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "echo", "version": "0.1.0"},
        }),
        Some("tools/list") => json!({"tools": [{
            "name": "echo",
            "description": "Returns its text argument.",
            "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
        }]}),
        Some("tools/call") if msg["params"]["name"] == "echo" => json!({
            "content": [{"type": "text", "text": msg["params"]["arguments"]["text"]}],
        }),
        _ => {
            let err = json!({"jsonrpc": "2.0", "id": id,
                             "error": {"code": -32601, "message": "unknown method or tool"}});
            return Some(err.to_string());
        }
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string())
}
