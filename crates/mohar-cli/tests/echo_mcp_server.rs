//! A tiny stdio MCP server that tests/mcp.rs puts behind `mohar mcp-proxy`. It has one tool, `echo`,
//! which returns its `text` argument. If MOHAR_ECHO_LOG names a file, every message received is
//! appended to it, so a test can see exactly what reached the server.
//!
//! Cargo runs every test target, this one included, so it serves only when MOHAR_ECHO_SERVER is set
//! and otherwise exits at once.

use std::io::{BufRead, Write};

use serde_json::{Value, json};

fn main() {
    if std::env::var_os("MOHAR_ECHO_SERVER").is_none() {
        return;
    }
    let log = std::env::var_os("MOHAR_ECHO_LOG");
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { return };
        if let Some(path) = &log
            && let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        {
            let _ = writeln!(f, "{line}");
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        // Notifications get no answer.
        let Some(id) = msg.get("id").cloned() else {
            continue;
        };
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
                let _ = writeln!(out, "{err}");
                let _ = out.flush();
                continue;
            }
        };
        let _ = writeln!(
            out,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "result": result})
        );
        let _ = out.flush();
    }
}
