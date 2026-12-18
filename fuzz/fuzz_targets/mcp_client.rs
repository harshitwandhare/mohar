//! Arbitrary bytes from an MCP client through `mohar mcp-proxy`: the capped line reader, then
//! `Proxy::on_client`, with no daemon behind the proxy. No tool call may reach the server, every
//! answer the client gets must be an error or a refusal, and nothing may panic.
#![no_main]

// The proxy lives in the CLI binary, which has no library target. Its two modules use nothing else
// from the CLI, so they are compiled here as they are.
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/hook.rs"]
mod hook;
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/mcp.rs"]
mod mcp;

use std::io::Cursor;
use std::sync::Mutex;

use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

/// Not a loopback address, so the proxy's request to the daemon fails before any connection is
/// opened. It gets the same answer as when nothing listens, without touching the network.
const NO_DAEMON: &str = "http://192.0.2.1:9";

/// Each line of `out` as JSON, or a panic naming the side that got something else.
fn messages<'a>(out: &'a [u8], side: &'a str) -> impl Iterator<Item = Value> + 'a {
    out.split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(move |l| {
            serde_json::from_slice(l).unwrap_or_else(|e| {
                panic!("the {side} got a line that is not one JSON message ({e}): {l:?}")
            })
        })
}

/// The client's input: every line that is JSON also as the arguments, the id and the name of a tool
/// call, then the input exactly as it came. Byte changes alone rarely turn `{}` into `[]` inside a
/// whole valid call; this way the fuzzer explores those fields directly.
fn client_input(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 4);
    for line in input.split(|&b| b == b'\n') {
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        for call in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "write", "arguments": v}}),
            json!({"jsonrpc": "2.0", "id": v, "method": "tools/call",
                   "params": {"name": "write", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                   "params": {"name": v, "arguments": {}}}),
        ] {
            out.extend_from_slice(call.to_string().as_bytes());
            out.push(b'\n');
        }
    }
    out.extend_from_slice(input);
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, input)) = data.split_first() else {
        return;
    };
    // A small cap, so lines over it (and the reader's handling of them) are reached too.
    let cap = usize::from(first) * 16 + 1;
    let proxy = mcp::Proxy::new(NO_DAEMON, "files", "agent:fuzz").expect("a valid server name");
    let mut server = Vec::new();
    let client = Mutex::new(Vec::new());
    mcp::pump_client(
        &proxy,
        Cursor::new(client_input(input)),
        &mut server,
        &client,
        cap,
    )
    .expect("reading and writing memory can't fail");

    for msg in messages(&server, "server") {
        assert!(!msg.is_array(), "a batch reached the server: {msg}");
        assert_ne!(
            msg["method"], "tools/call",
            "a tool call reached the server: {msg}"
        );
    }
    assert!(!proxy.waiting(), "a tool call is waiting for the server");
    let client = client.into_inner().expect("the lock is never poisoned");
    for msg in messages(&client, "client") {
        assert_eq!(msg["jsonrpc"], "2.0", "{msg}");
        assert!(
            msg.get("error").is_some() || msg["result"]["isError"] == true,
            "the proxy answered with something other than an error or a refusal: {msg}"
        );
    }
});
