//! `mohar hook claude-code`: the command Claude Code runs for PreToolUse and PostToolUse.
//!
//! It reads the hook payload on stdin, asks the local daemon, and prints the answer in the form
//! Claude Code reads (`hookSpecificOutput.permissionDecision`). If the daemon can't be reached or
//! answers with anything unexpected, a PreToolUse call is denied: Mohar fails closed. Payload fields
//! follow https://code.claude.com/docs/en/hooks.md as of October 2026.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Largest payload read from stdin. Tool inputs with whole files in them can be large.
pub(crate) const MAX_STDIN: u64 = 8 * 1024 * 1024;
/// How long the hook waits for the daemon before it denies.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the hook waits for a task's tests, matching the hook timeout in hooks.json.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(890);
/// Longest answer read from the daemon, and the longest a page of receipts may be.
const ANSWER_BYTES: u64 = 1024 * 1024;
const LARGE_ANSWER_BYTES: u64 = 16 * 1024 * 1024;

/// Run the hook. Returns the text for stdout; the process always exits 0 so Claude Code reads it.
pub fn claude_code(daemon: &str, input: &mut dyn Read) -> String {
    let mut raw = Vec::new();
    if input.take(MAX_STDIN + 1).read_to_end(&mut raw).is_err() || raw.len() as u64 > MAX_STDIN {
        return deny("Mohar could not read the hook payload");
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&raw) else {
        return deny("Mohar could not parse the hook payload");
    };
    match payload["hook_event_name"].as_str() {
        Some("PreToolUse") => pre_tool_use(daemon, &payload),
        Some("PostToolUse") => {
            post_tool_use(daemon, &payload);
            String::new()
        }
        // The task (or a subagent's part of it) is done: verify what it changed.
        Some("Stop") | Some("SubagentStop") => {
            task_done(daemon, &payload, &agent_id(&payload));
            String::new()
        }
        // Nothing to decide for other events; say nothing so Claude Code carries on.
        _ => String::new(),
    }
}

fn pre_tool_use(daemon: &str, p: &Value) -> String {
    let tool = p["tool_name"].as_str().unwrap_or("");
    if tool.is_empty() {
        return deny("Mohar got a PreToolUse payload with no tool_name");
    }
    let input = &p["tool_input"];
    let args_sha256 = match args_sha256(input) {
        Ok(hash) => hash,
        Err(why) => return deny(&format!("Mohar {why}; denying")),
    };
    let mut req = json!({
        "agent": agent_id(p),
        "tool": tool,
        "target": target(input),
        "args_sha256": args_sha256,
    });
    if let Some(call) = p["tool_use_id"].as_str().filter(|c| !c.is_empty()) {
        req["call_id"] = json!(call);
    }
    if let Some(task) = p["session_id"].as_str().filter(|t| !t.is_empty()) {
        req["task"] = json!(task);
    }
    let (decision, why, answer) = decide(daemon, &req);
    let mut out = decision_json(decision, &why);
    if let Some(context) = lessons_context(&answer["lessons"]) {
        out["hookSpecificOutput"]["additionalContext"] = json!(context);
    }
    out.to_string()
}

/// Ask the daemon about one action and read its answer: `allow`, `ask` (a person at the host
/// decides) or `deny`, the reason to show, and the answer itself (null when there was none). Anything
/// the daemon didn't clearly allow or escalate is a deny.
pub(crate) fn decide(daemon: &str, req: &Value) -> (&'static str, String, Value) {
    let answer = match post(daemon, "/v1/decide", req) {
        Ok((200, body)) => body,
        Ok((status, body)) => {
            let why = body["error"].as_str().unwrap_or("no reason given");
            return (
                "deny",
                format!("Mohar daemon refused the request ({status}: {why}); denying"),
                Value::Null,
            );
        }
        Err(e) => {
            return (
                "deny",
                format!("Mohar daemon unreachable at {daemon} ({e}); denying"),
                Value::Null,
            );
        }
    };
    let seq = answer["receipt_seq"].as_u64();
    let reason = |what: &str| match seq {
        Some(s) => format!("Mohar: {what} (receipt {s})"),
        None => format!("Mohar: {what}"),
    };
    let (decision, why) = match answer["result"].as_str() {
        Some("allow") => ("allow", reason("allowed")),
        // A named approver decides through Mohar; the prompt here may be someone else's to answer,
        // so it is not offered.
        Some("escalate") => match approvers(&answer["approver"]["to"]) {
            Some(who) => (
                "deny",
                reason(&format!(
                    "not earned yet on this capability; waiting for {who} to approve this exact action, then ask again"
                )),
            ),
            None => (
                "ask",
                reason("not earned yet on this capability, so a person decides"),
            ),
        },
        Some("deny") if approvers(&answer["timed_out"]).is_some() => (
            "deny",
            reason(&format!(
                "nobody answered in time, the last to be asked was {}; asking again starts over",
                approvers(&answer["timed_out"]).unwrap_or_default()
            )),
        ),
        Some("deny") => match (approvers(&answer["held"]["to"]), answer["reason"].as_str()) {
            (Some(who), _) => {
                let wait = answer["held"]["retry_after"].as_u64().unwrap_or(3_600);
                let wait = wait.div_ceil(60);
                (
                    "deny",
                    reason(&format!(
                        "{who} can't take more requests this hour; ask again in about {wait} min"
                    )),
                )
            }
            (None, Some(why)) => ("deny", reason(&format!("refused by a gate: {why}"))),
            (None, None) => ("deny", reason("denied")),
        },
        _ => ("deny", reason("unexpected answer from the daemon; denying")),
    };
    // The person deciding is the one who can extend an overdue plan, so the reason says so.
    let why = if answer["remediation"]["overdue"] == json!(true) {
        format!("{why}; its remediation plan is overdue and needs a person to extend it")
    } else {
        why
    };
    (decision, why, answer)
}

/// The people an escalation was routed to, as text, or `None` when the daemon named nobody.
fn approvers(to: &Value) -> Option<String> {
    let names: Vec<&str> = to
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .filter(|n| !n.is_empty())
        .collect();
    (!names.is_empty()).then(|| names.join(" or "))
}

/// The longest finding handed to the agent; a target can be arbitrarily long.
const MAX_FINDING: usize = 300;

/// The daemon's lessons for this agent and capability, as text the host gives the model with the call
/// (`additionalContext`). Nothing when there are none or the answer has no usable list.
pub(crate) fn lessons_context(lessons: &Value) -> Option<String> {
    let lines: Vec<String> = lessons
        .as_array()?
        .iter()
        .filter_map(|l| {
            let finding = l["finding"].as_str().filter(|f| !f.is_empty())?;
            let finding: String = finding.chars().take(MAX_FINDING).collect();
            let fixed = if l["fix"].is_string() {
                " (since fixed)"
            } else {
                ""
            };
            Some(format!("- {finding}{fixed}"))
        })
        .collect();
    if lines.is_empty() {
        return None;
    }
    Some(format!(
        "Mohar lessons from verified failures on this capability:
{}",
        lines.join(
            "
"
        )
    ))
}

/// Record that the tool ran. This is the host's report, not verification, and never counts toward
/// trust. A failure here can't undo the action, so it is reported on stderr and otherwise ignored.
pub(crate) fn post_tool_use(daemon: &str, p: &Value) {
    let Some(call) = p["tool_use_id"].as_str().filter(|c| !c.is_empty()) else {
        return;
    };
    let req = json!({
        "call_id": call,
        "verifier": "host",
        "result": "unknown",
        "evidence_sha256": evidence_sha256(&p["tool_response"]),
    });
    if let Err(e) = post(daemon, "/v1/outcome", &req) {
        eprintln!("mohar: could not record the outcome of {call}: {e}");
    }
}

/// Ask the daemon to verify the task `agent` just finished. Verification failing to start can't undo
/// anything, so it is reported on stderr and the session carries on.
pub(crate) fn task_done(daemon: &str, p: &Value, agent: &str) {
    let Some(task) = p["session_id"].as_str().filter(|t| !t.is_empty()) else {
        return;
    };
    let req = json!({ "agent": agent, "task": task });
    match post_waiting(daemon, "/v1/verify", &req, VERIFY_TIMEOUT, ANSWER_BYTES) {
        Ok((200, body)) => {
            if let Some(r) = body["result"].as_str() {
                eprintln!("mohar: verified {} actions: {r}", body["verified"]);
            }
        }
        Ok((status, body)) => {
            eprintln!("mohar: verification refused ({status}): {}", body["error"])
        }
        Err(e) => eprintln!("mohar: could not verify the task: {e}"),
    }
}

fn decision_json(decision: &str, reason: &str) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    })
}

fn deny(reason: &str) -> String {
    decision_json("deny", reason).to_string()
}

/// Agents are identified by role, not by session, so their record carries across sessions.
fn agent_id(p: &Value) -> String {
    let role = p["agent_type"]
        .as_str()
        .filter(|t| !t.is_empty())
        .unwrap_or("main");
    format!("agent:claude-code/{role}")
}

/// What the tool acts on, as the receipt's target.
pub(crate) fn target(input: &Value) -> String {
    for key in [
        "file_path",
        "notebook_path",
        "path",
        "url",
        "pattern",
        "query",
        "command",
    ] {
        if let Some(v) = input[key].as_str() {
            return v.chars().take(4096).collect();
        }
    }
    String::new()
}

/// The largest integer RFC 8785 can tell from its neighbours: it writes every number as a 64-bit
/// float, and 2^53 and 2^53 + 1 are the same float.
const MAX_EXACT: f64 = 9_007_199_254_740_991.0;

/// Whether every number in `v` is one its RFC 8785 form can tell from its neighbours.
fn exact(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.as_f64().is_some_and(|f| f.abs() <= MAX_EXACT),
        Value::Array(items) => items.iter().all(exact),
        Value::Object(fields) => fields.values().all(exact),
        _ => true,
    }
}

/// SHA-256 of the RFC 8785 form of a call's arguments, so the same arguments always hash the same.
/// An approval is bound to this hash, so arguments that would share one with a different call are an
/// error, and the caller denies.
pub(crate) fn args_sha256(args: &Value) -> Result<String, String> {
    if !exact(args) {
        return Err(
            "can't tell this call from a similar one: its arguments hold a number past \
             9007199254740991 (2^53 - 1), which canonical JSON rounds. Send it as a string"
                .to_string(),
        );
    }
    // `exact` refused what serde_jcs would; anything else it refuses is denied too.
    let bytes = serde_jcs::to_vec(args)
        .map_err(|e| format!("can't write the arguments as canonical JSON ({e})"))?;
    Ok(sha256_hex(&bytes))
}

/// SHA-256 of what a tool gave back. Nothing is approved by this hash and the tool has already run, so
/// a result RFC 8785 can't write exactly is hashed as plain JSON with its keys sorted.
pub(crate) fn evidence_sha256(v: &Value) -> String {
    args_sha256(v).unwrap_or_else(|_| sha256_hex(v.to_string().as_bytes()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// POST JSON to the daemon. Only loopback addresses are accepted, so the hook never sends tool
/// arguments off the machine.
pub(crate) fn post(daemon: &str, path: &str, body: &Value) -> Result<(u16, Value), String> {
    post_waiting(daemon, path, body, DAEMON_TIMEOUT, ANSWER_BYTES)
}

/// [`post`] for answers that can run long, such as a page of receipts.
pub(crate) fn post_large(daemon: &str, path: &str, body: &Value) -> Result<(u16, Value), String> {
    post_waiting(daemon, path, body, DAEMON_TIMEOUT, LARGE_ANSWER_BYTES)
}

fn post_waiting(
    daemon: &str,
    path: &str,
    body: &Value,
    wait: Duration,
    cap: u64,
) -> Result<(u16, Value), String> {
    let hostport = daemon
        .strip_prefix("http://")
        .unwrap_or(daemon)
        .trim_end_matches('/');
    let addr: SocketAddr = hostport
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    if !addr.ip().is_loopback() {
        return Err(format!("{addr} is not a loopback address"));
    }
    let mut s = TcpStream::connect_timeout(&addr, DAEMON_TIMEOUT).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(DAEMON_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let text = body.to_string();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
    .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.take(cap.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > cap {
        return Err(format!("answer longer than {cap} bytes"));
    }
    let raw = String::from_utf8(raw).map_err(|_| "answer is not UTF-8".to_string())?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or("malformed answer")?;
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("no status in answer")?;
    let value = serde_json::from_str(body).map_err(|_| "answer body is not JSON".to_string())?;
    Ok((status, value))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// A stand-in daemon on a free loopback port that gives every request the same answer and
    /// passes on what it was asked. Returns its URL and the requests' paths and bodies.
    ///
    /// Each connection is served on its own thread, and one that ends early, errors or never sends
    /// is dropped without touching the others. Tests pick "a port nothing listens on" by freeing a
    /// port, and another test's fake can be given that port a moment later, so a stray connection
    /// must never stop the fake answering its own test (#337).
    pub(crate) fn fake(status: u16, body: &str) -> (String, mpsc::Receiver<(String, Value)>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let answer = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(s) = stream else { continue };
                let (tx, answer) = (tx.clone(), answer.clone());
                std::thread::spawn(move || serve(s, &tx, &answer));
            }
        });
        (url, rx)
    }

    /// Read one request from `s`, pass it on and answer it. Gives up quietly on anything else.
    fn serve(mut s: TcpStream, tx: &mpsc::Sender<(String, Value)>, answer: &str) {
        s.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        // Read the head, then exactly Content-Length bytes of body.
        let (path, req) = loop {
            let Ok(n) = s.read(&mut chunk) else { return };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf).to_string();
            if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if rest.len() >= len {
                    let path = head.split(' ').nth(1).unwrap_or("").to_string();
                    break (path, serde_json::from_str(rest).unwrap_or(Value::Null));
                }
            }
        };
        let _ = tx.send((path, req));
        let _ = s.write_all(answer.as_bytes());
        let _ = s.shutdown(std::net::Shutdown::Write);
    }

    #[test]
    fn a_stray_connection_does_not_stop_the_fake_answering() {
        let (url, asked) = fake(200, r#"{"result": "allow", "receipt_seq": 1}"#);
        let addr: SocketAddr = url
            .strip_prefix("http://")
            .and_then(|a| a.parse().ok())
            .expect("addr");
        // One connection that ends at once and one that never sends, both ahead of the real call.
        drop(TcpStream::connect(addr).expect("connect"));
        let _idle = TcpStream::connect(addr).expect("connect");
        let (decision, why) = answer_of(&run(&url, &pre("Bash", json!({"command": "ls"}))));
        assert_eq!(
            (decision.as_str(), why.as_str()),
            ("allow", "Mohar: allowed (receipt 1)")
        );
        assert_eq!(asked.recv().expect("asked").0, "/v1/decide");
    }

    fn run(daemon: &str, payload: &Value) -> String {
        claude_code(daemon, &mut payload.to_string().as_bytes())
    }

    fn answer_of(out: &str) -> (String, String) {
        let v: Value = serde_json::from_str(out).expect("hook output is JSON");
        let h = &v["hookSpecificOutput"];
        (
            h["permissionDecision"].as_str().unwrap_or("").to_string(),
            h["permissionDecisionReason"]
                .as_str()
                .unwrap_or("")
                .to_string(),
        )
    }

    fn pre(tool: &str, input: Value) -> Value {
        json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input,
               "tool_use_id": "toolu_1", "session_id": "s1"})
    }

    /// A port nothing listens on.
    pub(crate) fn closed_port() -> String {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        format!("http://{}", l.local_addr().expect("addr"))
    }

    #[test]
    fn a_daemon_refusal_is_a_deny_that_says_why() {
        let (url, _) = fake(503, r#"{"error": "too many requests in flight"}"#);
        let (decision, why) = answer_of(&run(&url, &pre("Bash", json!({"command": "ls"}))));
        assert_eq!(decision, "deny");
        assert!(why.contains("503: too many requests in flight"), "{why}");
        let (url, _) = fake(500, "{}");
        let (decision, why) = answer_of(&run(&url, &pre("Bash", json!({"command": "ls"}))));
        assert_eq!(decision, "deny");
        assert!(why.contains("no reason given"), "{why}");
    }

    #[test]
    fn any_answer_but_allow_or_escalate_is_a_deny() {
        for (body, expect) in [
            (r#"{"result": "allow"}"#, ("allow", "Mohar: allowed")),
            (r#"{"result": "deny"}"#, ("deny", "Mohar: denied")),
            (
                r#"{"result": "maybe", "receipt_seq": 4}"#,
                (
                    "deny",
                    "Mohar: unexpected answer from the daemon; denying (receipt 4)",
                ),
            ),
            (
                r#"{"no": "result"}"#,
                ("deny", "Mohar: unexpected answer from the daemon; denying"),
            ),
        ] {
            let (url, _) = fake(200, body);
            let (decision, why) = answer_of(&run(&url, &pre("Read", json!({"file_path": "a"}))));
            assert_eq!((decision.as_str(), why.as_str()), expect, "{body}");
        }
    }

    #[test]
    fn a_timed_out_question_says_who_was_last_asked() {
        let body = r#"{"result": "deny", "receipt_seq": 4, "timed_out": ["user:o"]}"#;
        let (url, _) = fake(200, body);
        let (decision, why) = answer_of(&run(&url, &pre("Read", json!({"file_path": "a"}))));
        assert_eq!(decision, "deny");
        assert_eq!(
            why,
            "Mohar: nobody answered in time, the last to be asked was user:o; asking again starts over (receipt 4)"
        );
    }

    #[test]
    fn a_held_request_says_who_is_full_and_when_to_ask_again() {
        for (held, expect) in [
            (
                r#"{"to": ["user:a", "user:b"], "retry_after": 121}"#,
                "Mohar: user:a or user:b can't take more requests this hour; ask again in about 3 min (receipt 4)",
            ),
            (
                r#"{"to": ["user:a"]}"#,
                "Mohar: user:a can't take more requests this hour; ask again in about 60 min (receipt 4)",
            ),
            (r#"{"to": []}"#, "Mohar: denied (receipt 4)"),
        ] {
            let body = format!(r#"{{"result": "deny", "receipt_seq": 4, "held": {held}}}"#);
            let (url, _) = fake(200, &body);
            let (decision, why) = answer_of(&run(&url, &pre("Read", json!({"file_path": "a"}))));
            assert_eq!(
                (decision.as_str(), why.as_str()),
                ("deny", expect),
                "{body}"
            );
        }
    }

    #[test]
    fn malformed_answers_and_payloads_are_denied() {
        let (url, _) = fake(200, "not json");
        assert_eq!(answer_of(&run(&url, &pre("Read", json!({})))).0, "deny");
        let no_tool = json!({"hook_event_name": "PreToolUse", "tool_input": {}});
        let (decision, why) = answer_of(&run(&closed_port(), &no_tool));
        assert_eq!(decision, "deny");
        assert!(why.contains("no tool_name"), "{why}");
        let huge = vec![b' '; (MAX_STDIN + 1) as usize];
        let (decision, why) = answer_of(&claude_code(&closed_port(), &mut huge.as_slice()));
        assert_eq!(decision, "deny");
        assert!(why.contains("could not read"), "{why}");
    }

    /// serde_json's private RawValue key, the way RUSTSEC-2026-0649 and -0650 build their payloads.
    fn raw_value_wrapped(text: &str) -> String {
        let text = text.replace('\\', "\\u005c").replace('"', "\\u0022");
        format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#)
    }

    // RUSTSEC-2026-0649 and -0650 were bugs in serde_json's `raw_value` feature, fixed in 1.0.157.
    // Mohar doesn't use the feature. These two tests fail if anything in the build turns it on, since
    // a key in a hook payload would then stop being plain data.
    #[test]
    fn the_raw_value_key_is_an_ordinary_key_in_a_hook_payload() {
        let smuggled = raw_value_wrapped(r#"{"hook_event_name":"PreToolUse","tool_input":{}}"#);
        let parsed: Value = serde_json::from_str(&smuggled).expect("json");
        assert!(parsed["$serde_json::private::RawValue"].is_string());
        assert_eq!(claude_code(&closed_port(), &mut smuggled.as_bytes()), "");
    }

    #[test]
    fn a_hook_payload_cannot_nest_past_the_depth_limit() {
        let mut nested = "1".to_string();
        for _ in 0..400 {
            nested = raw_value_wrapped(&format!("{}{nested}{}", "[".repeat(120), "]".repeat(120)));
        }
        assert!(nested.len() as u64 <= MAX_STDIN, "{} bytes", nested.len());
        assert_eq!(claude_code(&closed_port(), &mut nested.as_bytes()), "");
    }

    #[test]
    fn a_tool_with_no_known_target_field_has_an_empty_target() {
        let (url, asked) = fake(200, r#"{"result": "allow"}"#);
        run(&url, &pre("TodoWrite", json!({"todos": []})));
        let (_, req) = asked.recv().expect("asked");
        assert_eq!(req["target"], "");
    }

    #[test]
    fn events_the_hook_does_not_handle_get_no_answer() {
        let out = run(&closed_port(), &json!({"hook_event_name": "Notification"}));
        assert_eq!(out, "");
    }

    #[test]
    fn reports_without_ids_send_nothing_and_failures_never_block() {
        let (url, asked) = fake(200, r#"{"receipt_seq": 1}"#);
        assert_eq!(run(&url, &json!({"hook_event_name": "PostToolUse"})), "");
        assert_eq!(run(&url, &json!({"hook_event_name": "Stop"})), "");
        assert!(asked.try_recv().is_err(), "nothing was sent");

        let down = closed_port();
        let post = json!({"hook_event_name": "PostToolUse", "tool_use_id": "toolu_1", "tool_response": {}});
        let stop = json!({"hook_event_name": "Stop", "session_id": "s1"});
        assert_eq!(run(&down, &post), "");
        assert_eq!(run(&down, &stop), "");

        let (refusing, asked) = fake(400, r#"{"error": "agent and task must be non-empty"}"#);
        assert_eq!(run(&refusing, &stop), "");
        assert_eq!(asked.recv().expect("asked").0, "/v1/verify");
    }

    #[test]
    fn lessons_in_the_answer_reach_the_agent_as_context() {
        let body = json!({"result": "allow", "receipt_seq": 9, "lessons": [
            {"finding": "the tests verifier failed Edit on src/a.rs", "failure": "x"},
            {"finding": "the diff verifier failed Edit on src/b.rs", "failure": "y", "fix": "z"},
            {"finding": "", "failure": "w"},
            {"failure": "no finding"},
            {"finding": "x".repeat(MAX_FINDING + 50), "failure": "v"},
        ]});
        let (url, _) = fake(200, &body.to_string());
        let out: Value =
            serde_json::from_str(&run(&url, &pre("Edit", json!({"file_path": "src/a.rs"}))))
                .expect("json");
        let h = &out["hookSpecificOutput"];
        assert_eq!(h["permissionDecision"], "allow");
        let context = h["additionalContext"].as_str().expect("context");
        let lines: Vec<&str> = context.lines().collect();
        assert_eq!(
            lines[..3],
            [
                "Mohar lessons from verified failures on this capability:",
                "- the tests verifier failed Edit on src/a.rs",
                "- the diff verifier failed Edit on src/b.rs (since fixed)",
            ]
        );
        assert_eq!(lines.len(), 4, "empty and missing findings are skipped");
        assert_eq!(
            lines[3].chars().count(),
            2 + MAX_FINDING,
            "long findings are cut"
        );
    }

    #[test]
    fn no_lessons_means_no_context() {
        for body in [
            r#"{"result": "allow"}"#,
            r#"{"result": "allow", "lessons": []}"#,
            r#"{"result": "allow", "lessons": "nope"}"#,
            r#"{"result": "allow", "lessons": [{"finding": ""}]}"#,
        ] {
            let (url, _) = fake(200, body);
            let out: Value =
                serde_json::from_str(&run(&url, &pre("Read", json!({"file_path": "a"}))))
                    .expect("json");
            assert!(
                out["hookSpecificOutput"].get("additionalContext").is_none(),
                "{body}"
            );
        }
    }

    #[test]
    fn an_escalation_routed_to_a_person_waits_for_them_instead_of_asking_here() {
        let (url, _) = fake(
            200,
            r#"{"result": "escalate", "receipt_seq": 4, "approver": {"to": ["user:lead-1", "user:o"], "via": "owners"}}"#,
        );
        let (decision, why) = answer_of(&run(&url, &pre("Edit", json!({"file_path": "a"}))));
        assert_eq!(decision, "deny");
        assert!(
            why.contains("waiting for user:lead-1 or user:o to approve this exact action"),
            "{why}"
        );
        for approver in [
            r#"null"#,
            r#"{"to": []}"#,
            r#"{"to": [""]}"#,
            r#"{"to": "x"}"#,
        ] {
            let (url, _) = fake(
                200,
                &format!(r#"{{"result": "escalate", "approver": {approver}}}"#),
            );
            let (decision, _) = answer_of(&run(&url, &pre("Edit", json!({"file_path": "a"}))));
            assert_eq!(decision, "ask", "{approver}");
        }
    }

    #[test]
    fn an_overdue_plan_is_named_in_the_reason() {
        let (url, _) = fake(
            200,
            r#"{"result": "escalate", "receipt_seq": 3, "remediation": {"overdue": true}}"#,
        );
        let (decision, why) = answer_of(&run(&url, &pre("Edit", json!({"file_path": "a"}))));
        assert_eq!(decision, "ask");
        assert!(
            why.ends_with(
                "(receipt 3); its remediation plan is overdue and needs a person to extend it"
            ),
            "{why}"
        );
        let (url, _) = fake(
            200,
            r#"{"result": "escalate", "remediation": {"overdue": false}}"#,
        );
        let (_, why) = answer_of(&run(&url, &pre("Edit", json!({"file_path": "a"}))));
        assert!(!why.contains("overdue"), "{why}");
    }

    /// Numbers past 2^53 share a float with their neighbours, so their hashes would collide.
    pub(crate) const INEXACT: [&str; 6] = [
        "9007199254740992",
        "9007199254740993",
        "-9007199254740992",
        "18446744073709551615",
        "100000000000000000000000001",
        "1e300",
    ];

    #[test]
    fn a_call_with_a_number_too_large_to_hash_exactly_is_denied_without_asking() {
        let (url, asked) = fake(200, r#"{"result": "allow", "receipt_seq": 1}"#);
        let run = |input: &str| {
            let p = format!(
                r#"{{"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": {input}}}"#
            );
            let out = claude_code(&url, &mut p.as_bytes());
            serde_json::from_str::<Value>(&out).expect("json")["hookSpecificOutput"].clone()
        };
        for n in INEXACT {
            for input in [
                format!(r#"{{"id": {n}}}"#),
                format!(r#"{{"rows": [{{"id": 1}}, {{"id": {n}}}]}}"#),
            ] {
                let out = run(&input);
                assert_eq!(out["permissionDecision"], "deny", "{input}: {out}");
                let why = out["permissionDecisionReason"].as_str().unwrap_or("");
                assert!(why.contains("as a string"), "{input}: {why}");
            }
        }
        assert!(asked.try_recv().is_err(), "the daemon was never asked");
        // The largest exact integers, and a large one sent as a string, go through.
        for n in [
            "9007199254740991",
            "-9007199254740991",
            "0.5",
            r#""9007199254740993""#,
        ] {
            let out = run(&format!(r#"{{"id": {n}}}"#));
            assert_eq!(out["permissionDecision"], "allow", "{n}: {out}");
        }
    }

    #[test]
    fn a_result_with_large_numbers_is_still_recorded_with_its_own_hash() {
        let (url, asked) = fake(200, "{}");
        let mut seen = Vec::new();
        for n in ["9007199254740992", "9007199254740993"] {
            let p = format!(
                r#"{{"hook_event_name": "PostToolUse", "tool_use_id": "t1", "tool_response": {{"id": {n}}}}}"#
            );
            assert_eq!(claude_code(&url, &mut p.as_bytes()), "");
            let (path, req) = asked.recv().expect("asked");
            assert_eq!(path, "/v1/outcome");
            seen.push(req["evidence_sha256"].clone());
        }
        assert_eq!(seen[0].as_str().map(str::len), Some(64));
        assert_ne!(seen[0], seen[1]);
    }

    /// The Go ADK plugin hashes arguments itself, so both sides are held to one file of vectors.
    #[test]
    fn adk_vectors_match() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../integrations/adk-go/testdata/args-sha256.json"
        );
        let text = std::fs::read_to_string(path).expect("vectors");
        let file: Value = serde_json::from_str(&text).expect("vectors are JSON");
        let cases = file["cases"].as_array().expect("cases");
        assert!(cases.len() >= 10, "too few vectors");
        let mut wrong = Vec::new();
        for case in cases {
            let got = args_sha256(&case["args"]).ok();
            if case["sha256"].as_str() != got.as_deref() {
                wrong.push(format!("{}: {got:?}", case["name"]));
            }
        }
        assert!(wrong.is_empty(), "vectors disagree:\n{}", wrong.join("\n"));
    }
}
