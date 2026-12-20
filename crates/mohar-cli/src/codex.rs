//! `mohar hook codex`: the command OpenAI Codex runs for PreToolUse, PostToolUse, Stop and
//! SubagentStop.
//!
//! Payload fields and answers follow https://developers.openai.com/codex/hooks as read in December
//! 2026. Three things differ from Claude Code and shape this file. Codex has no `ask` answer for a
//! hook (it counts as a failed hook and the tool runs), so anything a person would decide is denied
//! here. Edits arrive as `apply_patch` with the patch text as the command, so a patch is turned into
//! the edit of the one file it touches before the daemon classifies it. And a hook that errors or
//! times out doesn't stop the call, so every way this code can end on a call it can't decide is a
//! deny: exit code 2 with the reason on stderr, the answer Codex documents for blocking.

use std::io::Read;
use std::path::Path;

use serde_json::{Value, json};

use crate::hook;

/// Every receipt from this host is under one agent: Codex's payload doesn't say which agent asked.
const AGENT: &str = "agent:codex/main";

/// The hook's answer to Codex: what to print on each stream and the exit code.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub stdout: String,
    pub stderr: String,
    pub code: u8,
}

impl Answer {
    fn quiet() -> Self {
        Self {
            stdout: String::new(),
            stderr: String::new(),
            code: 0,
        }
    }

    fn deny(reason: &str) -> Self {
        Self {
            stdout: String::new(),
            stderr: format!("{reason}\n"),
            code: 2,
        }
    }
}

/// Run the hook on one Codex payload.
pub fn codex(daemon: &str, input: &mut dyn Read) -> Answer {
    let mut raw = Vec::new();
    if input
        .take(hook::MAX_STDIN + 1)
        .read_to_end(&mut raw)
        .is_err()
        || raw.len() as u64 > hook::MAX_STDIN
    {
        return Answer::deny("Mohar could not read the hook payload");
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&raw) else {
        return Answer::deny("Mohar could not parse the hook payload");
    };
    match payload["hook_event_name"].as_str() {
        Some("PreToolUse") => pre_tool_use(daemon, &payload),
        Some("PostToolUse") => {
            hook::post_tool_use(daemon, &payload);
            Answer::quiet()
        }
        Some("Stop") | Some("SubagentStop") => {
            hook::task_done(daemon, &payload, AGENT);
            Answer::quiet()
        }
        // PermissionRequest and the rest: nothing to decide, so Codex carries on as it would.
        _ => Answer::quiet(),
    }
}

fn pre_tool_use(daemon: &str, p: &Value) -> Answer {
    let tool = p["tool_name"].as_str().unwrap_or("");
    if tool.is_empty() {
        return Answer::deny("Mohar got a PreToolUse payload with no tool_name");
    }
    let input = &p["tool_input"];
    let (tool, target) = match tool {
        "apply_patch" => match patch_target(input, p["cwd"].as_str()) {
            Ok(edit) => edit,
            Err(why) => return Answer::deny(&format!("Mohar: {why}")),
        },
        "Bash" => match input["command"].as_str() {
            Some(command) => ("Bash", command.chars().take(4096).collect()),
            None => return Answer::deny("Mohar got a Bash call with no command string; denying"),
        },
        other => (other, hook::target(input)),
    };
    // The approval binds to every argument, the whole patch included.
    let args_sha256 = match hook::args_sha256(input) {
        Ok(hash) => hash,
        Err(why) => return Answer::deny(&format!("Mohar {why}; denying")),
    };
    let mut req = json!({
        "agent": AGENT,
        "tool": tool,
        "target": target,
        "args_sha256": args_sha256,
    });
    if let Some(call) = p["tool_use_id"].as_str().filter(|c| !c.is_empty()) {
        req["call_id"] = json!(call);
    }
    if let Some(task) = p["session_id"].as_str().filter(|t| !t.is_empty()) {
        req["task"] = json!(task);
    }
    let (decision, why, answer) = hook::decide(daemon, &req);
    match decision {
        "allow" => match hook::lessons_context(&answer["lessons"]) {
            Some(context) => Answer {
                stdout: json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "additionalContext": context,
                    }
                })
                .to_string(),
                stderr: String::new(),
                code: 0,
            },
            // A plain allow is said by saying nothing.
            None => Answer::quiet(),
        },
        "ask" => Answer::deny(&format!(
            "{why}. Codex hooks can't hand a call to a person, so it is denied; name an approver \
             under `people` in the Mohar policy and they can approve this exact call with `mohar approve`"
        )),
        _ => Answer::deny(&why),
    }
}

/// The edit an `apply_patch` call makes, as the tool and absolute path the policy classifies. Only a
/// patch that adds or updates exactly one file is one edit; anything else is refused with a reason
/// the model can act on.
fn patch_target(input: &Value, cwd: Option<&str>) -> Result<(&'static str, String), String> {
    let Some(patch) = input["command"].as_str() else {
        return Err("apply_patch call with no patch text; denying".to_string());
    };
    let files = patch_files(patch)?;
    let [(op, path)] = files.as_slice() else {
        return Err(format!(
            "this patch touches {} files and Mohar decides one file at a time; send one patch per file",
            files.len()
        ));
    };
    let tool = match *op {
        "Add" => "Write",
        "Update" => "Edit",
        _ => {
            return Err(format!(
                "a patch that {} a file isn't decided yet; only Add File and Update File are",
                if *op == "Delete" { "deletes" } else { "moves" }
            ));
        }
    };
    let path = Path::new(path);
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match cwd.filter(|c| Path::new(c).is_absolute()) {
            Some(cwd) => Path::new(cwd).join(path),
            None => {
                return Err(
                    "the patch names a relative path and the payload has no absolute cwd; denying"
                        .to_string(),
                );
            }
        }
    };
    Ok((tool, full.to_string_lossy().chars().take(4096).collect()))
}

/// The file operations in a Codex patch, in order: `Add`, `Update`, `Delete` or `Move` with the path
/// each names. The patch must open with `*** Begin Patch` and close with `*** End Patch`; any other
/// line starting `*** ` that isn't a known header is an error, since it could name a file this code
/// doesn't see.
fn patch_files(patch: &str) -> Result<Vec<(&'static str, String)>, String> {
    let bad = |what: &str| Err(format!("the patch {what}; denying"));
    let lines: Vec<&str> = patch
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let first = lines.iter().position(|l| !l.trim().is_empty());
    let last = lines.iter().rposition(|l| !l.trim().is_empty());
    let (Some(first), Some(last)) = (first, last) else {
        return bad("is empty");
    };
    if lines[first].trim() != "*** Begin Patch" {
        return bad("doesn't open with *** Begin Patch");
    }
    if last == first || lines[last].trim() != "*** End Patch" {
        return bad("doesn't close with *** End Patch");
    }
    let mut files = Vec::new();
    for line in &lines[first + 1..last] {
        let Some(header) = line.strip_prefix("*** ") else {
            continue;
        };
        let op = [
            ("Add File: ", "Add"),
            ("Update File: ", "Update"),
            ("Delete File: ", "Delete"),
            ("Move to: ", "Move"),
        ]
        .iter()
        .find_map(|(prefix, op)| header.strip_prefix(prefix).map(|path| (*op, path.trim())));
        match op {
            Some((_, "")) => return bad("names an empty path"),
            Some((op, path)) => files.push((op, path.to_string())),
            None if header.trim() == "End of File" => {}
            None => return bad(&format!("has a header Mohar doesn't know (*** {header})")),
        }
    }
    if files.is_empty() {
        return bad("names no file");
    }
    Ok(files)
}

/// The hooks.json that runs this hook on every Codex tool call and task end.
pub fn config() -> Value {
    let handler = |timeout: u64| {
        json!([{
            "matcher": "*",
            "hooks": [{
                "type": "command",
                "command": "mohar hook codex",
                "timeout": timeout,
                "statusMessage": "Asking Mohar",
            }],
        }])
    };
    json!({
        "hooks": {
            "PreToolUse": handler(30),
            "PostToolUse": handler(30),
            // Verifying a task runs its tests.
            "Stop": handler(900),
            "SubagentStop": handler(900),
        }
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::hook::tests::fake;
    use std::time::Duration;

    const ALLOW: &str = r#"{"result":"allow","receipt_seq":1}"#;

    fn run(daemon: &str, payload: &Value) -> Answer {
        codex(daemon, &mut payload.to_string().as_bytes())
    }

    /// A port nothing listens on.
    fn closed() -> String {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr")
            .port();
        format!("http://127.0.0.1:{port}")
    }

    /// An absolute directory on this OS: Codex sends `C:\...` on Windows.
    const CWD: &str = if cfg!(windows) {
        "C:\\work\\repo"
    } else {
        "/work/repo"
    };
    const ABS: &str = if cfg!(windows) {
        "C:\\abs\\new.md"
    } else {
        "/abs/new.md"
    };

    /// Shaped like the PreToolUse payload on the Codex hooks page: the common fields, the
    /// turn-scoped ones and the tool fields.
    fn pre(tool: &str, input: Value) -> Value {
        json!({
            "session_id": "thr_1", "transcript_path": null, "cwd": CWD,
            "hook_event_name": "PreToolUse", "model": "gpt-5.5-codex", "turn_id": "turn_1",
            "permission_mode": "default", "tool_name": tool, "tool_use_id": "call_1",
            "tool_input": input,
        })
    }

    fn patch(body: &str) -> Value {
        json!({ "command": format!("*** Begin Patch\n{body}\n*** End Patch\n") })
    }

    fn asked(rx: &std::sync::mpsc::Receiver<(String, Value)>) -> Value {
        let (path, req) = rx.recv_timeout(Duration::from_secs(5)).expect("asked");
        assert_eq!(path, "/v1/decide");
        req
    }

    #[test]
    fn an_allowed_call_says_nothing_and_exits_zero() {
        let (url, rx) = fake(200, ALLOW);
        let out = run(&url, &pre("Bash", json!({"command": "ls -la"})));
        assert_eq!(out, Answer::quiet());
        let req = asked(&rx);
        assert_eq!(req["agent"], AGENT);
        assert_eq!(req["tool"], "Bash");
        assert_eq!(req["target"], "ls -la");
        assert_eq!(req["call_id"], "call_1");
        assert_eq!(req["task"], "thr_1");
        assert_eq!(
            req["args_sha256"].as_str(),
            hook::args_sha256(&json!({"command": "ls -la"}))
                .ok()
                .as_deref()
        );
    }

    #[test]
    fn lessons_go_back_as_context_with_an_allow() {
        let (url, _rx) = fake(
            200,
            r#"{"result":"allow","receipt_seq":4,"lessons":[{"finding":"ran the wrong suite"}]}"#,
        );
        let out = run(&url, &pre("Bash", json!({"command": "cargo test"})));
        assert_eq!(out.code, 0);
        let v: Value = serde_json::from_str(&out.stdout).expect("json");
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert!(
            v["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap_or("")
                .contains("ran the wrong suite")
        );
        assert!(
            v["hookSpecificOutput"].get("permissionDecision").is_none(),
            "context only: Codex treats unknown decisions as a failed hook"
        );
    }

    #[test]
    fn a_deny_exits_two_with_the_reason_on_stderr() {
        let (url, _rx) = fake(
            200,
            r#"{"result":"deny","receipt_seq":2,"reason":"push to main"}"#,
        );
        let out = run(
            &url,
            &pre("Bash", json!({"command": "git push origin main"})),
        );
        assert_eq!(out.code, 2);
        assert!(out.stdout.is_empty());
        assert!(out.stderr.contains("refused by a gate: push to main"));
    }

    #[test]
    fn an_escalation_is_a_deny_because_codex_cannot_ask() {
        let (url, _rx) = fake(200, r#"{"result":"escalate","receipt_seq":3}"#);
        let out = run(&url, &pre("Bash", json!({"command": "rm -rf build"})));
        assert_eq!(out.code, 2, "never an ask: Codex runs the tool on one");
        assert!(!out.stdout.contains("ask"));
        assert!(out.stderr.contains("a person decides"));
        assert!(out.stderr.contains("mohar approve"));
    }

    #[test]
    fn anything_unclear_is_a_deny() {
        let unreachable = run(&closed(), &pre("Bash", json!({"command": "ls"})));
        assert_eq!(unreachable.code, 2);
        assert!(unreachable.stderr.contains("unreachable"));
        let (url, _rx) = fake(200, r#"{"result":"maybe"}"#);
        assert_eq!(run(&url, &pre("Bash", json!({"command": "ls"}))).code, 2);
        let (url, _rx) = fake(500, r#"{"error":"boom"}"#);
        assert_eq!(run(&url, &pre("Bash", json!({"command": "ls"}))).code, 2);
        let off = run(
            "http://203.0.113.7:7878",
            &pre("Bash", json!({"command": "ls"})),
        );
        assert!(off.stderr.contains("loopback"));
    }

    #[test]
    fn payloads_it_cannot_read_are_denied_without_asking() {
        let url = closed();
        for bad in [&b"not json"[..], &b""[..]] {
            let out = codex(&url, &mut &bad[..]);
            assert_eq!(out.code, 2);
            assert!(out.stderr.contains("parse"));
        }
        let huge = vec![b' '; (hook::MAX_STDIN + 1) as usize];
        assert!(codex(&url, &mut huge.as_slice()).stderr.contains("read"));
        let mut no_tool = pre("Bash", json!({"command": "ls"}));
        no_tool["tool_name"] = json!("");
        assert!(run(&url, &no_tool).stderr.contains("no tool_name"));
        let shell_array = pre("Bash", json!({"command": ["bash", "-lc", "ls"]}));
        assert!(run(&url, &shell_array).stderr.contains("no command string"));
        let big = pre(
            "Bash",
            json!({"command": "ls", "n": 9_007_199_254_740_993u64}),
        );
        assert!(run(&url, &big).stderr.contains("2^53 - 1"));
    }

    #[test]
    fn a_one_file_patch_is_decided_as_an_edit_of_that_file() {
        let (url, rx) = fake(200, ALLOW);
        let input = patch("*** Update File: src/a.rs\n@@\n-old\n+new");
        assert_eq!(run(&url, &pre("apply_patch", input.clone())).code, 0);
        let req = asked(&rx);
        assert_eq!(req["tool"], "Edit");
        assert_eq!(
            req["target"].as_str(),
            Some(Path::new(CWD).join("src/a.rs").to_string_lossy().as_ref())
        );
        assert_eq!(
            req["args_sha256"].as_str(),
            hook::args_sha256(&input).ok().as_deref(),
            "the approval binds the whole patch"
        );
        run(
            &url,
            &pre("apply_patch", patch(&format!("*** Add File: {ABS}\n+hi"))),
        );
        let req = asked(&rx);
        assert_eq!(
            (req["tool"].as_str(), req["target"].as_str()),
            (Some("Write"), Some(ABS))
        );
    }

    #[test]
    fn other_patches_are_denied_without_asking() {
        let url = closed();
        let cases = [
            (
                patch("*** Update File: a.rs\n@@\n-a\n+b\n*** Update File: b.rs\n@@\n-a\n+b"),
                "2 files",
            ),
            (
                patch("*** Update File: a.rs\n*** Move to: b.rs\n@@\n-a\n+b"),
                "2 files",
            ),
            (patch("*** Delete File: a.rs"), "deletes"),
            (patch("*** Move to: b.rs"), "moves"),
            (patch("*** Add File: \n+x"), "empty path"),
            (patch("*** Frobnicate File: a.rs"), "doesn't know"),
            (patch("+just text"), "names no file"),
            (
                json!({"command": "*** Update File: a.rs\n*** End Patch"}),
                "open with",
            ),
            (
                json!({"command": "*** Begin Patch\n*** Update File: a.rs\n"}),
                "close with",
            ),
            (json!({"command": "*** Begin Patch\n"}), "close with"),
            (json!({"command": "   \n"}), "is empty"),
            (json!({"patch": "x"}), "no patch text"),
        ];
        for (input, why) in cases {
            let out = run(&url, &pre("apply_patch", input.clone()));
            assert_eq!(out.code, 2, "{input}");
            assert!(out.stderr.contains(why), "{input}: {}", out.stderr);
            assert!(
                !out.stderr.contains("unreachable"),
                "{input}: decided before asking"
            );
        }
        let mut no_cwd = pre("apply_patch", patch("*** Update File: a.rs\n@@\n-a\n+b"));
        no_cwd["cwd"] = json!("relative/dir");
        assert!(run(&url, &no_cwd).stderr.contains("no absolute cwd"));
    }

    #[test]
    fn patch_headers_inside_content_or_with_crlf_are_read_right() {
        let files = patch_files(
            "*** Begin Patch\r\n*** Add File: a.md\r\n+*** Update File: b.rs\r\n*** End of File\r\n*** End Patch\r\n",
        )
        .expect("parses");
        assert_eq!(files, vec![("Add", "a.md".to_string())]);
    }

    #[test]
    fn other_events_are_recorded_or_passed_over() {
        let (url, rx) = fake(200, r#"{"ok":true}"#);
        let post = json!({
            "session_id": "thr_1", "transcript_path": null, "cwd": "/work/repo",
            "hook_event_name": "PostToolUse", "model": "gpt-5.5-codex", "turn_id": "turn_1",
            "permission_mode": "default", "tool_name": "Bash", "tool_use_id": "call_1",
            "tool_input": {"command": "ls"}, "tool_response": "a\nb\n",
        });
        assert_eq!(run(&url, &post), Answer::quiet());
        let (path, req) = rx.recv_timeout(Duration::from_secs(5)).expect("outcome");
        assert_eq!(
            (path.as_str(), req["call_id"].as_str()),
            ("/v1/outcome", Some("call_1"))
        );
        let (url, rx) = fake(200, r#"{"result":"pass","verified":1}"#);
        let stop = json!({"session_id": "thr_1", "transcript_path": null, "cwd": "/work/repo",
            "hook_event_name": "Stop", "model": "gpt-5.5-codex", "turn_id": "turn_1"});
        assert_eq!(run(&url, &stop), Answer::quiet());
        let (path, req) = rx.recv_timeout(Duration::from_secs(5)).expect("verify");
        assert_eq!(path, "/v1/verify");
        assert_eq!(
            (req["agent"].as_str(), req["task"].as_str()),
            (Some(AGENT), Some("thr_1"))
        );
        let ask = json!({"session_id": "thr_1", "hook_event_name": "PermissionRequest",
            "tool_name": "Bash", "tool_input": {"command": "ls", "description": null}});
        assert_eq!(run(&closed(), &ask), Answer::quiet());
    }

    #[test]
    fn the_config_runs_on_every_tool_and_gives_verification_time() {
        let c = config();
        for event in ["PreToolUse", "PostToolUse", "Stop", "SubagentStop"] {
            let group = &c["hooks"][event][0];
            assert_eq!(group["matcher"], "*", "{event}");
            assert_eq!(group["hooks"][0]["command"], "mohar hook codex");
            assert_eq!(group["hooks"][0]["type"], "command");
        }
        assert!(c["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"].as_u64() > Some(10));
        assert!(c["hooks"]["Stop"][0]["hooks"][0]["timeout"].as_u64() >= Some(890));
    }
}
