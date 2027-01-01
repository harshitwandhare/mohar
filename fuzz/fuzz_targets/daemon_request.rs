//! Arbitrary bytes as requests to `mohar daemon`: the request reader, then every endpoint's body
//! parser and handler, against a fresh log for each input. Every request must get an answer with a
//! known status and a JSON body, an error must say what was wrong, and nothing may panic or hang.
#![no_main]

// The daemon lives in the CLI binary, which has no library target. These modules are all it uses
// from the CLI, so they are compiled here as they are.
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/clock.rs"]
mod clock;
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/daemon.rs"]
mod daemon;
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/load.rs"]
mod load;
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/prediction.rs"]
mod prediction;
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/recheck.rs"]
mod recheck;
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/telemetry.rs"]
mod telemetry;
#[allow(dead_code)]
#[path = "../../crates/mohar-cli/src/walk.rs"]
mod walk;

use clock::now_rfc3339;

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use libfuzzer_sys::fuzz_target;
use mohar_core::{SigningKey, public_key_string};
use serde_json::{Value, json};

/// Every endpoint, so a body can be sent to each without the fuzzer having to spell the path.
const ENDPOINTS: [&str; 16] = [
    "/v1/decide",
    "/v1/outcome",
    "/v1/verify",
    "/v1/person",
    "/v1/approve",
    "/v1/refuse",
    "/v1/escalation",
    "/v1/batch",
    "/v1/predictions",
    "/v1/load",
    "/v1/rechecks",
    "/v1/trust",
    "/v1/receipts",
    "/v1/people",
    "/v1/checkpoint",
    "/v1/nothing",
];

/// What the daemon may answer with. A 500 means a write failed or a receipt of our own didn't hash,
/// neither of which a request should be able to cause on a working disk.
const STATUSES: [u16; 12] = [200, 400, 403, 404, 405, 408, 409, 411, 413, 415, 431, 501];

/// Requests in one input are separated by this line, so a decision and its outcome, approval or
/// verification can meet in one log.
const SEPARATOR: &[u8] = b"\n--\n";

/// A project with people, delegations and a two-person capability, so routing, approvals and the
/// people directory are reached, and no test command, so verifying a task never starts a process
/// beyond git.
fn policy() -> Value {
    json!({"version": 1,
        "capabilities": {
            "fs.read": {"risk": "none", "reversible": true, "ceiling": 2},
            "fs.edit.docs": {"risk": "low", "reversible": true, "ceiling": 2},
            "fs.edit.code": {"risk": "medium", "reversible": true, "ceiling": 2},
            "db.migrate": {"risk": "high", "reversible": false, "ceiling": 1}},
        "gates": {"two_person": ["db.migrate"]},
        "rules": [
            {"tools": ["Read"], "paths": ["**"], "capability": "fs.read"},
            {"tools": ["Edit", "Write"], "paths": ["docs/**"], "capability": "fs.edit.docs"},
            {"tools": ["Edit", "Write"], "paths": ["**"], "capability": "fs.edit.code"},
            {"tools": ["Bash"], "commands": ["migrate*"], "capability": "db.migrate"}],
        "people": {
            "owners": ["user:owner-1"],
            "escalation_timeout_secs": 60,
            "members": {
                "user:dev-1": {"holds": ["fs.edit.docs"], "reports_to": "user:lead-1"},
                "user:lead-1": {"holds": ["fs.edit.*", "db.migrate"]}},
            "delegations": [{"agent": "agent:fuzz/*", "from": "user:dev-1"}]}})
}

/// A new log in a directory of its own, from a fixed key, so an input does the same thing every time
/// it runs. The directory above it is the policy's root and is not a git repository. The log syncs
/// every receipt to disk, so it goes in memory (/dev/shm) where there is such a place.
fn fresh_log(strict: bool) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let shm = Path::new("/dev/shm");
    let tmp = if shm.is_dir() {
        shm.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    let base = tmp.join(format!(
        "mohar-fuzz-daemon-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let dir = base.join("log");
    std::fs::create_dir_all(&dir).expect("a temporary directory");
    let seed = [7u8; 32];
    let key = SigningKey::from_seed(&seed);
    std::fs::write(dir.join("key.ed25519"), seed).expect("the key");
    std::fs::write(
        dir.join("public.key"),
        public_key_string(&key.verifying_key()) + "\n",
    )
    .expect("the public key");
    if strict {
        std::fs::write(dir.join("privacy.key"), [9u8; 32]).expect("the privacy key");
    }
    std::fs::write(dir.join("receipts.jsonl"), b"").expect("the log");
    std::fs::write(dir.join("policy.json"), policy().to_string()).expect("the policy");
    dir
}

/// Where a request must end up.
#[derive(Debug, PartialEq)]
enum Expect {
    /// Sent as the fuzzer wrote it: any answer will do.
    Anything,
    /// A well-formed request within the limits: an endpoint must answer it.
    Endpoint,
    /// The reader must refuse it with this status before any endpoint sees it.
    Refused(u16),
}

/// One request as the daemon reads it, and where it must end up. The low four bits of `mode` pick the
/// endpoint and the next three how the body is sent: as it is (0 to 4), with a Content-Length one past
/// it (5), or padded with spaces to exactly the body limit (6) or one byte past it (7). The high bit
/// sends `body` as it is, head included, so the reader's own refusals are reached too.
fn request(mode: u8, body: &[u8]) -> (Vec<u8>, Expect) {
    if mode & 0x80 != 0 {
        return (body.to_vec(), Expect::Anything);
    }
    let path = ENDPOINTS[usize::from(mode & 0x0f) % ENDPOINTS.len()];
    let variant = (mode >> 4) & 0x07;
    let mut body = body.to_vec();
    match variant {
        6 => body.resize(body.len().max(daemon::MAX_BODY), b' '),
        7 => body.resize(body.len().max(daemon::MAX_BODY + 1), b' '),
        _ => {}
    }
    let length = body.len() + usize::from(variant == 5);
    let expect = if length > daemon::MAX_BODY {
        Expect::Refused(413)
    } else if variant == 5 {
        Expect::Refused(400)
    } else {
        Expect::Endpoint
    };
    let mut out = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n"
    )
    .into_bytes();
    out.extend_from_slice(&body);
    (out, expect)
}

fn split(input: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    let mut rest = input;
    while let Some(i) = rest.windows(SEPARATOR.len()).position(|w| w == SEPARATOR) {
        parts.push(&rest[..i]);
        rest = &rest[i + SEPARATOR.len()..];
    }
    parts.push(rest);
    parts
}

fn check(status: u16, answer: &Value, sent: &[u8]) {
    assert!(
        STATUSES.contains(&status),
        "status {status} for {:?}: {answer}",
        String::from_utf8_lossy(sent)
    );
    assert!(
        answer.is_object(),
        "the answer is not a JSON object: {answer}"
    );
    if status != 200 {
        assert!(
            answer["error"].as_str().is_some_and(|e| !e.is_empty()),
            "status {status} without an error message: {answer}"
        );
    }
}

fn remove(dir: &Path) {
    if let Some(base) = dir.parent() {
        let _ = std::fs::remove_dir_all(base);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, input)) = data.split_first() else {
        return;
    };
    let dir = fresh_log(first & 1 == 1);
    let state = daemon::open(&dir, None, None, 1).expect("a fresh log opens");
    for part in split(input) {
        let Some((&mode, body)) = part.split_first() else {
            continue;
        };
        let (sent, expect) = request(mode, body);
        let (status, answer, reached) = match daemon::exchange(&state, &mut Cursor::new(&sent)) {
            Ok((status, answer)) => (status, answer, true),
            Err((status, answer)) => (status, answer, false),
        };
        check(status, &answer, &sent);
        match expect {
            Expect::Anything => {}
            Expect::Endpoint => assert!(
                reached,
                "a well-formed request of {} bytes was refused by the reader: {status} {answer}",
                sent.len()
            ),
            Expect::Refused(want) => assert!(
                !reached && status == want,
                "expected the reader to refuse with {want}, got {status} {answer} (reached an endpoint: {reached})"
            ),
        }
    }
    drop(state);
    // Whatever was written must still open as a log: a request can't leave the chain broken.
    let reopened = daemon::open(&dir, None, None, 1);
    remove(&dir);
    if let Err(e) = reopened {
        panic!("the log no longer opens after these requests: {e}");
    }
});
