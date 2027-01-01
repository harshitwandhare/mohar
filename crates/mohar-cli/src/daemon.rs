//! `mohar daemon`: the local service that adapters ask for decisions and report outcomes to.
//!
//! It listens on a loopback address only, speaks just enough HTTP/1.1 for two JSON endpoints, and
//! signs every decision and outcome into the log through `FileLog`, which holds the writer lock for
//! as long as the daemon runs. Answers come from the trust ledger, which is rebuilt from the log on
//! start: trust exists only as signed receipts.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mohar_core::lessons::{Book, Lesson};
use mohar_core::policy::{Policy, Risk};
use mohar_core::predict::Prediction;
use mohar_core::privacy::is_pseudonym;
use mohar_core::store::{FileLog, OpenError, for_each_log_receipt};
use mohar_core::trust::{HumanReview, Ledger, Outcome, Severity, Standing, sampled_at};
use mohar_core::{
    Action, Decision, Entry, Person, Receipt, VERSION, Verification, action_sha256, receipt_hash,
};
use serde::Deserialize;

use crate::load::{self, Load};
use crate::prediction::{Ask, Predictions};
use crate::recheck::Rechecks;
use crate::telemetry::{self, Event, Telemetry};
use crate::walk::{self, Walks};
use serde_json::json;

/// Largest request head (request line and headers) the daemon reads.
const MAX_HEAD: usize = 8 * 1024;
/// Largest request body: a decision or an outcome is a few hundred bytes.
pub(crate) const MAX_BODY: usize = 64 * 1024;
/// Longest value accepted in an identifier field.
const MAX_FIELD: usize = 512;
/// Longest target (a path, a branch, a command line).
const MAX_TARGET: usize = 4096;
/// Lessons handed back with a decision: the most recent ones, so the answer stays small.
const MAX_LESSONS: usize = 5;
/// How long a person's approval waits to be used, in seconds. It is used once, by the exact action.
const APPROVAL_SECS: u64 = 3_600;
/// Receipts the daemon keeps in memory for `/v1/receipts`, newest last.
const RECENT: usize = 1_000;
/// Most receipts one `/v1/receipts` answer carries, and how many it carries when the body doesn't say.
const MAX_RECEIPTS: usize = RECENT;
const DEFAULT_RECEIPTS: usize = 100;

pub struct Config {
    pub addr: SocketAddr,
    /// Requests being handled at once; past this the daemon answers 503 instead of queueing.
    pub max_inflight: usize,
    /// How long a client may take to send its request or read the answer.
    pub io_timeout: Duration,
    /// Exit when stdin closes, so a parent process can stop the daemon by closing the pipe.
    pub exit_on_stdin_eof: bool,
    /// Where to send OpenTelemetry (OTLP/HTTP JSON), if anywhere. Loopback only.
    pub otlp_endpoint: Option<String>,
    /// Rotate receipts.jsonl into a segment at this size; never when `None`.
    pub segment_bytes: Option<u64>,
}

/// People's approval of one exact action by one agent, not yet used. It can be used once `by` holds as
/// many different people as the capability needs.
#[derive(Clone)]
struct Approval {
    agent_id: String,
    action: Action,
    until: u64,
    by: Vec<String>,
    needed: usize,
}

impl Approval {
    fn complete(&self) -> bool {
        self.by.len() >= self.needed
    }
}

/// A decision that has no outcome yet: enough to write the follow-up receipt.
#[derive(Clone)]
struct Pending {
    agent_id: String,
    action: Action,
    decision: Decision,
}

pub(crate) struct State {
    log: Mutex<Inner>,
    policy: Policy,
    /// The log directory, absolute. The daemon writes there during every task, so it is never part of
    /// what a task changed.
    log_dir: PathBuf,
    inflight: AtomicUsize,
    max_inflight: usize,
    /// The OpenTelemetry exporter, when one was asked for.
    telemetry: Option<Telemetry>,
    /// The log's seed for review sampling.
    review_seed: [u8; 32],
}

struct Inner {
    log: FileLog,
    pending: HashMap<u64, Pending>,
    /// Host call ids (Claude Code's tool_use_id) to the decision they belong to, for this run only.
    calls: HashMap<String, u64>,
    /// Decisions made in each task, by (agent, task id), waiting for the task to be verified. Like
    /// call ids, this lives for the daemon's run only.
    tasks: HashMap<(String, String), Vec<u64>>,
    /// Decisions the host reported as having run (allowed, or approved by a person).
    ran: HashSet<u64>,
    /// Files git already showed as changed when each task began, so earlier work isn't blamed on it.
    /// `None` when the root isn't a git repository.
    baselines: HashMap<(String, String), Option<HashSet<String>>>,
    /// Trust per agent and capability, rebuilt from the log on start.
    ledger: Ledger,
    /// Lessons from verified failures, rebuilt from the same receipts.
    lessons: Book,
    /// Approvals not yet used, rebuilt from approve receipts and the decisions that used them.
    approvals: Vec<Approval>,
    /// People's answers, the models trained on them and what was predicted, rebuilt from the log.
    predictions: Predictions,
    /// What was asked of each approver this hour and what was held, rebuilt from the log.
    load: Load,
    /// Accepts drawn for a second person to re-check, rebuilt from the log.
    rechecks: Rechecks,
    /// How far up the chain each unanswered question has gone, rebuilt from the log.
    walks: Walks,
    /// The latest receipts in the log, oldest first, at most `RECENT`, for pages that follow it.
    recent: VecDeque<Receipt>,
    /// Which of the people a strict log could name it has written, rebuilt from the log.
    appeared: Appeared,
}

impl Inner {
    /// Append to the log and keep the receipt among the recent ones. Every write goes through here.
    fn append(&mut self, entry: Entry) -> Result<Receipt, OpenError> {
        let r = self.log.append(entry)?;
        self.appeared.note(&r);
        remember(&mut self.recent, r.clone());
        Ok(r)
    }
}

/// Who a strict-privacy log has written, among the people a page could ask about. A person missing
/// from `identities.jsonl` is either erased or has never been in the log, and only the log itself
/// tells the two apart: an erased person's pseudonym is still in its receipts. Only pseudonyms are
/// kept, and only those of people the policy names or a team is named after, so this stays as small
/// as the people directory.
#[derive(Default)]
struct Appeared {
    /// The pseudonyms watched for. Empty on a log that isn't strict.
    watch: HashSet<String>,
    /// Those of `watch` found anywhere in a receipt.
    seen: HashSet<String>,
    /// Whether a receipt has been noted yet.
    started: bool,
    /// Whether the log still starts at its first receipt. Once older segments are archived, someone
    /// written only in them looks the same as someone never written, so then nobody missing from
    /// `identities.jsonl` is named.
    whole: bool,
}

impl Appeared {
    fn new(policy: &Policy, log: &FileLog) -> Self {
        if !log.is_strict() {
            return Self::default();
        }
        let watch = policy
            .people_directory()
            .into_iter()
            .flat_map(|d| [Some(d.id), d.team_lead])
            .flatten()
            .map(|id| log.pseudonym(&id))
            .collect();
        Self {
            watch,
            seen: HashSet::new(),
            started: false,
            whole: true,
        }
    }

    /// Note every id `r` holds, in each field a strict log writes as a pseudonym.
    fn note(&mut self, r: &Receipt) {
        if !self.started {
            self.started = true;
            self.whole = r.seq == 0;
        }
        if self.watch.is_empty() {
            return;
        }
        let ids = [Some(&r.agent.id), Some(&r.action.target)]
            .into_iter()
            .chain([r.person.as_ref().map(|p| &p.by)])
            .chain(r.decision.to.iter().map(Some))
            .chain([r.verification.as_ref().and_then(|v| v.reviewer.as_ref())])
            .flatten();
        for id in ids {
            if self.watch.contains(id) {
                self.seen.insert(id.clone());
            }
        }
    }

    /// Whether a strict log may name the person behind pseudonym `p`: their mapping is still in
    /// `clear`, or the whole log is here and has never written them. Anyone not watched is unknown,
    /// so not named.
    fn named(&self, clear: &HashMap<String, String>, p: &str) -> bool {
        clear.contains_key(p) || (self.whole && self.watch.contains(p) && !self.seen.contains(p))
    }
}

/// Keep `r` as the newest recent receipt, dropping the oldest past `RECENT`.
fn remember(recent: &mut VecDeque<Receipt>, r: Receipt) {
    if recent.len() == RECENT {
        recent.pop_front();
    }
    recent.push_back(r);
}

/// Serve until the process is stopped. Prints `listening on ADDR` once bound, so callers that ask
/// for port 0 learn the real port.
pub fn serve(dir: &Path, cfg: Config) -> Result<(), String> {
    if !cfg.addr.ip().is_loopback() {
        return Err(format!(
            "{} is not a loopback address; the daemon only listens on this machine",
            cfg.addr
        ));
    }
    let state = Arc::new(open(
        dir,
        cfg.segment_bytes,
        cfg.otlp_endpoint.as_deref(),
        cfg.max_inflight,
    )?);
    let listener = TcpListener::bind(cfg.addr).map_err(|e| format!("{}: {e}", cfg.addr))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    // Nobody may be reading stdout (a closed pipe on Windows); the daemon must not die over that.
    let mut out = std::io::stdout();
    let _ = writeln!(out, "listening on {local}");
    let (mut seqs, mut overdue) = {
        // Nothing has run yet that could have poisoned the lock.
        let inner = state
            .log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seqs: Vec<u64> = inner.pending.keys().copied().collect();
        (seqs, inner.ledger.overdue(now_secs()))
    };
    if !seqs.is_empty() {
        seqs.sort_unstable();
        let _ = writeln!(out, "{}", pending_summary(&seqs));
    }
    overdue.sort();
    for (agent, capability) in &overdue {
        let _ = writeln!(out, "{}", overdue_notice(agent, capability));
    }
    let _ = out.flush();
    if cfg.exit_on_stdin_eof {
        // The process that started the daemon closes stdin to stop it. Exiting this way, not by being
        // killed, lets every receipt already appended stay synced and ends the process cleanly.
        std::thread::spawn(|| {
            let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
            std::process::exit(0);
        });
    }

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(cfg.io_timeout));
        let _ = stream.set_write_timeout(Some(cfg.io_timeout));
        let busy = state.inflight.fetch_add(1, Ordering::SeqCst);
        report(&state, || Event::InFlight(busy + 1));
        if busy >= state.max_inflight {
            state.inflight.fetch_sub(1, Ordering::SeqCst);
            respond(
                &mut stream,
                503,
                &json!({"error": "too many requests in flight"}),
            );
            drain(&mut stream);
            continue;
        }
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            handle(&mut stream, &state);
            state.inflight.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// Open the log in `dir` and rebuild from it everything the daemon answers with. `serve` and the fuzz
/// target for requests both start here.
pub(crate) fn open(
    dir: &Path,
    segment_bytes: Option<u64>,
    otlp_endpoint: Option<&str>,
    max_inflight: usize,
) -> Result<State, String> {
    let policy = load_policy(dir)?;
    let telemetry = otlp_endpoint.map(Telemetry::start).transpose()?;
    let mut log = FileLog::open(dir).map_err(|e| e.to_string())?;
    log.set_segment_bytes(segment_bytes);
    let (pending, ledger, lessons, approvals, predictions, load, rechecks, walks, recent, appeared) =
        replay(dir, &policy, &log)?;
    // Resolved the way the policy resolves its root (following symlinks, and in the long-path form on
    // Windows), so the two can be compared.
    let log_dir = std::fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let review_seed = log.review_seed();
    Ok(State {
        review_seed,
        log_dir,
        log: Mutex::new(Inner {
            log,
            pending,
            ledger,
            lessons,
            approvals,
            predictions,
            load,
            walks,
            rechecks,
            recent,
            appeared,
            tasks: HashMap::new(),
            ran: HashSet::new(),
            baselines: HashMap::new(),
            calls: HashMap::new(),
        }),
        inflight: AtomicUsize::new(0),
        max_inflight,
        policy,
        telemetry,
    })
}

/// The startup line telling a person that a remediation plan ran past its deadline: passes no longer
/// count, so the capability stays where it was dropped until someone extends the plan.
fn overdue_notice(agent: &str, capability: &str) -> String {
    format!(
        "remediation overdue: {agent} on {capability}; passes stop counting until a person extends the plan"
    )
}

/// The startup line naming decisions a crash or restart left without an outcome, so a person can give
/// them one by `receipt_seq`. Long lists are cut after ten.
fn pending_summary(seqs: &[u64]) -> String {
    const SHOWN: usize = 10;
    let mut listed: Vec<String> = seqs.iter().take(SHOWN).map(u64::to_string).collect();
    if seqs.len() > SHOWN {
        listed.push(format!("and {} more", seqs.len() - SHOWN));
    }
    match seqs.len() {
        1 => format!("waiting for an outcome: 1 decision (receipt {})", listed[0]),
        n => format!(
            "waiting for an outcome: {n} decisions (receipts {})",
            listed.join(", ")
        ),
    }
}

/// The project's policy from `<dir>/policy.json`, rooted at the directory that holds the log
/// directory; without one, the built-in policy rooted at the working directory. An invalid policy
/// stops the daemon from starting rather than being ignored.
fn load_policy(dir: &Path) -> Result<Policy, String> {
    let file = dir.join("policy.json");
    match std::fs::read_to_string(&file) {
        Ok(text) => {
            let base = std::path::absolute(dir)
                .map_err(|e| e.to_string())?
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default();
            Policy::from_json(&text, &base).map_err(|e| format!("{}: {e}", file.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            Ok(Policy::builtin(&cwd))
        }
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

/// What replay rebuilds from the log.
type Replayed = (
    HashMap<u64, Pending>,
    Ledger,
    Book,
    Vec<Approval>,
    Predictions,
    Load,
    Rechecks,
    Walks,
    VecDeque<Receipt>,
    Appeared,
);

/// Read the log once: decisions still waiting for an outcome, the trust ledger and lesson book rebuilt
/// from every verified outcome, and the approvals not yet used. Trust and lessons live nowhere but the
/// signed log, so outcomes in archived segments no longer count.
fn replay(dir: &Path, policy: &Policy, log: &FileLog) -> Result<Replayed, String> {
    let mut pending = HashMap::new();
    let mut approvals = Vec::new();
    let mut ledger = Ledger::new();
    let mut lessons = Book::new(log.verifying_key());
    let mut predictions = Predictions::default();
    let mut load = Load::default();
    let mut walks = Walks::default();
    let mut rechecks = Rechecks::default();
    let mut recent = VecDeque::with_capacity(RECENT);
    let mut appeared = Appeared::new(policy, log);
    let seed = log.review_seed();
    // Signing a lesson has no failing input today; if one appears, the daemon doesn't start on a
    // book it couldn't rebuild.
    let mut failed = None;
    for_each_log_receipt(dir, |r: Receipt| {
        appeared.note(&r);
        remember(&mut recent, r.clone());
        match &r.verification {
            // A re-check closes the one it answers and passing clears the flag; it never counts as an
            // outcome for the agent. The live path does the same.
            Some(v) if v.kind == "recheck" => {
                if let Some(checked) = rechecks.close(v.of) {
                    apply_recheck(&mut ledger, &checked, &v.result);
                }
            }
            Some(v) => {
                if v.kind != "host" {
                    pending.remove(&v.of);
                }
                if let Some(o) = verified(
                    &v.kind,
                    &v.result,
                    &r.action.capability,
                    policy,
                    parse_rfc3339(&r.ts),
                ) && count(&mut ledger, &r, &o)
                    && let Err(e) = learn(&mut lessons, log, &r, &o)
                {
                    failed.get_or_insert(e);
                }
                let flagged = is_flagged(&ledger, &r);
                rechecks.on_outcome(&r, flagged, &seed);
            }
            None if r
                .person
                .as_ref()
                .is_some_and(|p| p.act == "approve" || p.act == "refuse") =>
            {
                if let Some(closed) =
                    apply_answer(log, policy, &mut approvals, &mut pending, &mut ledger, &r)
                {
                    if !closed.is_empty() {
                        walks.close(&load::question(&r.agent.id, &r.action));
                    }
                    learn_answer(log, policy, &mut predictions, &r, &closed);
                }
            }
            None if r.person.is_some() => {
                apply_person(&mut ledger, &mut lessons, &r);
            }
            None => {
                // A decision is where the live path asks the ledger for a level, which is when a
                // promotion earned by then happens and its clock starts. Asking again at the receipt's
                // time puts every promotion where it happened live, so days at a level survive a restart.
                let at = parse_rfc3339(&r.ts);
                let capability = &r.action.capability;
                ledger.level(&r.agent.id, capability, &policy.spec(capability), at);
                load.record(&r);
                track_walk(log, policy, &mut walks, &mut pending, &r);
                // A gate stop is a near miss (S0) unless it only stopped a suspended agent; an action
                // run on the record uses up one raised review draw. The live path does the same.
                let (by, result) = (r.decision.by.as_str(), r.decision.result.as_str());
                if by == "gate" && result == "deny" && !ledger.is_suspended(&r.agent.id) {
                    ledger.near_miss(&r.agent.id, &r.action.capability);
                } else if by == "score" && result == "allow" {
                    ledger.count_allowed(&r.agent.id, &r.action.capability);
                } else if by == "human" && result == "allow" {
                    use_approval(&mut approvals, &r.agent.id, &r.action, parse_rfc3339(&r.ts));
                } else if let [person] = r.decision.to.as_slice() {
                    // In strict privacy mode `person` is a pseudonym, who has no limits set.
                    let at = parse_rfc3339(&r.ts);
                    if by == "predicted" && result == "allow" {
                        predictions.predicted(person, at);
                    } else if result == "escalate" {
                        // Only the checks need finding: the yes answers are in the log already.
                        let ask = Ask {
                            person,
                            capability: &r.action.capability,
                            target: &r.action.target,
                            at,
                            seq: r.seq,
                        };
                        if let Prediction::Check { .. } =
                            predictions.predict(policy, &ask, &seed, true)
                        {
                            predictions.check_opened(r.seq, person);
                        }
                    }
                }
                pending.insert(
                    r.seq,
                    Pending {
                        agent_id: r.agent.id,
                        action: r.action,
                        decision: r.decision,
                    },
                );
            }
        }
    })
    .map_err(|e| e.to_string())?;
    match failed {
        Some(e) => Err(e),
        None => Ok((
            pending,
            ledger,
            lessons,
            approvals,
            predictions,
            load,
            rechecks,
            walks,
            recent,
            appeared,
        )),
    }
}

/// Keep the lesson book in step with an outcome that counted. Everything comes from the receipt as
/// written, so the live path and replay build the same book. A failure becomes a lesson, and an S3 or
/// S4 also puts what the agent learned up to then under review. A pass is the fix for every lesson the
/// agent has on that capability still waiting for one.
fn learn(book: &mut Book, log: &FileLog, r: &Receipt, o: &Outcome) -> Result<(), String> {
    let hash = receipt_hash(r).map_err(|e| e.to_string())?;
    let (agent, capability) = (&r.agent.id, &r.action.capability);
    let sign = |l: Lesson| log.sign_lesson(l).map_err(|e| e.to_string());
    if o.passed {
        for id in book.unfixed(agent, capability) {
            // `unfixed` names only lessons in the book.
            let Some(mut l) = book.get(id).cloned() else {
                continue;
            };
            l.fix.clone_from(&hash);
            l.receipts.push(hash.clone());
            book.record_fix(id, sign(l)?).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }
    let at = parse_rfc3339(&r.ts);
    if o.severity >= Severity::S3 {
        book.quarantine(agent, at, &hash);
    }
    let kind = r.verification.as_ref().map_or("", |v| v.kind.as_str());
    let lesson = Lesson {
        v: VERSION,
        agent: agent.clone(),
        capability: capability.clone(),
        at,
        failure: hash.clone(),
        finding: format!(
            "the {kind} verifier failed {} on {}",
            r.action.tool, r.action.target
        ),
        fix: String::new(),
        receipts: vec![hash],
        sig: String::new(),
    };
    book.add(sign(lesson)?).map_err(|e| e.to_string())?;
    Ok(())
}

/// The trust outcome an outcome receipt stands for, if it counts. The host's own report that a tool
/// ran never counts, and neither does an `unknown` result. Until remediation plans name what a pass
/// must exercise (#87), every verified pass counts as exercising the failure.
fn verified(
    kind: &str,
    result: &str,
    capability: &str,
    policy: &Policy,
    at: u64,
) -> Option<Outcome> {
    // A host report says only that a tool ran; a re-check is about the reviewer, not the agent.
    if kind == "host" || kind == "recheck" {
        return None;
    }
    let passed = match result {
        "pass" => true,
        "fail" => false,
        _ => return None,
    };
    Some(Outcome {
        at,
        passed,
        severity: Severity::for_capability(&policy.spec(capability)),
        exercises_failure: true,
        related: policy.related(capability),
        verifier: kind.to_string(),
    })
}

/// Seconds since the Unix epoch for an RFC 3339 UTC timestamp as the log writes it; 0 if malformed.
pub(crate) fn parse_rfc3339(ts: &str) -> u64 {
    let num = |a: usize, b: usize| ts.get(a..b).and_then(|s| s.parse::<i64>().ok());
    let (Some(y), Some(m), Some(d), Some(hh), Some(mm), Some(ss)) = (
        num(0, 4),
        num(5, 7),
        num(8, 10),
        num(11, 13),
        num(14, 16),
        num(17, 19),
    ) else {
        return 0;
    };
    // Days from civil date, Howard Hinnant's algorithm.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3_600 + mm * 60 + ss).unwrap_or(0)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn handle(stream: &mut TcpStream, state: &State) {
    match exchange(state, stream) {
        Ok((status, answer)) => respond(stream, status, &answer),
        Err((status, answer)) => {
            respond(stream, status, &answer);
            drain(stream);
        }
    }
}

/// Read one request from `input` and answer it. `Err` holds the answer to a request the reader
/// refused before any endpoint saw it, so the caller can drain what the client is still sending.
pub(crate) fn exchange(
    state: &State,
    input: &mut impl Read,
) -> Result<(u16, serde_json::Value), (u16, serde_json::Value)> {
    let (path, body) =
        read_request(input).map_err(|(status, msg)| (status, json!({ "error": msg })))?;
    Ok(match path.as_str() {
        "/v1/decide" => decide(state, &body),
        "/v1/outcome" => outcome(state, &body),
        "/v1/verify" => verify_task(state, &body),
        "/v1/person" => person(state, &body),
        "/v1/approve" => answer(state, &body, "approve"),
        "/v1/refuse" => answer(state, &body, "refuse"),
        "/v1/escalation" => escalation(state, &body),
        "/v1/batch" => batches(state, &body),
        "/v1/predictions" => predictions(state, &body),
        "/v1/load" => load_report(state, &body),
        "/v1/rechecks" => rechecks(state, &body),
        "/v1/trust" => trust(state, &body),
        "/v1/receipts" => receipts(state, &body),
        "/v1/people" => people(state, &body),
        "/v1/checkpoint" => checkpoint(state, &body),
        _ => (404, json!({"error": "no such endpoint"})),
    })
}

type Failure = (u16, &'static str);

/// Read one POST request. Only what the two endpoints need is accepted: a JSON body with a
/// Content-Length, under fixed size limits.
fn read_request(stream: &mut impl Read) -> Result<(String, Vec<u8>), Failure> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err((431, "request head too large"));
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|_| (408, "timed out reading the request"))?;
        if n == 0 {
            return Err((400, "connection closed before the request was complete"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head =
        std::str::from_utf8(&buf[..head_end]).map_err(|_| (400, "request head is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, path, version) = (first.next(), first.next(), first.next());
    if version != Some("HTTP/1.1") && version != Some("HTTP/1.0") {
        return Err((400, "not an HTTP request"));
    }
    if method != Some("POST") {
        return Err((405, "only POST is accepted"));
    }
    let path = path.unwrap_or("").to_string();
    let mut length = None;
    let mut json_body = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err((400, "malformed header"));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| (400, "bad Content-Length"))?,
                )
            }
            "content-type" => {
                json_body = value.to_ascii_lowercase().starts_with("application/json")
            }
            "transfer-encoding" => return Err((501, "chunked bodies are not accepted")),
            _ => {}
        }
    }
    let length = length.ok_or((411, "Content-Length is required"))?;
    if length > MAX_BODY {
        return Err((413, "body too large"));
    }
    if !json_body {
        return Err((415, "Content-Type must be application/json"));
    }
    let mut body = buf[head_end + 4..].to_vec();
    if body.len() > length {
        return Err((400, "more bytes than Content-Length"));
    }
    while body.len() < length {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| (408, "timed out reading the body"))?;
        if n == 0 {
            return Err((400, "connection closed before the body was complete"));
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > length {
            return Err((400, "more bytes than Content-Length"));
        }
    }
    Ok((path, body))
}

/// Read and drop what the client is still sending, briefly, so closing the socket doesn't reset the
/// connection before the client has read the answer.
fn drain(stream: &mut TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut sink = [0u8; 4096];
    let mut total = 0;
    while total < MAX_HEAD + MAX_BODY {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn respond(stream: &mut TcpStream, status: u16, body: &serde_json::Value) {
    let reason = reason_phrase(status);
    let text = body.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = stream.flush();
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideRequest {
    agent: String,
    tool: String,
    target: String,
    args_sha256: String,
    /// The host's id for this call, so its outcome can be matched without the receipt number.
    #[serde(default)]
    call_id: Option<String>,
    /// The task this action belongs to (Claude Code's session id), so the task can be verified as a
    /// whole when it ends.
    #[serde(default)]
    task: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRequest {
    agent: String,
    task: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutcomeRequest {
    #[serde(default)]
    receipt_seq: Option<u64>,
    #[serde(default)]
    call_id: Option<String>,
    verifier: String,
    result: String,
    evidence_sha256: String,
    /// For `human` only: who reviewed it, and how many seconds they spent.
    #[serde(default)]
    reviewer: Option<String>,
    #[serde(default)]
    review_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonRequest {
    by: String,
    act: String,
    agent: String,
    #[serde(default)]
    capability: String,
    #[serde(default)]
    lesson: Option<String>,
    #[serde(default)]
    until: Option<u64>,
}

/// Record something a person did to the trust state, as a signed receipt, then apply it. Nothing is
/// written for an act that would change nothing: a lesson that isn't in the book, an agent with no
/// quarantine, a plan that doesn't exist or a deadline that isn't later.
fn person(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    let req: PersonRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return bad("body is not a valid person request"),
    };
    if !(field_ok(&req.by, MAX_FIELD) && field_ok(&req.agent, MAX_FIELD))
        || req.capability.len() > MAX_FIELD
    {
        return bad("by and agent must be non-empty, and every field at most 512 bytes");
    }
    // As in `decide`: a pseudonym taken from a request would stand in for someone unnamed.
    if is_pseudonym(&req.agent) || is_pseudonym(&req.by) {
        return bad("agent and by must not have the form of a pseudonym");
    }
    let mut inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let agent = inner.log.pseudonym(&req.agent);
    let (capability, lesson, until) = match (req.act.as_str(), req.lesson, req.until) {
        ("promote" | "withdraw", Some(lesson), None) => {
            let found = inner
                .lessons
                .by_failure(&lesson)
                .filter(|id| !inner.lessons.is_withdrawn(*id))
                .and_then(|id| inner.lessons.get(id))
                .filter(|l| l.agent == agent)
                .map(|l| l.capability.clone());
            match found {
                Some(c) if req.capability.is_empty() || req.capability == c => {
                    (c, Some(lesson), None)
                }
                _ => {
                    return (
                        409,
                        json!({"error": "that agent has no lesson from that failure, or it was withdrawn"}),
                    );
                }
            }
        }
        // After a serious failure, the person who sponsored the agent doesn't get to clear it.
        ("release", None, None) if state.policy.sponsor(&req.agent) == Some(req.by.as_str()) => {
            return (
                403,
                json!({"error": "the agent's sponsor can't release it; a different person has to"}),
            );
        }
        ("release", None, None) if req.capability.is_empty() => {
            if !inner.lessons.is_quarantined(&agent) {
                return (
                    409,
                    json!({"error": "that agent has no quarantined lessons"}),
                );
            }
            (String::new(), None, None)
        }
        ("extend", None, Some(until)) if !req.capability.is_empty() => {
            match inner.ledger.plan(&agent, &req.capability) {
                Some(p) if until > p.deadline => (req.capability, None, Some(until)),
                Some(_) => {
                    return (
                        409,
                        json!({"error": "a plan's deadline can only move later"}),
                    );
                }
                None => {
                    return (
                        409,
                        json!({"error": "no remediation plan on that capability"}),
                    );
                }
            }
        }
        _ => {
            return bad(
                "act must be promote or withdraw (with lesson), release (no capability) or extend (with capability and until)",
            );
        }
    };
    let what = Person {
        act: req.act,
        by: req.by,
        lesson,
        until,
        wrong: false,
    };
    let entry = Entry {
        ts: crate::now_rfc3339(),
        agent_id: req.agent,
        action: Action {
            capability,
            tool: "mohar".into(),
            target: String::new(),
            args_sha256: person_args(&what),
        },
        decision: Decision {
            result: "allow".into(),
            level: 0,
            by: "human".into(),
            review: false,
            to: Vec::new(),
        },
        verification: None,
        person: Some(what),
    };
    let r = match inner.append(entry) {
        Ok(r) => r,
        Err(e) => return (500, json!({ "error": e.to_string() })),
    };
    let inner = &mut *inner;
    apply_person(&mut inner.ledger, &mut inner.lessons, &r);
    (200, json!({ "receipt_seq": r.seq }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EscalationRequest {
    receipt_seq: u64,
}

/// What a person needs to answer an escalation: the action as the log holds it and its SHA-256 (which
/// the answer must name), who it was routed to, and the agent's record on that capability. Changes
/// nothing.
fn escalation(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    let req: EscalationRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return bad("body is not a valid escalation request: give receipt_seq"),
    };
    let inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let Some(p) = inner
        .pending
        .get(&req.receipt_seq)
        .filter(|p| p.decision.result == "escalate")
    else {
        return (
            404,
            json!({"error": "no escalated decision waiting with that receipt_seq"}),
        );
    };
    let action = logged(&inner.log, &p.action);
    let (passes, failures) = inner.ledger.tally(&p.agent_id, &action.capability);
    (
        200,
        json!({
            "receipt_seq": req.receipt_seq,
            "agent": p.agent_id,
            "action_sha256": action_sha256(&action),
            "action": action,
            "to": p.decision.to,
            "level": p.decision.level,
            "passes": passes,
            "failures": failures,
            "suspended": inner.ledger.is_suspended(&p.agent_id),
        }),
    )
}

/// Most escalations one batch answers, and the most a batch listing shows per group.
const MAX_BATCH: usize = 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerRequest {
    receipt_seq: u64,
    by: String,
    action_sha256: String,
    /// On a refusal: the action itself was wrong, so it counts against the agent.
    #[serde(default)]
    wrong: bool,
}

/// One escalation in a batch answer, named the same way a single answer names it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEntry {
    receipt_seq: u64,
    action_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchAnswer {
    by: String,
    batch: Vec<BatchEntry>,
    #[serde(default)]
    wrong: bool,
}

/// An answer to one escalation, or to a batch of related ones.
#[derive(Deserialize)]
#[serde(untagged)]
enum AnswerBody {
    One(AnswerRequest),
    Many(BatchAnswer),
}

/// A person answers an escalated action, `approve` or `refuse`. Only someone it was routed to may
/// (the escalate receipt names them), and only by naming the SHA-256 of the exact action they were
/// shown. Either answer is a signed receipt that closes the escalation; an approval also lets that
/// agent run that action once, within an hour.
///
/// A batch answers several escalations at once, each entry checked as a single answer would be. They
/// must all be one agent's, on one capability that [`batchable`] allows, with no action named twice. If any entry fails nothing is written; otherwise each action gets its own receipt, so a
/// batch replays exactly like the single answers it stands for.
///
/// A refusal may say `wrong`: the action itself was a mistake, not just badly timed or sent to the
/// wrong person. Only then does it count against the agent (#222).
fn answer(state: &State, body: &[u8], act: &str) -> (u16, serde_json::Value) {
    let (by, entries, many, wrong) = match serde_json::from_slice(body) {
        Ok(AnswerBody::One(r)) => (r.by, vec![(r.receipt_seq, r.action_sha256)], false, r.wrong),
        Ok(AnswerBody::Many(b)) => (
            b.by,
            b.batch
                .into_iter()
                .map(|e| (e.receipt_seq, e.action_sha256))
                .collect(),
            true,
            b.wrong,
        ),
        Err(_) => {
            return bad(
                "body is not a valid answer: give receipt_seq, by and action_sha256, or by and a batch of receipt_seq and action_sha256",
            );
        }
    };
    if !field_ok(&by, MAX_FIELD) || is_pseudonym(&by) {
        return bad("by must be non-empty, at most 512 bytes, and not a pseudonym");
    }
    if entries.iter().any(|(_, h)| !is_sha256_hex(h)) {
        return bad("action_sha256 must be 64 lowercase hex characters");
    }
    if wrong && act != "refuse" {
        return bad("only a refusal can say the action was wrong");
    }
    if many {
        if !(2..=MAX_BATCH).contains(&entries.len()) {
            return bad("a batch holds 2 to 50 escalations");
        }
        // A receipt named twice either repeats its hash or carries a wrong one, so this covers it.
        let hashes: HashSet<&str> = entries.iter().map(|(_, h)| h.as_str()).collect();
        if hashes.len() != entries.len() {
            return bad("a batch names each action once");
        }
    }
    let mut inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let mut checked = Vec::with_capacity(entries.len());
    for (seq, hash) in &entries {
        match check_answer(&inner, *seq, &by, hash, act) {
            Ok(c) => checked.push(c),
            Err(e) => return e,
        }
    }
    if many {
        let (agent, capability) = (&checked[0].0.agent_id, &checked[0].1.capability);
        if checked
            .iter()
            .any(|(p, a)| &p.agent_id != agent || &a.capability != capability)
        {
            return (
                409,
                json!({"error": "a batch holds one agent's escalations on one capability"}),
            );
        }
        if !batchable(&state.policy, capability) {
            return (
                409,
                json!({"error": "only escalations on a low-risk, reversible capability that one person answers can be batched"}),
            );
        }
    }
    let (mut seqs, mut until) = (Vec::with_capacity(checked.len()), None);
    for (p, action) in checked {
        // Every entry was checked under this lock, so only the log write itself can fail here. The
        // receipts already written stand: each is a whole, signed answer on its own.
        match write_answer(state, &mut inner, p, action, &by, act, wrong) {
            Ok(r) => {
                until = r.person.as_ref().and_then(|p| p.until);
                seqs.push(r.seq);
            }
            Err(e) => return e,
        }
    }
    let seq = if many {
        json!({ "receipt_seqs": seqs })
    } else {
        json!({ "receipt_seq": seqs[0] })
    };
    let mut out = seq;
    out["until"] = json!(until);
    (200, out)
}

/// Check one answer against what is waiting: the escalation is open (404), it was routed to this
/// person (403), the hash names the exact action that was escalated (409), and on a two-person
/// capability this person hasn't approved it already (409). Returns the decision and its action as the
/// log writes it.
fn check_answer(
    inner: &Inner,
    seq: u64,
    by: &str,
    hash: &str,
    act: &str,
) -> Result<(Pending, Action), (u16, serde_json::Value)> {
    let Some(p) = inner
        .pending
        .get(&seq)
        .filter(|p| p.decision.result == "escalate")
        .cloned()
    else {
        return Err((
            404,
            json!({"error": "no escalated decision waiting with that receipt_seq"}),
        ));
    };
    // Compared as the log writes it, so a strict-privacy log matches the person's pseudonym. An
    // escalation that named nobody went to the host's own prompt, and nobody answers it here.
    let me = inner.log.pseudonym(by);
    if !p.decision.to.contains(&me) {
        return Err((
            403,
            json!({"error": "that escalation was not routed to this person"}),
        ));
    }
    let action = logged(&inner.log, &p.action);
    if hash != action_sha256(&action) {
        return Err((
            409,
            json!({"error": "action_sha256 is not the hash of the action that was escalated"}),
        ));
    }
    // On a two-person capability the escalation stays open after the first approval; the same person
    // approving again would count once, so it is refused.
    if act == "approve"
        && inner.approvals.iter().any(|a| {
            !a.complete() && a.agent_id == p.agent_id && a.action == action && a.by.contains(&me)
        })
    {
        return Err((
            409,
            json!({"error": "already approved by this person; a different person has to approve too"}),
        ));
    }
    Ok((p, action))
}

/// Sign a checked answer into the log and apply it the way replay will.
fn write_answer(
    state: &State,
    inner: &mut Inner,
    p: Pending,
    action: Action,
    by: &str,
    act: &str,
    wrong: bool,
) -> Result<Receipt, (u16, serde_json::Value)> {
    let ts = crate::now_rfc3339();
    let what = Person {
        act: act.into(),
        until: (act == "approve").then(|| parse_rfc3339(&ts) + APPROVAL_SECS),
        by: by.into(),
        lesson: None,
        wrong,
    };
    // The receipt carries the escalated action itself, so what was answered is signed, not a pointer.
    let entry = Entry {
        ts,
        agent_id: p.agent_id,
        action,
        decision: Decision {
            result: "allow".into(),
            level: 0,
            by: "human".into(),
            review: false,
            to: Vec::new(),
        },
        verification: None,
        person: Some(what),
    };
    let r = inner
        .append(entry)
        .map_err(|e| (500, json!({ "error": e.to_string() })))?;
    if let Some(closed) = apply_answer(
        &inner.log,
        &state.policy,
        &mut inner.approvals,
        &mut inner.pending,
        &mut inner.ledger,
        &r,
    ) {
        if !closed.is_empty() {
            inner.walks.close(&load::question(&r.agent.id, &r.action));
        }
        learn_answer(
            &inner.log,
            &state.policy,
            &mut inner.predictions,
            &r,
            &closed,
        );
    }
    Ok(r)
}

/// Whether escalations on a capability may be answered as a batch: low risk, reversible, and one
/// person's approval is enough. Anything riskier is worth a separate look each time.
fn batchable(policy: &Policy, capability: &str) -> bool {
    let spec = policy.spec(capability);
    spec.risk <= Risk::Low && spec.reversible && policy.approvals_needed(capability) == 1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequest {
    by: String,
}

/// A person's open escalations that can be answered as one batch: grouped by agent and capability,
/// only [`batchable`] capabilities, one entry per distinct action (its oldest escalation, since an
/// answer closes them all), groups of at least two, at most [`MAX_BATCH`] entries each. Changes nothing.
fn batches(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    let req: BatchRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return bad("body is not a valid batch request: give by"),
    };
    if !field_ok(&req.by, MAX_FIELD) || is_pseudonym(&req.by) {
        return bad("by must be non-empty, at most 512 bytes, and not a pseudonym");
    }
    let inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let me = inner.log.pseudonym(&req.by);
    let mut seqs: Vec<u64> = inner.pending.keys().copied().collect();
    seqs.sort_unstable();
    let mut groups: std::collections::BTreeMap<(String, String), Vec<serde_json::Value>> =
        std::collections::BTreeMap::new();
    for seq in seqs {
        let p = &inner.pending[&seq];
        if p.decision.result != "escalate" || !p.decision.to.contains(&me) {
            continue;
        }
        let action = logged(&inner.log, &p.action);
        if !batchable(&state.policy, &action.capability) {
            continue;
        }
        let hash = action_sha256(&action);
        let group = groups
            .entry((p.agent_id.clone(), action.capability.clone()))
            .or_default();
        if group.len() < MAX_BATCH && group.iter().all(|e| e["action_sha256"] != hash) {
            group.push(json!({ "receipt_seq": seq, "action_sha256": hash, "action": action }));
        }
    }
    let list: Vec<serde_json::Value> = groups
        .into_iter()
        .filter(|(_, items)| items.len() >= 2)
        .map(|((agent, capability), items)| {
            json!({ "agent": agent, "capability": capability, "items": items })
        })
        .collect();
    (200, json!({ "by": req.by, "batches": list }))
}

/// Apply an approve or refuse receipt, from the receipt as written, so live and replay agree. Either
/// closes every escalation of that same action by that agent; an approval also waits to be used. A
/// refusal that says `wrong` and closed an escalation counts against the agent on that capability. A
/// receipt that breaks its act's rules changes nothing and returns `None`; otherwise the receipt numbers
/// of the escalations it closed.
fn apply_answer(
    log: &FileLog,
    policy: &Policy,
    approvals: &mut Vec<Approval>,
    pending: &mut HashMap<u64, Pending>,
    ledger: &mut Ledger,
    r: &Receipt,
) -> Option<Vec<u64>> {
    let p = r.person.as_ref()?;
    let until = match (p.act.as_str(), p.until, p.wrong) {
        ("approve", Some(until), false) => Some(until),
        ("refuse", None, _) => None,
        _ => return None,
    };
    if p.lesson.is_some()
        || r.verification.is_some()
        || r.decision.by != "human"
        || r.action.tool == "mohar"
        || r.action.capability.is_empty()
    {
        return None;
    }
    let open = |a: &Approval| !a.complete() && a.agent_id == r.agent.id && a.action == r.action;
    let closes = match until {
        // A refusal by anyone asked ends it, including an approval still waiting for a second person.
        None => {
            approvals.retain(|a| !open(a));
            true
        }
        Some(until) => {
            let at = parse_rfc3339(&r.ts);
            let i = match approvals.iter().position(|a| open(a) && a.until >= at) {
                Some(i) => i,
                None => {
                    approvals.push(Approval {
                        agent_id: r.agent.id.clone(),
                        action: r.action.clone(),
                        until,
                        by: Vec::new(),
                        needed: policy.approvals_needed(&r.action.capability),
                    });
                    approvals.len() - 1
                }
            };
            let a = &mut approvals[i];
            if !a.by.contains(&p.by) {
                a.by.push(p.by.clone());
            }
            a.until = until;
            a.complete()
        }
    };
    let closed = if closes {
        close_open(log, pending, r)
    } else {
        Vec::new()
    };
    // Only a refusal of something that was asked: one that closed nothing says nothing about the agent.
    if p.wrong && !closed.is_empty() {
        ledger.refused_wrong(&r.agent.id, &r.action.capability, parse_rfc3339(&r.ts));
    }
    Some(closed)
}

/// Close every open escalation of the action in `r` by the agent in `r`, returning their receipt numbers.
fn close_open(log: &FileLog, pending: &mut HashMap<u64, Pending>, r: &Receipt) -> Vec<u64> {
    let mut closed = Vec::new();
    pending.retain(|seq, d| {
        let shut = d.decision.result == "escalate"
            && d.agent_id == r.agent.id
            && logged(log, &d.action) == r.action;
        if shut {
            closed.push(*seq);
        }
        !shut
    });
    closed
}

/// Keep a question's place on the chain in step with a decision receipt, live and on replay. The end
/// of the chain closes the question for everyone asked, so a late yes can't let it through. That holds
/// even if the policy has since dropped the timeout: the receipt is what happened.
fn track_walk(
    log: &FileLog,
    policy: &Policy,
    walks: &mut Walks,
    pending: &mut HashMap<u64, Pending>,
    r: &Receipt,
) {
    if policy.escalation_timeout().is_some() {
        walks.record(r);
    }
    if r.decision.result == "deny" && r.decision.by == "timeout" {
        close_open(log, pending, r);
    }
}

/// Keep a person's answers and the checks' agreement in step with an answer that counted, from the
/// receipt as written, so live and replay agree. Nothing is kept in strict privacy mode.
fn learn_answer(
    log: &FileLog,
    policy: &Policy,
    predictions: &mut Predictions,
    r: &Receipt,
    closed: &[u64],
) {
    let Some(p) = &r.person else { return };
    if log.is_strict() {
        return;
    }
    let yes = p.act == "approve";
    predictions.answered(policy, &p.by, &r.action.capability, &r.action.target, yes);
    for &seq in closed {
        predictions.closed(seq, yes);
    }
}

/// An action as the log writes it: in strict privacy mode its target is a pseudonym. A live pending
/// decision keeps the clear target (the verifiers need it), so comparisons with receipts go through this.
fn logged(log: &FileLog, a: &Action) -> Action {
    Action {
        target: log.pseudonym(&a.target),
        ..a.clone()
    }
}

/// Use up the oldest approval of this exact action by this agent that hadn't expired at `at`.
fn use_approval(approvals: &mut Vec<Approval>, agent: &str, action: &Action, at: u64) {
    if let Some(i) = approvals
        .iter()
        .position(|a| a.complete() && a.until >= at && a.agent_id == agent && &a.action == action)
    {
        approvals.remove(i);
    }
}

/// A person receipt's `args_sha256`: SHA-256 of the canonical `person` object without `by`, so the
/// value is the same whether or not strict privacy replaced the person's id.
fn person_args(p: &Person) -> String {
    let mut what = json!({ "act": p.act });
    if let Some(l) = &p.lesson {
        what["lesson"] = json!(l);
    }
    if let Some(u) = p.until {
        what["until"] = json!(u);
    }
    // serde_json's map keeps keys sorted and the values are plain strings and integers, so this is
    // the canonical form.
    sha256_hex(what.to_string().as_bytes())
}

/// Apply a person receipt to trust and lessons, from the receipt as written, so live and replay agree.
/// A receipt that breaks the rules for its act changes nothing. Returns whether it changed anything.
fn apply_person(ledger: &mut Ledger, book: &mut Book, r: &Receipt) -> bool {
    let Some(p) = &r.person else {
        return false;
    };
    if r.verification.is_some() || r.decision.by != "human" || r.action.tool != "mohar" || p.wrong {
        return false;
    }
    let (agent, capability) = (&r.agent.id, &r.action.capability);
    match (p.act.as_str(), &p.lesson, p.until) {
        (act @ ("promote" | "withdraw"), Some(lesson), None) => book
            .by_failure(lesson)
            .filter(|id| {
                book.get(*id)
                    .is_some_and(|l| &l.agent == agent && &l.capability == capability)
            })
            .is_some_and(|id| {
                if act == "promote" {
                    book.promote(id)
                } else {
                    book.withdraw(id)
                }
            }),
        ("release", None, None) if capability.is_empty() => {
            book.release(agent);
            true
        }
        ("extend", None, Some(until)) => ledger.extend_remediation(agent, capability, until),
        _ => false,
    }
}

/// The log, or a 500 if a thread panicked while holding it: its state can't be trusted, so nothing is
/// decided or recorded until the daemon restarts and rebuilds it from the signed log.
fn lock(state: &State) -> Result<std::sync::MutexGuard<'_, Inner>, (u16, serde_json::Value)> {
    state
        .log
        .lock()
        .map_err(|_| (500, json!({"error": "log lock poisoned"})))
}

/// Send an event to the exporter, if there is one. Building the event is skipped otherwise.
fn report(state: &State, event: impl FnOnce() -> Event) {
    if let Some(t) = &state.telemetry {
        t.send(event());
    }
}

fn bad(msg: &str) -> (u16, serde_json::Value) {
    (400, json!({ "error": msg }))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn field_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max
}

fn decide(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    let (started, start_ns) = (std::time::Instant::now(), telemetry::now_ns());
    let req: DecideRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return bad("body is not a valid decide request"),
    };
    if !(field_ok(&req.agent, MAX_FIELD) && field_ok(&req.tool, MAX_FIELD)) {
        return bad("agent and tool must be non-empty and at most 512 bytes");
    }
    if req.target.len() > MAX_TARGET {
        return bad("target is longer than 4096 bytes");
    }
    // A strict-privacy log writes a pseudonym through unchanged; taking one from a request would let
    // a caller stand in for whoever it belongs to without knowing their id.
    if is_pseudonym(&req.agent) || is_pseudonym(&req.target) {
        return bad("agent and target must not have the form of a pseudonym");
    }
    if !is_sha256_hex(&req.args_sha256) {
        return bad("args_sha256 must be 64 lowercase hex characters");
    }
    if req
        .call_id
        .as_deref()
        .is_some_and(|c| !field_ok(c, MAX_FIELD))
    {
        return bad("call_id must be non-empty and at most 512 bytes");
    }
    if req.task.as_deref().is_some_and(|t| !field_ok(t, MAX_FIELD)) {
        return bad("task must be non-empty and at most 512 bytes");
    }
    // The daemon classifies the action from its own policy; the agent's side never names its capability.
    let classified = state.policy.classify(&req.tool, &req.target);
    let action = Action {
        capability: classified.capability,
        tool: req.tool,
        target: req.target,
        args_sha256: req.args_sha256,
    };
    let mut inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    // The receipt's own time, which is what replay judges an approval's expiry by and asks the ledger
    // at, so a promotion made here is made at the same moment on replay.
    let ts = crate::now_rfc3339();
    let now = parse_rfc3339(&ts);
    // Trust is keyed by the id as the log holds it, which is what replay rebuilds the ledger from.
    let agent = inner.log.pseudonym(&req.agent);
    // Hard gates come first; no record outweighs them.
    let stop = state
        .policy
        .gate(&action.tool, &action.target, &action.capability);
    let suspended = inner.ledger.is_suspended(&agent);
    let verdict = inner
        .ledger
        .decide(&agent, &action.capability, &classified.spec, now);
    // What runs on the agent's own record is sampled for a person to check afterwards, so a record
    // built on unchecked luck gets caught. The draw is fixed by the log's seed and the receipt number,
    // at the level's rate or the raised one after a near miss.
    let next_seq = inner.log.len();
    let rate = inner
        .ledger
        .review_rate(&agent, &action.capability, verdict.level);
    // A person's approval stands in for the record only: never for a gate or a suspension, and only
    // for the exact action they approved.
    // The action as the log writes it (a pseudonymous target in strict privacy mode), which is what an
    // approval read back from the log holds.
    let logged = logged(&inner.log, &action);
    let approved = stop.is_none() && verdict.result == "escalate" && {
        let at = parse_rfc3339(&ts);
        inner.approvals.retain(|a| a.until >= at);
        inner
            .approvals
            .iter()
            .any(|a| a.complete() && a.agent_id == agent && a.action == logged)
    };
    // Who decides an escalation, from the id as the agent sent it, which is what delegations name. It
    // goes into the receipt, so the log alone says who was asked.
    let mut route = (stop.is_none() && !approved && verdict.result == "escalate")
        .then(|| state.policy.route(&req.agent, &action.capability))
        .flatten();
    let question = load::question(&agent, &logged);
    // Who has the question now, if it has been waiting. The last people asked, when nobody is left.
    let (mut walked, mut timed_out) = (false, None);
    if let (Some(r), Some(timeout)) = (route.as_mut(), state.policy.escalation_timeout()) {
        let levels = state
            .policy
            .escalation_levels(&req.agent, &action.capability);
        // Compared as the log writes ids, so a strict-privacy log keeps its place.
        let written: Vec<Vec<String>> = levels
            .iter()
            .map(|l| l.to.iter().map(|p| inner.log.pseudonym(p)).collect())
            .collect();
        let at = parse_rfc3339(&ts);
        match walk::level(inner.walks.get(&question), &written, at, timeout) {
            Some(i) => {
                walked = i > 0;
                if let Some(l) = levels.get(i) {
                    *r = l.clone();
                }
            }
            None => timed_out = levels.last().map(|l| l.to.clone()),
        }
    }
    if timed_out.is_some() {
        route = None;
    }
    // The model may answer only for the one person an escalation goes to. A suspended agent is denied
    // and an action with no effect allowed before this, and loading the policy refused prediction on a
    // capability that needs two people.
    // Nor for a question that has already waited on someone: that one needs a person.
    let predicting = route
        .as_ref()
        .filter(|_| !walked)
        .and_then(|r| match r.to.as_slice() {
            [person] => Some(person.clone()),
            _ => None,
        });
    let prediction = predicting.as_ref().map(|person| {
        let ask = Ask {
            person,
            capability: &action.capability,
            target: &action.target,
            at: parse_rfc3339(&ts),
            seq: next_seq,
        };
        inner
            .predictions
            .predict(&state.policy, &ask, &state.review_seed, false)
    });
    let predicted_yes = match (&predicting, prediction) {
        (Some(person), Some(Prediction::Yes { p_yes })) => Some((person.clone(), p_yes)),
        _ => None,
    };
    // A person with no room in their hourly budget isn't asked. If too few people are left to answer,
    // the request is held; a model's yes asks nobody, so it never comes to this.
    let held = match route.as_mut().filter(|_| predicted_yes.is_none()) {
        Some(r) => {
            let at = parse_rfc3339(&ts);
            let (room, full) = with_room(state, &inner, &r.to, &question, at);
            if !full.is_empty() && room.len() < state.policy.approvals_needed(&action.capability) {
                Some(full)
            } else {
                // Enough people have room: only they are asked, and only they may answer.
                r.to = room;
                None
            }
        }
        None => None,
    };
    let held_answer = held.as_ref().map(|full| {
        let at = parse_rfc3339(&ts);
        let retry_after = full
            .iter()
            .map(|p| inner.load.retry_after(&inner.log.pseudonym(p), at))
            .min();
        json!({"to": full, "retry_after": retry_after})
    });
    if held.is_some() {
        route = None;
    }
    let decision = match &stop {
        Some(_) => Decision {
            result: "deny".to_string(),
            level: verdict.level,
            by: "gate".to_string(),
            review: false,
            to: Vec::new(),
        },
        // Names who was full; nobody is being asked. Not a mistake by the agent, so no near miss.
        None if held.is_some() => Decision {
            result: "deny".to_string(),
            level: verdict.level,
            by: "budget".to_string(),
            review: false,
            to: held.clone().unwrap_or_default(),
        },
        // Everyone on the chain had their time. Nobody is being asked any more.
        None if timed_out.is_some() => Decision {
            result: "deny".to_string(),
            level: verdict.level,
            by: "timeout".to_string(),
            review: false,
            to: Vec::new(),
        },
        None if approved => Decision {
            result: "allow".to_string(),
            level: verdict.level,
            by: "human".to_string(),
            review: false,
            to: Vec::new(),
        },
        // The receipt names whose answer was predicted.
        None if predicted_yes.is_some() => Decision {
            result: "allow".to_string(),
            level: verdict.level,
            by: "predicted".to_string(),
            review: false,
            to: predicting.iter().cloned().collect(),
        },
        // A fixed rule (a suspension, an action with no effect) is a gate; anything else came from
        // the record.
        None => Decision {
            result: verdict.result.to_string(),
            level: verdict.level,
            by: if suspended || classified.spec.risk == Risk::None {
                "gate"
            } else {
                "score"
            }
            .to_string(),
            review: verdict.result == "allow"
                && !suspended
                && classified.spec.risk != Risk::None
                && sampled_at(&state.review_seed, next_seq, rate),
            to: route.as_ref().map(|r| r.to.clone()).unwrap_or_default(),
        },
    };
    let entry = Entry {
        ts,
        agent_id: req.agent.clone(),
        action: action.clone(),
        decision: decision.clone(),
        person: None,
        verification: None,
    };
    let receipt = match inner.append(entry) {
        Ok(r) => r,
        // The disk refused the write: nothing is acknowledged that isn't on disk.
        Err(e) => return (500, json!({ "error": e.to_string() })),
    };
    inner.load.record(&receipt);
    {
        let inner = &mut *inner;
        track_walk(
            &inner.log,
            &state.policy,
            &mut inner.walks,
            &mut inner.pending,
            &receipt,
        );
    }
    let capability = action.capability.clone();
    let lessons: Vec<serde_json::Value> = {
        let all = inner.lessons.for_context(&agent, &capability);
        all[all.len().saturating_sub(MAX_LESSONS)..]
            .iter()
            .map(|l| {
                json!({
                    "at": l.at,
                    "finding": l.finding,
                    "failure": l.failure,
                    "fix": (!l.fix.is_empty()).then_some(&l.fix),
                })
            })
            .collect()
    };
    // The plan the capability is under, if any; `overdue` once its deadline has passed.
    let remediation = inner.ledger.plan(&agent, &capability).map(|p| {
        json!({
            "verifier": p.verifier,
            "passes_left": p.passes_left,
            "deadline": p.deadline,
            "overdue": now_secs() > p.deadline,
        })
    });
    // Both follow from the receipt just written, the same way replay reads them back.
    if stop.is_some() && !suspended {
        inner.ledger.near_miss(&agent, &capability);
    }
    if decision.result == "allow" && decision.by == "score" {
        inner.ledger.count_allowed(&agent, &capability);
    }
    if approved {
        use_approval(
            &mut inner.approvals,
            &agent,
            &receipt.action,
            parse_rfc3339(&receipt.ts),
        );
    }
    match (&predicting, prediction) {
        (Some(person), Some(Prediction::Yes { .. })) => {
            inner
                .predictions
                .predicted(person, parse_rfc3339(&receipt.ts));
        }
        // A check that was held was never asked, so nobody can answer it.
        (Some(person), Some(Prediction::Check { .. })) if held.is_none() => {
            inner.predictions.check_opened(receipt.seq, person);
        }
        _ => {}
    }
    let approver = route.as_ref().filter(|_| predicted_yes.is_none()).map(
        |r| json!({"to": r.to, "via": r.via, "action_sha256": action_sha256(&receipt.action)}),
    );
    inner.pending.insert(
        receipt.seq,
        // The decision as written (strict privacy changes `to`), the way replay rebuilds it.
        Pending {
            agent_id: agent,
            action,
            decision: receipt.decision.clone(),
        },
    );
    if let Some(call) = req.call_id {
        inner.calls.insert(call, receipt.seq);
    }
    if let Some(task) = req.task {
        let key = (req.agent.clone(), task);
        if !inner.baselines.contains_key(&key) {
            let before = changed_files(state.policy.root());
            inner.baselines.insert(key.clone(), before);
        }
        inner.tasks.entry(key).or_default().push(receipt.seq);
    }
    if decision.result == "allow" {
        inner.ran.insert(receipt.seq);
    }
    report(state, || Event::Decision {
        result: decision.result.clone(),
        by: decision.by.clone(),
        capability,
        receipt_seq: receipt.seq,
        start_ns,
        took: started.elapsed(),
    });
    (
        200,
        json!({
            "result": decision.result,
            "level": decision.level,
            "receipt_seq": receipt.seq,
            "review": decision.review,
            "gate": stop.as_ref().map(|g| g.gate),
            "reason": stop.map(|g| g.reason),
            "lessons": lessons,
            "remediation": remediation,
            "approver": approver,
            "held": held_answer,
            "timed_out": timed_out,
            "predicted": predicted_yes.map(|(by, p_yes)| json!({"by": by, "p_yes": p_yes})),
        }),
    )
}

/// Split `people` into those with room in their hourly budget for `question` at `at`, and those without.
/// Someone with no budget always has room. Budgets are set by id in the clear; the counts are kept as
/// the log writes ids.
fn with_room(
    state: &State,
    inner: &Inner,
    people: &[String],
    question: &str,
    at: u64,
) -> (Vec<String>, Vec<String>) {
    people
        .iter()
        .cloned()
        .partition(|p| match budget_in_force(state, inner, p) {
            Some((n, _)) => inner
                .load
                .has_room(&inner.log.pseudonym(p), n, question, at),
            None => true,
        })
}

/// The hourly budget `person` has now, and whether it was cut: a reviewer the rubber-stamping guard
/// flagged gets half the budget they set, rounded up, until a passed re-check clears the flag. Reviewers
/// are keyed as the log writes them.
fn budget_in_force(state: &State, inner: &Inner, person: &str) -> Option<(u32, bool)> {
    let set = state.policy.escalation_budget(person)?;
    let flagged = inner
        .ledger
        .is_rubber_stamping(&inner.log.pseudonym(person));
    Some((if flagged { set.div_ceil(2) } else { set }, flagged))
}

fn is_empty_object(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(body)
        .is_ok_and(|m| m.is_empty())
}

/// For each person with answers or predictions: how many answers were predicted for them today, how
/// many checks they answered and how many of those agreed with the prediction. The body is `{}`.
fn predictions(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    if !is_empty_object(body) {
        return bad("body must be {}");
    }
    match lock(state) {
        Ok(inner) => (200, inner.predictions.report(now_secs())),
        Err(e) => e,
    }
}

/// For each person with an hourly budget: the budget they set and the one in force, whether they are
/// flagged for rubber-stamping, what they were asked this hour, how many requests were held for them,
/// which agents sent those and which agents are flooding them. The body is `{}`.
fn load_report(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    if !is_empty_object(body) {
        return bad("body must be {}");
    }
    let inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let now = now_secs();
    let mut people = serde_json::Map::new();
    for (id, set) in state.policy.escalation_budgets() {
        let (per_hour, flagged) = budget_in_force(state, &inner, id).unwrap_or((set, false));
        let mut report = inner.load.report(&inner.log.pseudonym(id), per_hour, now);
        report["set"] = set.into();
        report["flagged"] = flagged.into();
        people.insert(id.to_string(), report);
    }
    (200, json!({ "people": people }))
}

/// The accepts waiting for a second person to re-check, oldest first, with whose accept each was. The
/// body is `{}`.
fn rechecks(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    if !is_empty_object(body) {
        return bad("body must be {}");
    }
    let inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let open: Vec<serde_json::Value> = inner
        .rechecks
        .list()
        .into_iter()
        .map(|(seq, reviewer)| json!({"receipt_seq": seq, "reviewer": reviewer}))
        .collect();
    (200, json!({ "open": open }))
}

/// Which log an answer was read from and how far it went: the number of receipts and the hash of
/// the last one, so a page can say which receipt its figures stop at.
fn log_position(inner: &Inner) -> serde_json::Value {
    let head = inner.recent.back().and_then(|r| receipt_hash(r).ok());
    json!({ "receipts": inner.log.len(), "head": head })
}

/// Rounded for showing, so two reads a second apart don't differ in the fifth decimal.
fn shown(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

/// One agent and capability as `/v1/trust` reports it.
fn standing_json(
    agent: &str,
    capability: &str,
    spec: &mohar_core::policy::Capability,
    s: &Standing,
    now: u64,
) -> serde_json::Value {
    let moved = s.since > 0;
    let risk = match spec.risk {
        Risk::None => "none",
        Risk::Low => "low",
        Risk::Medium => "medium",
        Risk::High => "high",
    };
    json!({
        "agent": agent,
        "capability": capability,
        "risk": risk,
        "reversible": spec.reversible,
        "ceiling": spec.ceiling,
        "level": s.level,
        "suspended": s.suspended,
        "passed": s.passed,
        "failed": s.failed,
        "evidence": shown(s.evidence),
        "lower_bound": shown(s.lower_bound),
        "since": moved.then_some(s.since),
        "days_at_level": moved.then(|| now.saturating_sub(s.since) / 86_400),
        "latest": s.latest.as_ref().map(|(at, passed, verifier)| {
            json!({ "at": at, "passed": passed, "verifier": verifier })
        }),
        "remediation": s.remediation.as_ref().map(|p| json!({
            "verifier": p.verifier,
            "passes_left": p.passes_left,
            "must_exercise": p.must_exercise,
            "deadline": p.deadline,
            "overdue": now > p.deadline,
        })),
        "next": s.next.as_ref().map(|n| json!({
            "level": n.level,
            "outcomes": n.outcomes,
            "lower_bound": n.lower_bound,
            "not_before": n.not_before,
            "waiting_on": n.waiting_on,
        })),
    })
}

/// Trust for every agent and capability on record, at one moment: the level a decision would be made
/// at, the evidence behind it and what the next level still needs. Ids are as the log holds them, so
/// a strict-privacy log answers with pseudonyms. Reading changes nothing. The body is `{}`.
fn trust(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    if !is_empty_object(body) {
        return bad("body must be {}");
    }
    let inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let now = now_secs();
    let trust: Vec<serde_json::Value> = inner
        .ledger
        .entries()
        .map(|(agent, capability)| {
            let spec = state.policy.spec(capability);
            let s = inner.ledger.standing(agent, capability, &spec, now);
            standing_json(agent, capability, &spec, &s, now)
        })
        .collect();
    (
        200,
        json!({ "at": now, "log": log_position(&inner), "trust": trust }),
    )
}

/// `POST /v1/checkpoint`: sign a checkpoint over the log as it stands, the same one `mohar checkpoint`
/// writes, which can't run while the daemon holds the writer lock. `mohar dashboard` asks for one
/// before it exports, so the receipts up to now have a checkpoint closing them.
fn checkpoint(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    if !is_empty_object(body) {
        return bad("body must be {}");
    }
    let mut inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    match inner.log.checkpoint(&crate::now_rfc3339()) {
        Ok(c) => (200, json!({ "checkpoint": c })),
        Err(e) => (
            500,
            json!({ "error": format!("the checkpoint was not written: {e}") }),
        ),
    }
}

/// The body of `/v1/people`: the agent ids a page has seen in the log.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeopleRequest {
    agents: Vec<String>,
}

/// Who is who, for a page that shows the log: every person the policy names with the name, title and
/// team the people directory gives them, and for each agent asked about, the person whose delegation
/// it runs under (`runs_for`, null when no delegation matches). Nothing here is written to the log.
///
/// A strict-privacy log holds ids as pseudonyms, so the answer does too: an agent is mapped back
/// through `identities.jsonl` to match delegations, and a person is listed under their pseudonym. A
/// person the log has written counts only while their mapping is still in that file, so anyone
/// erased from it is named by nobody and runs nothing, and a team named after an erased manager loses
/// its name. A person the log has never written is named, since there is nothing of theirs to erase;
/// their pseudonym is worked out here and written nowhere. No clear id is in the answer.
fn people(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    let req: PeopleRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return bad("body must name only agents, a list of agent ids"),
    };
    if req.agents.len() > MAX_RECEIPTS || !req.agents.iter().all(|a| field_ok(a, MAX_FIELD)) {
        return bad("agents must be at most 1000 ids, each non-empty and at most 512 bytes");
    }
    let inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let identities = match inner.log.identities() {
        Ok(i) => i,
        // Only when identities.jsonl exists but can't be read; see FileLog::identities.
        Err(e) => return (500, json!({ "error": e.to_string() })),
    };
    if let Some(clear) = identities {
        // A pseudonym is the HMAC of its value, so mapping a person forward and checking the file
        // still holds it is the same as finding them in it.
        let logged = |person: &str| {
            let p = inner.log.pseudonym(person);
            inner.appeared.named(&clear, &p).then_some(p)
        };
        let people: Vec<serde_json::Value> = state
            .policy
            .people_directory()
            .into_iter()
            .filter_map(|mut d| {
                if d.team_lead.as_deref().is_some_and(|m| logged(m).is_none()) {
                    d.team = None;
                }
                d.id = logged(&d.id)?;
                Some(json!(d))
            })
            .collect();
        let agents: Vec<serde_json::Value> = req
            .agents
            .iter()
            .map(|a| {
                let runs_for = clear
                    .get(a)
                    .and_then(|c| state.policy.sponsor(c))
                    .and_then(logged);
                json!({"id": a, "runs_for": runs_for})
            })
            .collect();
        return (
            200,
            json!({"strict": true, "people": people, "agents": agents}),
        );
    }
    drop(inner);
    let agents: Vec<serde_json::Value> = req
        .agents
        .iter()
        .map(|a| json!({"id": a, "runs_for": state.policy.sponsor(a)}))
        .collect();
    (
        200,
        json!({"strict": false, "people": state.policy.people_directory(), "agents": agents}),
    )
}

/// The body of `/v1/receipts`: receipts after `after` (by `seq`), or the latest ones without it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptsRequest {
    after: Option<u64>,
    limit: Option<usize>,
}

/// Recent receipts from the live log in order, each with its hash, so a page can follow the chain.
/// Only the latest `RECENT` are kept in memory; `gap` says receipts after `after` were older than
/// that and have to be read from the log itself.
fn receipts(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    let req: ReceiptsRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return bad("body must be {} or name only after and limit"),
    };
    let limit = req.limit.unwrap_or(DEFAULT_RECEIPTS);
    if !(1..=MAX_RECEIPTS).contains(&limit) {
        return bad("limit must be between 1 and 1000");
    }
    let inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let oldest = inner.recent.front().map(|r| r.seq);
    let picked: Vec<&Receipt> = match req.after {
        Some(after) => inner
            .recent
            .iter()
            .filter(|r| r.seq > after)
            .take(limit)
            .collect(),
        None => inner
            .recent
            .iter()
            .skip(inner.recent.len().saturating_sub(limit))
            .collect(),
    };
    let gap = matches!((req.after, oldest), (Some(after), Some(first)) if after.saturating_add(1) < first);
    let mut out = Vec::with_capacity(picked.len());
    for r in picked {
        let Ok(hash) = receipt_hash(r) else {
            // A receipt read back from our own signed log always hashes; refuse to answer if not.
            return (
                500,
                json!({"error": "a recent receipt could not be hashed"}),
            );
        };
        out.push(json!({ "hash": hash, "receipt": r }));
    }
    (
        200,
        json!({
            "log": log_position(&inner),
            "oldest": oldest,
            "gap": gap,
            "receipts": out,
        }),
    )
}

fn outcome(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    let req: OutcomeRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return bad("body is not a valid outcome request"),
    };
    // `host` is the host's own report that a tool ran. It is recorded, never counted as verification.
    if !matches!(
        req.verifier.as_str(),
        "tests" | "diff" | "replay" | "human" | "host" | "recheck"
    ) {
        return bad("verifier must be tests, diff, replay, human, host or recheck");
    }
    if !matches!(req.result.as_str(), "pass" | "fail" | "unknown") {
        return bad("result must be pass, fail or unknown");
    }
    if !is_sha256_hex(&req.evidence_sha256) {
        return bad("evidence_sha256 must be 64 lowercase hex characters");
    }
    // A person's verdict counts only through the rubber-stamping guard, which needs both.
    let review = match (req.verifier.as_str(), req.reviewer, req.review_secs) {
        ("human" | "recheck", Some(reviewer), Some(seconds))
            if field_ok(&reviewer, MAX_FIELD) && !is_pseudonym(&reviewer) =>
        {
            Some(HumanReview { reviewer, seconds })
        }
        ("human" | "recheck", ..) => {
            return bad(
                "a human outcome or re-check needs reviewer (not a pseudonym) and review_secs",
            );
        }
        (_, None, None) => None,
        _ => return bad("reviewer and review_secs belong to human outcomes and re-checks only"),
    };
    let mut inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    if let (Some(review), "recheck") = (&review, req.verifier.as_str()) {
        return match (req.receipt_seq, req.call_id) {
            (Some(seq), None) => record_recheck(
                state,
                &mut inner,
                seq,
                &req.result,
                req.evidence_sha256,
                review,
            ),
            _ => bad("a re-check names the outcome it checks by receipt_seq"),
        };
    }
    let seq = match (req.receipt_seq, req.call_id) {
        (Some(seq), None) => seq,
        (None, Some(call)) => match inner.calls.remove(&call) {
            Some(seq) => seq,
            None => {
                return (
                    404,
                    json!({"error": "no pending decision for that call_id"}),
                );
            }
        },
        _ => return bad("give exactly one of receipt_seq or call_id"),
    };
    if !inner.pending.contains_key(&seq) {
        return (
            404,
            json!({"error": "no pending decision with that receipt_seq"}),
        );
    }
    match append_outcome(
        &mut inner,
        state,
        seq,
        &req.verifier,
        &req.result,
        req.evidence_sha256,
        review,
    ) {
        Ok((r, recheck)) => {
            report(state, || Event::Outcome {
                verifier: req.verifier.clone(),
                result: req.result.clone(),
                count: 1,
            });
            (200, json!({ "receipt_seq": r, "recheck": recheck }))
        }
        // As in `decide`: a write the disk refused is never acknowledged.
        Err(e) => (500, json!({ "error": e })),
    }
}

/// Sign an outcome for a pending decision, and let it change trust once it is on disk. A `host` report
/// only marks the decision as having run: it is recorded, but the decision stays open for a verifier.
/// Record an outcome for the pending decision `seq`. Returns the receipt's seq and whether the outcome was
/// drawn for a re-check.
fn append_outcome(
    inner: &mut Inner,
    state: &State,
    seq: u64,
    kind: &str,
    result: &str,
    evidence_sha256: String,
    review: Option<HumanReview>,
) -> Result<(u64, bool), String> {
    let policy = &state.policy;
    let p = inner
        .pending
        .get(&seq)
        .cloned()
        .ok_or("no pending decision")?;
    let capability = p.action.capability.clone();
    let entry = Entry {
        ts: crate::now_rfc3339(),
        agent_id: p.agent_id,
        action: p.action,
        decision: p.decision,
        person: None,
        verification: Some(Verification {
            evidence_sha256,
            kind: kind.to_string(),
            of: seq,
            result: result.to_string(),
            review_secs: review.as_ref().map(|h| h.seconds),
            reviewer: review.map(|h| h.reviewer),
        }),
    };
    let r = inner.append(entry).map_err(|e| e.to_string())?;
    // Timed by the receipt, as replay times it, so a restart rebuilds the same state.
    let counted = verified(kind, result, &capability, policy, parse_rfc3339(&r.ts));
    if kind == "host" {
        inner.ran.insert(seq);
    } else {
        inner.pending.remove(&seq);
        inner.ran.remove(&seq);
    }
    if let Some(o) = counted
        && count(&mut inner.ledger, &r, &o)
    {
        learn(&mut inner.lessons, &inner.log, &r, &o)?;
    }
    let flagged = is_flagged(&inner.ledger, &r);
    let recheck = inner.rechecks.on_outcome(&r, flagged, &state.review_seed);
    Ok((r.seq, recheck))
}

/// Whether the reviewer on outcome receipt `r` is flagged for rubber-stamping, as the ledger stands.
fn is_flagged(ledger: &Ledger, r: &Receipt) -> bool {
    r.verification
        .as_ref()
        .and_then(|v| v.reviewer.as_deref())
        .is_some_and(|reviewer| ledger.is_rubber_stamping(reviewer))
}

/// Apply a re-check of the accept in `checked` to its reviewer: a pass clears their flag, a fail keeps it.
fn apply_recheck(ledger: &mut Ledger, checked: &Receipt, result: &str) {
    if let Some(reviewer) = checked
        .verification
        .as_ref()
        .and_then(|v| v.reviewer.as_deref())
    {
        ledger.recheck(reviewer, result == "pass");
    }
}

/// A second person's look at an accept that was drawn for a re-check. It is its own outcome receipt,
/// `kind` `recheck`, whose `of` is the outcome it checks, and it changes nothing about the agent.
fn record_recheck(
    state: &State,
    inner: &mut Inner,
    seq: u64,
    result: &str,
    evidence_sha256: String,
    review: &HumanReview,
) -> (u16, serde_json::Value) {
    if result == "unknown" {
        return bad("a re-check passes or fails");
    }
    let Some(checked) = inner.rechecks.get(seq).cloned() else {
        return (
            404,
            json!({"error": "no open re-check for that receipt_seq"}),
        );
    };
    let first = checked
        .verification
        .as_ref()
        .and_then(|v| v.reviewer.clone());
    if first.as_deref() == Some(inner.log.pseudonym(&review.reviewer).as_str()) {
        return (
            403,
            json!({"error": "a reviewer can't re-check their own accept"}),
        );
    }
    let entry = Entry {
        ts: crate::now_rfc3339(),
        agent_id: checked.agent.id.clone(),
        action: checked.action.clone(),
        decision: checked.decision.clone(),
        person: None,
        verification: Some(Verification {
            evidence_sha256,
            kind: "recheck".to_string(),
            of: seq,
            result: result.to_string(),
            review_secs: Some(review.seconds),
            reviewer: Some(review.reviewer.clone()),
        }),
    };
    let r = match inner.append(entry) {
        Ok(r) => r,
        Err(e) => return (500, json!({ "error": e.to_string() })),
    };
    inner.rechecks.close(seq);
    apply_recheck(&mut inner.ledger, &checked, result);
    report(state, || Event::Outcome {
        verifier: "recheck".to_string(),
        result: result.to_string(),
        count: 1,
    });
    (200, json!({ "receipt_seq": r.seq }))
}

/// Let a verified outcome change trust, from the receipt as written, so live and replay agree. A
/// person's verdict goes through the rubber-stamping guard, which needs who reviewed it and for how
/// long; a `human` outcome without both changes nothing. Returns whether the outcome counted.
fn count(ledger: &mut Ledger, r: &Receipt, o: &Outcome) -> bool {
    let (agent, capability) = (&r.agent.id, &r.action.capability);
    match &r.verification {
        Some(v) if v.kind == "human" => match (&v.reviewer, v.review_secs) {
            (Some(reviewer), Some(seconds)) => ledger.record_human(
                agent,
                capability,
                o,
                &HumanReview {
                    reviewer: reviewer.clone(),
                    seconds,
                },
            ),
            _ => false,
        },
        _ => {
            ledger.record(agent, capability, o);
            true
        }
    }
}

/// Verify a finished task: run the project's tests once and record the result for every decision in
/// the task that ran and changed something. An agent that changed a test file in the task fails,
/// whatever the tests say, since it could have changed the tests to pass.
fn verify_task(state: &State, body: &[u8]) -> (u16, serde_json::Value) {
    let req: VerifyRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => return bad("body is not a valid verify request"),
    };
    if !(field_ok(&req.agent, MAX_FIELD) && field_ok(&req.task, MAX_FIELD)) {
        return bad("agent and task must be non-empty and at most 512 bytes");
    }
    // Take the task's decisions, then let go of the lock while the tests run.
    let (targets, seqs, granted, baseline) = {
        let mut inner = match lock(state) {
            Ok(g) => g,
            Err(e) => return e,
        };
        let key = (req.agent.clone(), req.task.clone());
        let all = inner.tasks.remove(&key).unwrap_or_default();
        let baseline = inner.baselines.remove(&key).flatten();
        let seqs: Vec<u64> = all
            .into_iter()
            .filter(|seq| inner.ran.contains(seq))
            .filter(|seq| {
                inner
                    .pending
                    .get(seq)
                    .is_some_and(|p| state.policy.spec(&p.action.capability).risk != Risk::None)
            })
            .collect();
        let targets: Vec<(String, String)> = seqs
            .iter()
            .filter_map(|seq| inner.pending.get(seq))
            .map(|p| (p.action.tool.clone(), p.action.target.clone()))
            .collect();
        // The capabilities the agent was given in this task: those of the actions that ran.
        let granted: HashSet<String> = seqs
            .iter()
            .filter_map(|seq| inner.pending.get(seq))
            .map(|p| p.action.capability.clone())
            .collect();
        (targets, seqs, granted, baseline)
    };
    if seqs.is_empty() {
        return (200, json!({ "verified": 0, "result": null }));
    }
    let changed_tests: Vec<&str> = targets
        .iter()
        .filter(|(tool, target)| {
            WRITE_TOOLS.contains(&tool.as_str()) && state.policy.is_test_path(target)
        })
        .map(|(_, target)| target.as_str())
        .collect();
    // One outcome per decision, from the first verifier that fails: scope, then the tests' own files,
    // then the tests. Recording each verifier separately would count one action's success twice.
    let out_of_scope =
        diff_out_of_scope(&state.policy, &state.log_dir, baseline.as_ref(), &granted);
    let (kind, result, evidence) = if !out_of_scope.is_empty() {
        (
            "diff",
            "fail",
            sha256_hex(
                format!(
                    "changed outside the task's capabilities: {}",
                    out_of_scope.join(", ")
                )
                .as_bytes(),
            ),
        )
    } else if !changed_tests.is_empty() {
        (
            "tests",
            "fail",
            sha256_hex(
                format!("the agent changed test files: {}", changed_tests.join(", ")).as_bytes(),
            ),
        )
    } else {
        let (result, evidence) = run_tests(&state.policy);
        ("tests", result, evidence)
    };
    // Another handler may have panicked while the tests ran; then nothing is recorded.
    let mut inner = match lock(state) {
        Ok(g) => g,
        Err(e) => return e,
    };
    let mut recorded = 0;
    for seq in seqs {
        if inner.pending.contains_key(&seq) {
            if let Err(e) =
                append_outcome(&mut inner, state, seq, kind, result, evidence.clone(), None)
            {
                // As in `decide`: a write the disk refused is never acknowledged.
                return (500, json!({ "error": e }));
            }
            recorded += 1;
        }
        // Otherwise a verifier closed the decision while the tests ran; it already has its outcome.
    }
    report(state, || Event::Outcome {
        verifier: kind.to_string(),
        result: result.to_string(),
        count: recorded,
    });
    (
        200,
        json!({ "verified": recorded, "result": result, "verifier": kind, "out_of_scope": out_of_scope }),
    )
}

/// Files git shows as changed under `root`, relative to it, renames counted under both names. `None`
/// when git can't say (not a repository, git missing).
fn changed_files(root: &Path) -> Option<HashSet<String>> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=all"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut files = HashSet::new();
    let mut entries = out.stdout.split(|b| *b == 0).filter(|e| !e.is_empty());
    while let Some(entry) = entries.next() {
        let text = String::from_utf8_lossy(entry);
        let (status, path) = (text.get(..2).unwrap_or(""), text.get(3..).unwrap_or(""));
        files.insert(path.to_string());
        // A rename or copy is followed by its original name.
        if (status.starts_with('R') || status.starts_with('C'))
            && let Some(from) = entries.next()
        {
            files.insert(String::from_utf8_lossy(from).into_owned());
        }
    }
    Some(files)
}

/// The files changed since the task began whose capability the agent wasn't given in it, sorted.
/// Empty when git can't say, so the tests still decide.
fn diff_out_of_scope(
    policy: &Policy,
    log_dir: &Path,
    baseline: Option<&HashSet<String>>,
    granted: &HashSet<String>,
) -> Vec<String> {
    let (Some(before), Some(now)) = (baseline, changed_files(policy.root())) else {
        return Vec::new();
    };
    let mut out: Vec<String> = now
        .difference(before)
        .filter(|rel| !policy.root().join(rel).starts_with(log_dir))
        .filter(|rel| {
            let cap = policy
                .classify("Edit", &policy.root().join(rel).to_string_lossy())
                .capability;
            !granted.contains(&cap)
        })
        .cloned()
        .collect();
    out.sort();
    out
}

/// Host tools that change files.
const WRITE_TOOLS: [&str; 4] = ["Edit", "MultiEdit", "Write", "NotebookEdit"];

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Run the project's test command from the root. `pass` on exit 0, `fail` on any other exit, and
/// `unknown` when there is no command, it can't start, or it runs past its timeout. The evidence is
/// the SHA-256 of the exit status and everything it printed.
fn run_tests(policy: &Policy) -> (&'static str, String) {
    use std::process::{Command, Stdio};
    let Some(t) = policy.tests_verifier() else {
        return ("unknown", sha256_hex(b"no test command configured"));
    };
    // The policy refuses an empty command, so this only keeps an empty one from running anything.
    let Some((program, args)) = t.command.split_first() else {
        return ("unknown", sha256_hex(b"empty test command"));
    };
    let child = Command::new(program)
        .args(args)
        .current_dir(policy.root())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            return (
                "unknown",
                sha256_hex(format!("could not start {program}: {e}").as_bytes()),
            );
        }
    };
    // Read output on threads so a chatty test run can't fill a pipe and stall.
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let read_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(o) = out.as_mut() {
            let _ = o.read_to_end(&mut b);
        }
        b
    });
    let read_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(e) = err.as_mut() {
            let _ = e.read_to_end(&mut b);
        }
        b
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(t.timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut evidence = Vec::new();
    evidence.extend_from_slice(
        format!(
            "{status:?}
"
        )
        .as_bytes(),
    );
    evidence.extend(read_out.join().unwrap_or_default());
    evidence.extend(read_err.join().unwrap_or_default());
    let result = match status {
        Some(s) if s.success() => "pass",
        Some(_) => "fail",
        None => "unknown",
    };
    (result, sha256_hex(&evidence))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    /// A daemon's state over a fresh log, with the built-in policy rooted at the log's directory.
    fn state(name: &str) -> State {
        let dir = std::env::temp_dir().join(format!("mohar-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = FileLog::init(&dir).expect("init");
        State {
            review_seed: log.review_seed(),
            log: Mutex::new(Inner {
                lessons: Book::new(log.verifying_key()),
                log,
                pending: HashMap::new(),
                calls: HashMap::new(),
                tasks: HashMap::new(),
                ran: HashSet::new(),
                baselines: HashMap::new(),
                ledger: Ledger::new(),
                approvals: Vec::new(),
                predictions: Predictions::default(),
                load: Load::default(),
                rechecks: Rechecks::default(),
                walks: Walks::default(),
                recent: VecDeque::new(),
                appeared: Appeared::default(),
            }),
            policy: Policy::builtin(&dir),
            log_dir: dir,
            inflight: AtomicUsize::new(0),
            max_inflight: 1,
            telemetry: None,
        }
    }

    const SHA: &str = "c41b77d0c41b77d0c41b77d0c41b77d0c41b77d0c41b77d0c41b77d0c41b77d0";

    /// A ledger with a plan on `a`/`cap` (deadline 1,000 + 30 days) and a book with one lesson from
    /// failure `f`, quarantined.
    fn person_fixture(log: &FileLog) -> (Ledger, Book) {
        let mut ledger = Ledger::new();
        ledger.record(
            "a",
            "cap",
            &Outcome {
                at: 1_000,
                passed: false,
                severity: Severity::S3,
                exercises_failure: false,
                related: Vec::new(),
                verifier: "tests".into(),
            },
        );
        let mut book = Book::new(log.verifying_key());
        let lesson = Lesson {
            v: VERSION,
            agent: "a".into(),
            capability: "cap".into(),
            at: 1_000,
            failure: "f".into(),
            finding: "x".into(),
            fix: String::new(),
            receipts: vec!["f".into()],
            sig: String::new(),
        };
        book.add(log.sign_lesson(lesson).expect("sign"))
            .expect("add");
        book.quarantine("a", 2_000, "a later serious failure");
        (ledger, book)
    }

    fn person_receipt(
        capability: &str,
        act: &str,
        lesson: Option<&str>,
        until: Option<u64>,
    ) -> Receipt {
        Receipt {
            v: VERSION,
            seq: 0,
            prev: String::new(),
            ts: String::new(),
            agent: mohar_core::Agent {
                id: "a".into(),
                key: String::new(),
            },
            action: Action {
                capability: capability.into(),
                tool: "mohar".into(),
                target: String::new(),
                args_sha256: SHA.into(),
            },
            decision: Decision {
                result: "allow".into(),
                level: 0,
                by: "human".into(),
                review: false,
                to: Vec::new(),
            },
            sig: String::new(),
            verification: None,
            person: Some(Person {
                act: act.into(),
                by: "p".into(),
                lesson: lesson.map(String::from),
                until,
                wrong: false,
            }),
        }
    }

    /// Watching for `p` and `q`, with nothing noted yet.
    fn watching() -> Appeared {
        Appeared {
            watch: HashSet::from(["p".to_string(), "q".to_string()]),
            whole: true,
            ..Appeared::default()
        }
    }

    #[test]
    fn a_person_in_any_pseudonymous_field_has_appeared() {
        let none = HashMap::new();
        let fields: [fn(&mut Receipt); 5] = [
            |r| r.agent.id = "q".into(),
            |r| r.action.target = "q".into(),
            |r| r.person.as_mut().expect("person").by = "q".into(),
            |r| r.decision.to = vec!["x".into(), "q".into()],
            |r| {
                r.verification = Some(Verification {
                    evidence_sha256: SHA.into(),
                    kind: "human".into(),
                    of: 0,
                    result: "pass".into(),
                    review_secs: Some(60),
                    reviewer: Some("q".into()),
                })
            },
        ];
        for (i, set) in fields.into_iter().enumerate() {
            let mut seen = watching();
            let mut r = person_receipt("cap", "release", None, None);
            set(&mut r);
            seen.note(&r);
            assert!(!seen.named(&none, "q"), "field {i}");
            // `p` holds the receipt's person, so only the field under test differs.
            assert_eq!(seen.named(&none, "p"), i == 2, "field {i}");
        }
    }

    #[test]
    fn a_strict_log_names_the_unwritten_only_while_it_starts_at_its_first_receipt() {
        let none = HashMap::new();
        let mapped = HashMap::from([("q".to_string(), "user:q".to_string())]);
        let mut seen = watching();
        // An empty log has written nobody; an id nobody watches for is never named.
        assert!(seen.named(&none, "q"));
        assert!(!seen.named(&none, "zz"));
        let mut r = person_receipt("cap", "release", None, None);
        r.seq = 7;
        seen.note(&r);
        // The first receipt here is not the log's first: older segments are archived, and `q` may
        // have been written there, so only a mapping still on file names them.
        assert!(!seen.named(&none, "q"));
        assert!(seen.named(&mapped, "q"));
        // Later receipts don't change where the log starts.
        r.seq = 0;
        seen.note(&r);
        assert!(!seen.named(&none, "q"));
        // A log that isn't strict watches for nobody.
        let mut plain = Appeared::default();
        plain.note(&r);
        assert!(plain.seen.is_empty() && plain.whole);
    }

    #[test]
    fn a_person_receipt_that_breaks_its_act_s_rules_changes_nothing() {
        let s = state("person-rules");
        let log = &s.log.lock().expect("lock").log;
        let deadline = 1_000 + 30 * 86_400;
        let later = Some(deadline + 1);
        let release = person_receipt("", "release", None, None);
        let extend = person_receipt("cap", "extend", None, later);
        let promote = person_receipt("cap", "promote", Some("f"), None);
        let mut wrong = Vec::new();
        for good in [&release, &extend, &promote] {
            let mut r = good.clone();
            r.decision.by = "score".into();
            wrong.push(r);
            let mut r = good.clone();
            r.action.tool = "Edit".into();
            wrong.push(r);
            let mut r = good.clone();
            r.verification = Some(Verification {
                evidence_sha256: SHA.into(),
                kind: "human".into(),
                of: 0,
                result: "pass".into(),
                review_secs: None,
                reviewer: None,
            });
            wrong.push(r);
        }
        wrong.extend([
            person_receipt("cap", "release", None, None),
            person_receipt("", "release", Some("f"), None),
            person_receipt("cap", "extend", None, None),
            person_receipt("cap", "extend", Some("f"), later),
            person_receipt("cap", "extend", None, Some(deadline)),
            person_receipt("cap", "promote", None, None),
            person_receipt("cap", "promote", Some("f"), later),
            person_receipt("cap", "promote", Some("g"), None),
            person_receipt("other", "promote", Some("f"), None),
            person_receipt("cap", "withdraw", None, None),
            person_receipt("cap", "withdraw", Some("f"), later),
            person_receipt("cap", "withdraw", Some("g"), None),
            person_receipt("other", "withdraw", Some("f"), None),
            person_receipt("cap", "forgive", None, None),
        ]);
        for r in &wrong {
            let (mut ledger, mut book) = person_fixture(log);
            assert!(!apply_person(&mut ledger, &mut book, r), "{:?}", r.person);
            assert!(book.is_quarantined("a"), "{:?}", r.person);
            assert_eq!(ledger.plan("a", "cap").map(|p| p.deadline), Some(deadline));
            assert!(book.for_context("b", "cap").is_empty(), "{:?}", r.person);
        }
        let mut r = promote.clone();
        r.agent.id = "b".into();
        let (mut ledger, mut book) = person_fixture(log);
        assert!(
            !apply_person(&mut ledger, &mut book, &r),
            "another agent's lesson"
        );

        // And each one, as written, does what it says.
        let (mut ledger, mut book) = person_fixture(log);
        assert!(apply_person(&mut ledger, &mut book, &release));
        assert!(!book.is_quarantined("a"));
        assert!(apply_person(&mut ledger, &mut book, &extend));
        assert_eq!(ledger.plan("a", "cap").map(|p| p.deadline), later);
        assert!(apply_person(&mut ledger, &mut book, &promote));
        assert_eq!(book.for_context("b", "cap").len(), 1);
        let withdraw = person_receipt("cap", "withdraw", Some("f"), None);
        let mut theirs = withdraw.clone();
        theirs.agent.id = "b".into();
        assert!(
            !apply_person(&mut ledger, &mut book, &theirs),
            "another agent's lesson"
        );
        assert!(apply_person(&mut ledger, &mut book, &withdraw));
        assert!(book.for_context("a", "cap").is_empty());
        assert!(book.for_context("b", "cap").is_empty());
        assert!(
            !apply_person(&mut ledger, &mut book, &withdraw),
            "already withdrawn"
        );
        assert!(
            !apply_person(&mut ledger, &mut book, &promote),
            "withdrawn for good"
        );
        let mut plain = release.clone();
        plain.person = None;
        assert!(
            !apply_person(&mut ledger, &mut book, &plain),
            "not a person receipt"
        );
    }

    /// Read timeout for requests expected to finish or be refused without waiting. Long enough that
    /// a stalled runner can't turn the answer into a 408.
    const PATIENT: Duration = Duration::from_secs(10);
    /// Read timeout for the cases that are meant to end in a 408.
    const IMPATIENT: Duration = Duration::from_millis(200);

    /// Feed `send` to `read_request` over a real loopback connection, reading with `timeout`. Each
    /// part is written after a short pause; `close` shuts the client's side once everything is sent.
    fn read(send: &[&[u8]], close: bool, timeout: Duration) -> Result<(String, Vec<u8>), Failure> {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let parts: Vec<Vec<u8>> = send.iter().map(|p| p.to_vec()).collect();
        let (done, server_done) = std::sync::mpsc::channel::<()>();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).expect("connect");
            for part in parts {
                // The server may already have refused the request and closed; that is the point.
                let _ = c.write_all(&part);
                let _ = c.flush();
                std::thread::sleep(Duration::from_millis(30));
            }
            if close {
                let _ = c.shutdown(std::net::Shutdown::Write);
            }
            // Hold the connection open until the server has finished with it, however long that
            // takes, so a slow server never sees an end of stream it wasn't sent.
            let _ = server_done.recv();
        });
        let (mut server, _) = listener.accept().expect("accept");
        server.set_read_timeout(Some(timeout)).expect("timeout");
        let got = read_request(&mut server);
        let _ = done.send(());
        client.join().expect("client");
        got
    }

    fn head(length: usize) -> Vec<u8> {
        format!(
            "POST /v1/decide HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn a_body_that_arrives_in_pieces_is_read_whole() {
        let (path, body) =
            read(&[&head(4), b"ab", b"cd"], false, PATIENT).expect("complete request");
        assert_eq!(path, "/v1/decide");
        assert_eq!(body, b"abcd");
    }

    #[test]
    fn requests_that_break_the_framing_are_refused() {
        let err = |send: &[&[u8]], close| read(send, close, PATIENT).expect_err("must be refused");
        let slow = |send: &[&[u8]]| read(send, false, IMPATIENT).expect_err("must time out");
        let huge = vec![b'a'; MAX_HEAD + 2048];
        assert_eq!(err(&[&huge], false).0, 431);
        assert_eq!(
            err(&[b"POST /v1/decide HTTP/1.1\r\n"], true),
            (400, "connection closed before the request was complete")
        );
        assert_eq!(
            slow(&[b"POST /v1/decide HTTP/1.1\r\n"]),
            (408, "timed out reading the request")
        );
        assert_eq!(
            err(&[b"GARBAGE\r\n\r\n"], false),
            (400, "not an HTTP request")
        );
        assert_eq!(
            err(&[b"POST /x HTTP/1.1\r\nno colon here\r\n\r\n"], false),
            (400, "malformed header")
        );
        let mut extra = head(2);
        extra.extend_from_slice(b"abcd");
        assert_eq!(
            err(&[&extra], false),
            (400, "more bytes than Content-Length")
        );
        assert_eq!(
            err(&[&head(2), b"abcd"], false),
            (400, "more bytes than Content-Length")
        );
        assert_eq!(
            err(&[&head(10), b"ab"], true),
            (400, "connection closed before the body was complete")
        );
        assert_eq!(
            slow(&[&head(10), b"ab"]),
            (408, "timed out reading the body")
        );
    }

    /// A human pass by `reviewer`, appended after its decision.
    fn human_pass(log: &mut FileLog, reviewer: &str) {
        let action = Action {
            capability: "fs.edit.docs".into(),
            tool: "Edit".into(),
            target: "docs/a.md".into(),
            args_sha256: SHA.into(),
        };
        let decision = Decision {
            result: "escalate".into(),
            level: 0,
            by: "score".into(),
            review: false,
            to: Vec::new(),
        };
        let d = log
            .append(Entry {
                ts: crate::now_rfc3339(),
                agent_id: "agent:w/1".into(),
                action: action.clone(),
                decision: decision.clone(),
                person: None,
                verification: None,
            })
            .expect("decision");
        log.append(Entry {
            ts: crate::now_rfc3339(),
            agent_id: "agent:w/1".into(),
            action,
            decision,
            person: None,
            verification: Some(Verification {
                evidence_sha256: SHA.into(),
                kind: "human".into(),
                of: d.seq,
                result: "pass".into(),
                review_secs: Some(60),
                reviewer: Some(reviewer.into()),
            }),
        })
        .expect("outcome");
    }

    #[test]
    fn a_restart_rebuilds_each_reviewer_s_window_and_flag_from_the_log() {
        let s = state("reviewers");
        let mut inner = s.log.lock().expect("lock");
        // 49 accepts fill the window but one; replay agrees nobody is flagged yet.
        for _ in 0..49 {
            human_pass(&mut inner.log, "user:r1");
        }
        let (_, ledger, ..) = replay(&s.log_dir, &s.policy, &inner.log).expect("replay");
        assert!(!ledger.is_rubber_stamping("user:r1"));
        // The 50th accept, all of them accepts: flagged, and a rebuilt ledger says so too. Another
        // reviewer's record is their own.
        human_pass(&mut inner.log, "user:r1");
        human_pass(&mut inner.log, "user:r2");
        let (_, ledger, ..) = replay(&s.log_dir, &s.policy, &inner.log).expect("replay");
        assert!(ledger.is_rubber_stamping("user:r1"));
        assert!(!ledger.is_rubber_stamping("user:r2"));
    }

    #[test]
    fn a_flagged_reviewer_s_budget_is_halved_until_a_recheck_passes() {
        let mut s = state("flagged-budget");
        s.policy = Policy::from_json(
            r#"{"version": 1, "capabilities": {"fs.edit.docs": {"risk": "medium", "reversible": true, "ceiling": 2}},
                "rules": [], "people": {"owners": ["user:r1"],
                "members": {"user:r1": {"escalations_per_hour": 5}}}}"#,
            &s.log_dir,
        )
        .expect("policy");
        let mut inner = s.log.lock().expect("lock");
        for _ in 0..50 {
            human_pass(&mut inner.log, "user:r1");
        }
        let (_, ledger, ..) = replay(&s.log_dir, &s.policy, &inner.log).expect("replay");
        inner.ledger = ledger;
        assert_eq!(budget_in_force(&s, &inner, "user:r1"), Some((3, true)));
        assert_eq!(budget_in_force(&s, &inner, "user:nobody"), None);
        // A failed re-check keeps the cut; a passed one restores the budget they set.
        inner.ledger.recheck("user:r1", false);
        assert_eq!(budget_in_force(&s, &inner, "user:r1"), Some((3, true)));
        inner.ledger.recheck("user:r1", true);
        assert_eq!(budget_in_force(&s, &inner, "user:r1"), Some((5, false)));
    }

    #[test]
    fn every_status_the_daemon_sends_has_its_reason_phrase() {
        for (status, phrase) in [
            (200, "OK"),
            (400, "Bad Request"),
            (403, "Forbidden"),
            (404, "Not Found"),
            (405, "Method Not Allowed"),
            (408, "Request Timeout"),
            (409, "Conflict"),
            (411, "Length Required"),
            (413, "Content Too Large"),
            (415, "Unsupported Media Type"),
            (431, "Request Header Fields Too Large"),
            (500, "Internal Server Error"),
            (501, "Not Implemented"),
            (503, "Service Unavailable"),
        ] {
            assert_eq!(reason_phrase(status), phrase);
        }
    }

    fn error_of(answer: &serde_json::Value) -> String {
        answer["error"].as_str().unwrap_or("").to_string()
    }

    #[test]
    fn decide_refuses_fields_outside_their_limits_and_records_nothing() {
        let s = state("decide-limits");
        let ok =
            json!({"agent": "agent:t/1", "tool": "Edit", "target": "a.md", "args_sha256": SHA});
        let with = |k: &str, v: serde_json::Value| {
            let mut b = ok.clone();
            b[k] = v;
            b
        };
        let long = "x".repeat(MAX_FIELD + 1);
        for (body, why) in [
            (with("agent", json!("")), "agent and tool"),
            (with("tool", json!(long)), "agent and tool"),
            (
                with("target", json!("t".repeat(MAX_TARGET + 1))),
                "target is longer",
            ),
            (with("args_sha256", json!("C41B")), "args_sha256"),
            (with("call_id", json!("")), "call_id"),
            (with("task", json!(long)), "task"),
            (json!({"agent": 1}), "not a valid decide request"),
        ] {
            let (status, answer) = decide(&s, body.to_string().as_bytes());
            assert_eq!(status, 400);
            assert!(error_of(&answer).contains(why), "{answer}");
        }
        assert!(lock(&s).expect("lock").log.is_empty());
    }

    #[test]
    fn outcome_and_verify_refuse_malformed_requests() {
        let s = state("outcome-limits");
        let good = json!({"receipt_seq": 0, "verifier": "tests", "result": "pass", "evidence_sha256": SHA});
        let mut bad_result = good.clone();
        bad_result["result"] = json!("maybe");
        let mut bad_evidence = good.clone();
        bad_evidence["evidence_sha256"] = json!("abc");
        for (body, why) in [
            (json!([]), "not a valid outcome request"),
            (bad_result, "result must be"),
            (bad_evidence, "evidence_sha256"),
        ] {
            let (status, answer) = outcome(&s, body.to_string().as_bytes());
            assert_eq!(status, 400);
            assert!(error_of(&answer).contains(why), "{answer}");
        }
        for (body, why) in [
            (b"{".to_vec(), "not a valid verify request"),
            (
                json!({"agent": "", "task": "t"}).to_string().into_bytes(),
                "agent and task",
            ),
        ] {
            let (status, answer) = verify_task(&s, &body);
            assert_eq!(status, 400);
            assert!(error_of(&answer).contains(why), "{answer}");
        }
    }

    #[test]
    fn after_a_panic_with_the_log_held_nothing_is_decided_or_recorded() {
        let s = state("poisoned");
        std::thread::scope(|scope| {
            let _ = scope
                .spawn(|| {
                    let _held = s.log.lock();
                    panic!("a handler dies holding the log");
                })
                .join();
        });
        let decide_body =
            json!({"agent": "agent:t/1", "tool": "Edit", "target": "a.md", "args_sha256": SHA});
        let outcome_body = json!({"receipt_seq": 0, "verifier": "tests", "result": "pass", "evidence_sha256": SHA});
        let verify_body = json!({"agent": "agent:t/1", "task": "t"});
        for (status, answer) in [
            decide(&s, decide_body.to_string().as_bytes()),
            outcome(&s, outcome_body.to_string().as_bytes()),
            verify_task(&s, verify_body.to_string().as_bytes()),
        ] {
            assert_eq!(status, 500);
            assert_eq!(error_of(&answer), "log lock poisoned");
        }
    }

    #[test]
    fn pending_decisions_are_listed_and_long_lists_cut() {
        assert_eq!(
            pending_summary(&[4]),
            "waiting for an outcome: 1 decision (receipt 4)"
        );
        assert_eq!(
            pending_summary(&[1, 5]),
            "waiting for an outcome: 2 decisions (receipts 1, 5)"
        );
        let many: Vec<u64> = (0..13).collect();
        assert_eq!(
            pending_summary(&many),
            "waiting for an outcome: 13 decisions (receipts 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, and 3 more)"
        );
    }

    #[test]
    fn without_a_test_command_the_tests_verifier_cannot_tell() {
        let s = state("no-tests");
        let (result, evidence) = run_tests(&s.policy);
        assert_eq!(result, "unknown");
        assert_eq!(evidence, sha256_hex(b"no test command configured"));
    }

    #[test]
    fn timestamps_round_trip_through_the_log_format() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00.000Z"), 0);
        assert_eq!(parse_rfc3339("2026-10-22T13:45:07.311Z"), 1_792_676_707);
        assert_eq!(
            parse_rfc3339("2000-02-29T00:00:00.000Z"),
            951_782_400,
            "a leap day"
        );
        let now = crate::now_rfc3339();
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        assert!(parse_rfc3339(&now).abs_diff(secs) <= 1);
        assert_eq!(parse_rfc3339("garbage"), 0);
    }

    #[test]
    fn a_checkpoint_signs_the_log_as_it_stands_or_says_why_not() {
        let s = state("checkpoint");
        assert_eq!(checkpoint(&s, br#"{"count": 3}"#).0, 400);
        let (code, v) = checkpoint(&s, b"{}");
        assert_eq!(code, 200, "{v}");
        assert_eq!(v["checkpoint"]["count"], 0);
        let path = s.log_dir.join("checkpoints.jsonl");
        let kept = mohar_core::store::read_checkpoints(&path).expect("read back");
        assert_eq!(kept.len(), 1);
        // A folder where the checkpoint file goes: nothing can be written, and the answer says so.
        std::fs::remove_file(&path).expect("rm");
        std::fs::create_dir(&path).expect("mkdir");
        let (code, v) = checkpoint(&s, b"{}");
        assert_eq!(code, 500);
        assert!(
            v["error"]
                .as_str()
                .expect("error")
                .starts_with("the checkpoint was not written")
        );
    }
}
