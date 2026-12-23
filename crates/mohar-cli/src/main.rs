//! `mohar`: create, append to, read and verify a receipt log, serve decisions to agent hosts, and run
//! as a host's hook.

mod answer;
mod codex;
mod daemon;
mod dashboard;
mod hook;
mod load;
mod mcp;
mod mcp_http;
mod prediction;
mod publish;
mod recheck;
mod telemetry;
mod walk;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use mohar_core::store::{FileLog, OpenError, SignatureChecks, for_each_log_receipt, verify_dir};
use mohar_core::{Action, Decision, Entry, Receipt, parse_public_key};

#[derive(Parser)]
#[command(
    name = "mohar",
    version,
    about = "Signed, hash-chained receipts for AI agent decisions"
)]
struct Cli {
    /// Log directory.
    #[arg(long, global = true, default_value = ".mohar")]
    dir: PathBuf,
    /// Close receipts.jsonl into a segment under segments/ once it reaches this many MiB; 0 never
    /// rotates. Applies to commands that write receipts.
    #[arg(long, global = true, default_value_t = 64)]
    segment_mib: u64,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new log with a fresh signing key.
    Init {
        /// Strict privacy mode: agent ids and targets go into the log only as keyed hashes, with the
        /// mapping back in identities.jsonl outside the chain.
        #[arg(long)]
        strict_privacy: bool,
    },
    /// Record a decision.
    Append {
        /// Agent identifier.
        #[arg(long)]
        agent: String,
        /// Capability, such as fs.edit.docs.
        #[arg(long)]
        capability: String,
        /// Host tool name.
        #[arg(long)]
        tool: String,
        /// Path, branch or host acted on.
        #[arg(long)]
        target: String,
        /// SHA-256 of the exact arguments.
        #[arg(long)]
        args_sha256: String,
        /// allow, escalate or deny.
        #[arg(long)]
        result: String,
        /// Trust level at decision time.
        #[arg(long, default_value_t = 0)]
        level: u8,
        /// gate, score, human, predicted or budget.
        #[arg(long, default_value = "human")]
        by: String,
    },
    /// Print receipts, oldest first.
    Log {
        /// Only the last N receipts.
        #[arg(long)]
        last: Option<usize>,
    },
    /// Sign a checkpoint for the log as it stands.
    Checkpoint {
        /// Also publish it outside the log directory: a file, or `git:<clone>` to commit and push it.
        #[arg(long)]
        publish: Option<String>,
    },
    /// Serve decisions and outcomes to agent hosts on this machine.
    Daemon {
        /// Loopback address to listen on.
        #[arg(long, default_value = "127.0.0.1:7878")]
        addr: std::net::SocketAddr,
        /// Requests handled at once; past this the daemon answers 503.
        #[arg(long, default_value_t = 64)]
        max_inflight: usize,
        /// Exit when stdin closes, for a parent process that starts and stops the daemon.
        #[arg(long)]
        exit_on_stdin_eof: bool,
        /// Send OpenTelemetry traces and metrics (OTLP/HTTP JSON) to a collector on this machine, such
        /// as http://127.0.0.1:4318. Off by default.
        #[arg(long)]
        otlp_endpoint: Option<String>,
    },
    /// Serve the team dashboard on this machine, reading the log through the daemon.
    Dashboard {
        /// Loopback address to listen on.
        #[arg(long, default_value = "127.0.0.1:7879")]
        addr: std::net::SocketAddr,
        /// The daemon to read from.
        #[arg(long, default_value = "http://127.0.0.1:7878")]
        daemon: String,
    },
    /// Run as an agent host's hook: read its payload on stdin, ask the daemon, print the answer.
    Hook {
        /// The host calling this hook.
        host: Host,
        /// The daemon to ask.
        #[arg(long, default_value = "http://127.0.0.1:7878")]
        daemon: String,
        /// Print the host's hook configuration instead of running the hook.
        #[arg(long)]
        print_config: bool,
    },
    /// Sit between an MCP client and its server, asking the daemon before every tool call. Starts a
    /// stdio server given after `--`, or listens in front of an HTTP server given with --url.
    McpProxy {
        /// The server's name. Its tools reach the daemon as mcp__<server>__<tool>.
        #[arg(long)]
        server: String,
        /// The agent id decisions are recorded under.
        #[arg(long, default_value = "agent:mcp")]
        agent: String,
        /// The daemon to ask.
        #[arg(long, default_value = "http://127.0.0.1:7878")]
        daemon: String,
        /// The address of an MCP server that speaks Streamable HTTP, such as
        /// http://127.0.0.1:3000/mcp. This machine only.
        #[arg(long, requires = "listen", conflicts_with = "command")]
        url: Option<String>,
        /// Loopback address to serve the MCP client on, with --url.
        #[arg(long, requires = "url")]
        listen: Option<std::net::SocketAddr>,
        /// With --url: exit when stdin closes, for a parent process that starts and stops the proxy.
        #[arg(long, requires = "url")]
        exit_on_stdin_eof: bool,
        /// The server command and its arguments, after `--`.
        #[arg(last = true, required_unless_present = "url")]
        command: Vec<String>,
    },
    /// Show an escalated action and the agent's record, then approve it as a person it was routed to.
    Approve {
        /// The escalation's receipt number.
        seq: u64,
        /// Who is answering: one of the people the escalation names.
        #[arg(long)]
        by: String,
        /// Answer without asking for confirmation.
        #[arg(long)]
        yes: bool,
        /// The daemon to answer through.
        #[arg(long, default_value = "http://127.0.0.1:7878")]
        daemon: String,
    },
    /// Show an escalated action and the agent's record, then refuse it as a person it was routed to.
    Refuse {
        /// The escalation's receipt number.
        seq: u64,
        /// Who is answering: one of the people the escalation names.
        #[arg(long)]
        by: String,
        /// Answer without asking for confirmation.
        #[arg(long)]
        yes: bool,
        /// The action itself was a mistake, so the refusal counts against the agent. Leave it off for
        /// a refusal about timing or routing.
        #[arg(long)]
        wrong: bool,
        /// The daemon to answer through.
        #[arg(long, default_value = "http://127.0.0.1:7878")]
        daemon: String,
    },
    /// Check the whole chain and every checkpoint against the log's public key. Exits 1 on the first break.
    Verify {
        /// Public key file to check against instead of the one in the log directory.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Published checkpoints to check as well: a file, or `git:<clone>` (pulled first). Repeatable.
        #[arg(long)]
        checkpoints: Vec<String>,
        /// Check signatures only after the furthest checkpoint whose signature verifies; receipts
        /// before it are checked by their hash chain. Faster on large logs; see docs/cli.md.
        #[arg(long)]
        trust_checkpoints: bool,
        /// Start at the signed checkpoint for this many receipts; nothing before it is read.
        #[arg(long)]
        from: Option<u64>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Host {
    /// Claude Code PreToolUse and PostToolUse hooks.
    ClaudeCode,
    /// OpenAI Codex PreToolUse, PostToolUse, Stop and SubagentStop hooks.
    Codex,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("mohar: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Command::Init { strict_privacy } => {
            let init = if strict_privacy {
                FileLog::init_strict
            } else {
                FileLog::init
            };
            init(&cli.dir).map_err(|e| e.to_string())?;
            println!("created {}", cli.dir.display());
        }
        Command::Append {
            agent,
            capability,
            tool,
            target,
            args_sha256,
            result,
            level,
            by,
        } => {
            let mut log = FileLog::open(&cli.dir).map_err(|e| e.to_string())?;
            log.set_segment_bytes(segment_bytes(cli.segment_mib));
            let r = log
                .append(Entry {
                    ts: now_rfc3339(),
                    agent_id: agent,
                    action: Action {
                        capability,
                        tool,
                        target,
                        args_sha256,
                    },
                    decision: Decision {
                        result,
                        level,
                        by,
                        review: false,
                        to: Vec::new(),
                    },
                    person: None,
                    verification: None,
                })
                .map_err(|e| e.to_string())?;
            println!("{}", r.seq);
        }
        Command::Daemon {
            addr,
            max_inflight,
            exit_on_stdin_eof,
            otlp_endpoint,
        } => {
            daemon::serve(
                &cli.dir,
                daemon::Config {
                    addr,
                    max_inflight,
                    io_timeout: std::time::Duration::from_secs(5),
                    exit_on_stdin_eof,
                    otlp_endpoint,
                    segment_bytes: segment_bytes(cli.segment_mib),
                },
            )?;
        }
        Command::Dashboard { addr, daemon } => {
            let key_path = cli.dir.join("public.key");
            let text = std::fs::read_to_string(&key_path)
                .map_err(|e| format!("{}: {e}", key_path.display()))?;
            let key = parse_public_key(&text)
                .ok_or_else(|| format!("{} is not an ed25519 public key", key_path.display()))?;
            let log_dir = std::fs::canonicalize(&cli.dir)
                .map_err(|e| format!("{}: {e}", cli.dir.display()))?;
            dashboard::serve(dashboard::Config {
                addr,
                daemon,
                key,
                // Windows hands back the long-path form; the page names the path a person typed.
                log_dir: log_dir
                    .display()
                    .to_string()
                    .trim_start_matches(r"\\?\")
                    .to_string(),
            })?;
        }
        Command::Hook {
            host: Host::ClaudeCode,
            print_config: true,
            ..
        } => {
            return Err(
                "the Claude Code hooks ship in the plugin: /plugin marketplace add harshitwandhare/mohar"
                    .to_string(),
            );
        }
        Command::Hook {
            host: Host::ClaudeCode,
            daemon,
            ..
        } => {
            print!("{}", hook::claude_code(&daemon, &mut std::io::stdin()));
        }
        Command::Hook {
            host: Host::Codex,
            print_config: true,
            ..
        } => {
            println!("{:#}", codex::config());
        }
        Command::Hook {
            host: Host::Codex,
            daemon,
            ..
        } => {
            let answer = codex::codex(&daemon, &mut std::io::stdin());
            print!("{}", answer.stdout);
            eprint!("{}", answer.stderr);
            return Ok(ExitCode::from(answer.code));
        }
        Command::McpProxy {
            server,
            agent,
            daemon,
            url,
            listen,
            exit_on_stdin_eof,
            command,
        } => {
            if let (Some(url), Some(listen)) = (url, listen) {
                return mcp_http::run(&daemon, &server, &agent, listen, &url, exit_on_stdin_eof);
            }
            return mcp::run(&daemon, &server, &agent, &command);
        }
        Command::Approve {
            seq,
            by,
            yes,
            daemon,
        } => {
            let stdin = std::io::stdin();
            return answer::run(&daemon, "approve", seq, &by, yes, false, &mut stdin.lock());
        }
        Command::Refuse {
            seq,
            by,
            yes,
            wrong,
            daemon,
        } => {
            let stdin = std::io::stdin();
            return answer::run(&daemon, "refuse", seq, &by, yes, wrong, &mut stdin.lock());
        }
        Command::Checkpoint { publish } => {
            let target = publish.as_deref().map(publish::Target::parse).transpose()?;
            if let Some(t) = &target {
                t.check_outside(&cli.dir)?;
            }
            let mut log = FileLog::open(&cli.dir).map_err(|e| e.to_string())?;
            let c = log.checkpoint(&now_rfc3339()).map_err(|e| e.to_string())?;
            if let (Some(t), Some(shown)) = (&target, &publish) {
                // Signed and kept locally either way; a failure here means it isn't published.
                t.publish(&c).map_err(|e| {
                    format!("checkpoint at {} receipts not published: {e}", c.count)
                })?;
                println!("checkpoint at {} receipts, published to {shown}", c.count);
            } else {
                println!("checkpoint at {} receipts", c.count);
            }
        }
        Command::Log { last } => {
            let print = |r: &Receipt| {
                println!(
                    "{:>6}  {}  {:<8} {:<20} {}  level {} by {}",
                    r.seq,
                    r.ts,
                    r.decision.result,
                    r.action.capability,
                    r.action.target,
                    r.decision.level,
                    r.decision.by
                );
            };
            match last {
                None => for_each_log_receipt(&cli.dir, |r| print(&r)),
                Some(n) => {
                    // Only the last `n` receipts are ever held.
                    let mut tail = VecDeque::new();
                    for_each_log_receipt(&cli.dir, |r| {
                        if n == 0 {
                            return;
                        }
                        if tail.len() == n {
                            tail.pop_front();
                        }
                        tail.push_back(r);
                    })
                    .map(|()| tail.iter().for_each(print))
                }
            }
            .map_err(|e| e.to_string())?;
        }
        Command::Verify {
            public_key,
            checkpoints,
            trust_checkpoints,
            from,
        } => {
            let key_path = public_key.unwrap_or_else(|| cli.dir.join("public.key"));
            let text = std::fs::read_to_string(&key_path)
                .map_err(|e| format!("{}: {e}", key_path.display()))?;
            let key = parse_public_key(&text)
                .ok_or_else(|| format!("{} is not an ed25519 public key", key_path.display()))?;
            // A named source that can't be read or brought up to date is an error, never "nothing to check".
            let fetched = checkpoints
                .iter()
                .map(|s| publish::Target::parse(s)?.fetch())
                .collect::<Result<Vec<PathBuf>, String>>()?;
            let external: Vec<&std::path::Path> = fetched.iter().map(PathBuf::as_path).collect();
            let checks = if trust_checkpoints {
                SignatureChecks::AfterLastCheckpoint
            } else {
                SignatureChecks::Every
            };
            match verify_dir(&cli.dir, &external, &key, checks, from) {
                Ok(stats) if stats.first == 0 => println!(
                    "ok: {} receipts and {} checkpoints verified",
                    stats.receipts, stats.checkpoints
                ),
                Ok(stats) => println!(
                    "ok: receipts {} to {} ({} of {}) and {} checkpoints verified",
                    stats.first,
                    stats.receipts.saturating_sub(1),
                    stats.receipts - stats.first,
                    stats.receipts,
                    stats.checkpoints
                ),
                Err(OpenError::Chain(b)) => {
                    println!("broken: receipt {}: {:?}", b.index, b.kind);
                    return Ok(ExitCode::from(1));
                }
                Err(OpenError::Checkpoint(b)) => {
                    println!("broken: {b}");
                    return Ok(ExitCode::from(1));
                }
                Err(e) => {
                    println!("broken: {e}");
                    return Ok(ExitCode::from(1));
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The segment size in bytes for `--segment-mib`, where 0 means never rotate.
fn segment_bytes(mib: u64) -> Option<u64> {
    (mib > 0).then(|| mib.saturating_mul(1 << 20))
}

/// UTC now as RFC 3339 with milliseconds, without a date-time dependency.
pub(crate) fn now_rfc3339() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs();
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Civil date from days since 1970-01-01, after Howard Hinnant's days_from_civil inverse.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60,
        d.subsec_millis()
    )
}
