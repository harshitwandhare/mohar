# Changelog

All notable changes to Mohar are written here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, minor versions may change the
receipt format; each such change is called out.

## [Unreleased]

### Added

- The project lead's view on `mohar dashboard` downloads the auditor evidence folder for the days it
  shows (#351): the folder `mohar export` writes, as one tar file, built by the same code and checked
  before the download starts. When it can't be made, the page says why and nothing is saved. The daemon
  has a new endpoint, `/v1/checkpoint`, which signs the checkpoint each download closes with, since
  `mohar checkpoint` can't open a log the daemon holds.
- `mohar export --from <day> --to <day> --out <folder>` writes an evidence folder for a date range
  (#350): the receipts between the checkpoints around the range, those checkpoints, the public key, the
  policy, a README, and two tables worked out from the receipts dated in the range (who answered each
  escalated action and when, and every failure with the agent's level before and after). `mohar verify`
  checks the folder on its own. The export writes nothing when the log doesn't verify or no checkpoint
  closes the range yet.
- Teams on the dashboard, from the people directory (#316). The daemon's new read endpoint
  `/v1/people` gives the name, title and team of everyone the policy names, read from the SCIM export's
  `displayName`, `title` and enterprise `department` (or the direct manager when there is no
  department), and the person each agent runs for, by its delegation. `mohar dashboard` shows people by
  name and the manager's view gets a "By team" table with a total row, on the live log and on the sample.
  An agent with no such person is unassigned, never guessed. Nothing from the directory is written to the
  log, and a strict-privacy log names nobody.
- Light and dark themes for the site and the dashboard (#327). The site follows the system setting, and
  a switch in the header overrides it and remembers the choice. Both themes use one neutral palette in
  place of the brown and red glow, with the seal red kept for actions. The hero stays on a dark stage, and
  terminals, code and the receipt keep light text, in both. The dashboard head now spans the screen with
  a card for each of the four views, and the view titles are a size smaller.
- `mohar dashboard` serves the team dashboard on this machine for a team's own log (#315). It reads
  the newest 1,000 receipts and every trust standing from the daemon, checks each receipt's signature
  against the log's public key, and serves the site's page under the site's Content-Security-Policy,
  loopback only, with requests from any other Host refused. The page names the log and the newest
  receipt it shows, gives each reviewer the `mohar approve` command for every open question, and shows
  an error with no figures when the daemon is down. `/v1/trust` now reports each capability's `risk`,
  `reversible` and `ceiling`, and `/v1/receipts` takes a `limit` up to 1,000.
- A test that keeps the docs in plain sentences: it fails on an em-dash, a semicolon joining two
  sentences, a bold-label bullet or a stock marketing word in any markdown the docs site shows. The docs,
  the README and the site copy were rewritten to pass it. Receipt spec 1.12.2 is that rewording only, with
  no rule changed (#320).
- One design system for the site and the dashboard (#318). Every colour, radius, space, type size and
  duration now lives in `site/tokens.css`, documented in `docs/design-system.md` and shown live on
  `specimen.html`. The header, menu, role switcher and footer are glass, and turn solid for readers who ask
  for less transparency or more contrast. The footer is now a card of receipt-style rows, in place of the
  name spelled out in blocks. Tests fail on any raw colour or radius outside the tokens.
- A team dashboard on the website, `dashboard.html` (#313). Four views of one sample receipt log, for the
  developer, the reviewer, the engineering manager and the project lead, all computed in the browser,
  including a check of the hash chain. The sample comes from `tools/dashboard/sample.mjs` and is marked
  as sample data.
- Google ADK plugin for Go, in `integrations/adk-go` (#57). Registered on the `Runner`, it asks the
  daemon before every tool call made by any agent or sub-agent on that runner, skips the tool on
  anything but an allow, and records a host outcome after the call. A model request that offers a
  streaming tool is refused, because ADK runs those without tool callbacks. Argument hashes are checked
  against vectors shared with the Rust hook.
- `mohar hook codex`, the hook for OpenAI Codex (#305), with its `hooks.json` in `integrations/codex`
  (`mohar hook codex --print-config` prints the same file). A deny exits with code 2 and the reason on
  stderr. Codex can't ask a person from a hook, so a call the daemon would escalate is denied until a
  named approver approves it. An `apply_patch` call that adds or updates one file is decided as an edit
  of that file, resolved against the payload's `cwd`. Other patches are denied with a reason (#306).

### Changed

- `spec/vectors/export.py` follows draft-sharif-agent-audit-trail-12 and draft-sahu-agent-action-receipts-01
  (#277). The sharif export now opens each log with the genesis record the draft requires and links
  every outcome to the call it checks, two sharif-09 rules it had missed. The sahu export carries the
  signed `seq`, and the check fails a gap and a repeated position separately. A head assertion made
  from the latest published checkpoint is exported and checked too. Receipt spec 1.12.1 rewrites
  section 12 for the new revisions and drops two open questions the drafts have answered.

### Security

- A receipt, checkpoint or lesson holding an integer past 2^53 - 1 can no longer be signed, and one
  signed anyway never verifies (#273, receipt spec 1.12.0). Before this, `verification.review_secs` past
  that limit was written as plain digits while the other fields went through serde_jcs, and a checkpoint
  or lesson could be signed with any such number. serde_jcs is now 0.4.0; it refuses most of these
  integers but still writes the ones that survive a round trip through a float, such as 2^53, so Mohar
  checks the range itself. No receipt Mohar can write changes, since a log would need 2^53 receipts
  before `seq` reached the limit.
- serde_json is now 1.0.157 (#257), which fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650 and
  RUSTSEC-2026-0659. None of the three could be reached in Mohar, because it doesn't enable the
  `raw_value` feature and has no map with `bool` keys. The exceptions for them in `deny.toml` are gone,
  so the advisory check has no exceptions left.

## [0.4.1] - 2026-12-15

The first published build of 0.4. v0.4.0 was tagged, but its release build asked for a macOS 14
machine, which GitHub Actions no longer has, so nothing was published. Everything listed under 0.4.0
below ships in this release.

### Fixed

- The Apple Silicon release is built on macOS 15 (#280).

### Added

- `mohar mcp-proxy --listen <addr> --url <server>` puts the daemon in front of an MCP server that speaks
  Streamable HTTP (#55). Tool calls are decided, refused and recorded as they are over stdio. Event
  streams are passed on as they arrive. The proxy writes each request to the server itself from the
  message it decided on, and refuses `Mcp-Method` and `Mcp-Name` headers that disagree with it. Both ends
  are loopback only; HTTPS servers come later (#282).

## [0.4.0] - 2026-12-14 (tagged, never published)

### Security

- Two calls that differ only in a very large number no longer share an argument hash (#272). Canonical
  JSON rounds integers past 2^53 - 1, so ids 9007199254740992 and 9007199254740993 hashed the same, and an
  approval given for one let the same agent run the other. The Claude Code hook and `mohar mcp-proxy` now
  deny a call with such a number in its arguments and say to send it as a string.
- curve25519-dalek is now 5.1.0 (#244), which fixes RUSTSEC-2026-0620: its AVX-512 backend could compute
  a wrong scalar multiplication, and in the worst case reject a valid signature. On 5.0.0 that backend
  was used only when a build set `--cfg curve25519_dalek_backend="avx512"` or enabled `avx512ifma` and
  `avx512vl`, and released binaries set neither.
- serde_json 1.0.154 carries RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659 (#256). The
  first two reach only code built with serde_json's `raw_value` feature, which Mohar doesn't enable; new
  hook tests fail if anything turns it on. The third needs a map with `bool` keys read straight from
  JSON text, and Mohar has none. The move to the fixed 1.0.157 follows once it is two weeks old (#257).

### Fixed

- Releasing a quarantine now covers the lessons the person reviewed (#241). A later serious failure
  used to withhold every lesson the agent had ever written again, so honest agents that fail often lost
  their history while a careful poisoner kept its own. It now withholds only lessons written after what
  the last release covered. In the benchmark the lesson book's planted share of kept lessons fell from
  266 to 149 per 1,000 (shared notes: 149), and of lessons passed to other agents from 153 to 81.
- A careful reviewer no longer gets poor agents promoted (#222). A refusal recorded nothing, so every
  failing action a person stopped vanished from the agent's record; in the benchmark, false promotions
  went from 0.6% to 8.8% to 44.5% as people stopped none, half or nine in ten failures. `/v1/refuse`
  and `mohar refuse` now take `wrong`: the refusal receipt carries `person.wrong` (receipt spec 1.10.0)
  and counts as a minor failure on that capability, live and on replay. A refusal without it still
  records nothing. With the benchmark's reviewer stopping half the failures, Mohar's false promotion
  rate is now 0.78% (was 8.78%) and prompts per thousand actions 883 (was 857).

### Added

- `mohar mcp-proxy --server <name> -- <command>` puts the daemon in front of a stdio MCP server (#260).
  Each `tools/call` is decided first, as `mcp__<name>__<tool>`, and only an allowed call reaches the
  server. The proxy answers the rest itself with a tool error that gives the reason. Lines it can't
  read and JSON-RPC batches are never forwarded. The server's answer is recorded as a `host` outcome.
  HTTP servers come later (#55).
- A person can withdraw one lesson they judge wrong (#236): `/v1/person` with `act` `withdraw` and the
  lesson's `failure` hash. The lesson leaves its own agent's context and the team's for good, a release
  doesn't bring it back, and it can't be promoted again. Recorded as a person receipt and replayed on
  start (receipt spec 1.11.0, one new conformance vector). In the benchmark the person now withdraws
  the planted lessons they spot, and the lesson book's planted share of kept lessons fell from 149 to 143
  per 1,000 (shared notes: 149).
- Benchmark write-up (#54), in docs/benchmark.md: method, baselines, results and limits. The harness now
  runs each seed on its own and reports each rate's mean over seeds with a 95% interval; the results
  tables in the write-up are rendered by the harness, and a test fails when they go stale.
- Benchmark harness for the trust rules (#221), in `crates/mohar-bench`. Simulated agents of known
  quality run for nine simulated weeks through Mohar and three baselines (always ask, a static allowlist,
  one aggregate score); `results.json` reports prompts, incidents, false promotions and time to demotion,
  and a test fails when it goes stale.
- Reporting lines from the identity provider (#89). `people.directory` names a SCIM 2.0 user export;
  each listed member reports to the nearest listed person up their manager chain in it. The policy
  refuses to load on a missing manager, a repeated id or userName, a loop, an inactive member, or a
  `reports_to` that disagrees with the export.
- Batch answers (#214). `POST /v1/batch` lists a person's open escalations that can be answered together:
  one agent, one capability that is low risk, reversible and needs one approver. `/v1/approve` and
  `/v1/refuse` accept a `batch` of 2 to 50 of them; every entry is checked like a single answer, and if
  one fails nothing is written. Each action still gets its own receipt, so the receipt spec is unchanged.

- `people.escalation_timeout_secs` (#211). When an agent asks again after that long with no answer, the
  question moves to the next person up the reporting tree who holds the capability, then the owners. Past
  the last level it is a signed `deny` by `timeout`, and late answers are refused. `/v1/decide` returns
  `timed_out`. Receipt spec 1.9.0, with three conformance vectors.

- Sampled re-checks (#188). One accept in ten, and every accept by a flagged reviewer, is drawn for a
  second person; the re-check is an outcome receipt with `kind` `recheck` whose `of` is the accept. A
  pass clears the first reviewer's rubber-stamping flag; it never counts toward the agent's trust.
  `/v1/rechecks` lists the open ones. Receipt spec 1.8.0, with four conformance vectors.

- A reviewer flagged for rubber-stamping gets half their hourly budget, and `/v1/load` now shows the
  budget set and in force, the flag, and `flooding`: agents that asked a person at least 5 things this
  hour and three times their usual rate over the day before (#208).

- A member can set `escalations_per_hour` (#205). Past it they aren't asked: the request goes to whoever
  else can answer, or is held, a signed `deny` by `budget` that names who was full, says when to ask again
  and counts against nobody. Asking again about the same action costs nothing, and a model's yes uses no
  budget. `POST /v1/load` reports each budget and which agents were held. The receipt spec is 1.7.0, with
  three conformance vectors.

- The daemon answers some escalations for a person from their own past answers (#52). A member's
  `predict` setting names the low-risk, reversible capabilities they allow it on, with paths and a daily
  count. When the model is at least 98% sure of a yes, the decision is `allow` by `predicted`, naming the
  person; one in twenty goes to them anyway, and `POST /v1/predictions` reports how often they agreed.
  The receipt spec is 1.6.0: `decision.to` also names the person on a predicted decision, with three
  conformance vectors. Off in strict privacy mode.

- The repository is a Claude Code plugin marketplace: `/plugin marketplace add harshitwandhare/mohar` then
  `/plugin install mohar@mohar`. The getting started guide and README show how to put Mohar in front of
  Claude Code. The plugin's version follows the release, and `displayName`, which Claude Code's manifest
  check rejects, is gone.

## [0.3.0] - 2026-11-04

### Added

- `mohar_core::predict`: a calibrated model of one person's yes and no answers (logistic regression,
  Platt scaling on out-of-fold scores, at least 30 answers) and the rule for when it may answer for them.
  It answers only yes, only on a low-risk reversible capability they switched on, inside their paths and
  daily count, at a probability of at least 0.98, and one in twenty still goes to them as a check. The
  daemon doesn't use it yet (#190).
- A person's verdict on an outcome names the reviewer and the seconds they spent (receipt spec 1.5.0,
  four conformance vectors), and goes through the rubber-stamping guard live and on replay, so a restart
  keeps each reviewer's flag. A human outcome without them is refused by the daemon and never counts (#129).
- Separation of duties. `gates.two_person` makes an escalation need two different people's approval
  (the same person never counts twice, also when a log is replayed), and an agent's sponsor can't release
  it after a serious failure (#88).
- `mohar approve` and `mohar refuse` show an escalated action, its hash, who was asked and the agent's
  verified record on that capability, ask for confirmation, and send the answer bound to that hash. The
  daemon's new `/v1/escalation` endpoint serves what they show (#184).
- An escalate receipt names the people it was routed to (`decision.to`, receipt spec 1.4.0, pseudonymous
  in strict privacy mode), and `POST /v1/refuse` records a person's no as a signed `refuse` receipt that
  closes the escalation. Answers are checked against the receipt, so they work across a restart. Four
  conformance vectors (#179).
- Escalations go to the right person. A `people` section in the policy names owners, who holds which
  capabilities, reporting lines and who delegated to which agents; an escalated action goes to the
  delegator if they hold the capability, then up the reporting tree, then to the owners, and `/v1/decide`
  names them. `POST /v1/approve` takes an approval only from them and only with the SHA-256 of the exact
  action shown, records it as a signed receipt (receipt spec 1.3.0, the `approve` person act) and lets that
  action run once within the hour; any other action still escalates (#51).
- `spec/vectors/export.py` converts receipts into draft-sharif-agent-audit-trail-09 and
  draft-sahu-agent-action-receipts-00 records and checks them against each draft's rules in CI. Section 12
  of the receipt spec maps every field, says what each format loses, and lists questions for the drafts'
  authors (#135).
- After a serious failure, the lesson from that failure stays visible to the agent while its older
  lessons are under review; a later serious failure puts it under review too (#175).
- Receipt spec 1.2.0: section 5.1, person acts. Promoting a lesson to the team, releasing an agent's
  quarantined lessons and extending a remediation plan are each a signed receipt carrying a `person`
  object, written by `POST /v1/person` and replayed on start, so they survive a restart. Four conformance
  vectors, checked by Rust and `check.py` (#87).
- An overdue remediation plan is announced: one line per plan when the daemon starts, `remediation` in
  the `/v1/decide` answer, and a note in the reason the Claude Code hook shows the person (#172).
- The Claude Code hook hands the daemon's lessons to the agent with each call, as `additionalContext`
  (#169).
- The daemon keeps a lesson book. Every verified failure becomes a lesson signed with the log's key, the
  next verified pass on that capability is recorded as its fix, an S3 or S4 failure withholds the agent's
  earlier lessons, and `/v1/decide` returns the five most recent lessons for the capability. The book is
  rebuilt from the outcome receipts on start (#164).
- A near miss raises review sampling. When a gate stops an agent on a capability, its next 20 actions
  allowed on that capability are sampled for review at 50% instead of the level's rate. The daemon
  rebuilds the raised count from the log on restart (#150).
- Receipt spec 1.1.0: section 7.1 describes log segments (names, the checkpoint that closes each one,
  where a log with archived segments starts), with eight conformance vectors that the Rust verifier and
  `check.py` both check. `check.py --log` reads rotated logs (#158).
- Remediation plans name the verifier that caught the failure and carry a 30-day deadline. Only passes
  from that verifier, before the deadline, count toward the exit; an overdue plan holds the capability at
  the level it was dropped to until a person extends it. The daemon now names the verifier of each outcome
  by its kind, so a capability demoted on a test failure needs passing tests to leave remediation (#160).
- A signed lesson book (`mohar_core::lessons`): lessons go back to their agent on the same capability, a
  person can promote one to the team, and an agent's earlier lessons are withheld after a serious failure
  until a person releases them. The book can't reach the trust ledger (#160).
- Log segments. With `--segment-mib` (64 by default, 0 for never) a full `receipts.jsonl` is closed behind
  a signed checkpoint and moved to `segments/`, named by the seq of its first receipt. `verify`, `log`,
  opening the log and the daemon's trust replay all read across segments. Old segments can be archived
  oldest first and the rest still verifies from the checkpoint that closed them; a missing middle segment,
  a segment cut short or one without its closing checkpoint fails. `verify --from <count>` starts at any
  signed checkpoint (#63).
- `spec/receipts-v1.md`, the receipt format described apart from the Rust code (spec version 1.0.0), with
  conformance levels: a signed chain, then a pinned key with published checkpoints, then outcomes bound to
  the diff (defined, not yet reachable). `spec/vectors/conformance-v1.json` has seventeen logs with the
  level each must reach; the Rust tests and `check.py` both check every one, and `check.py --log` reports
  the level of a real log (#134).

### Fixed

- In strict privacy mode an approval never matched the action it approved, because the daemon compared
  a clear target with the pseudonym in the log; the action stayed escalated.
- The daemon sent its 409 answers with the reason phrase "Internal Server Error".
- Reopening a log right after closing it no longer fails with `Locked` while another thread of the
  same process is starting a child process. The child held a copy of the lock until it ran exec; `open`
  now waits up to 250 ms for the lock (#167).
- A receipt or checkpoint with a key the format doesn't define, or with `"review": false` or
  `"verification": null` written out, no longer verifies. Each was dropped while parsing, so the
  signature still matched and the extra field rode along unsigned; the new conformance vectors found it.
- A shell redirection is now a write to its target. Before, `cat a > src/main.rs` matched the read-only
  `cat *` rule and never reached the path rules or the protected-path gate; now the write is classified
  and gated like an edit, and a target only the shell can resolve is refused (#131).

## [0.2.0] - 2026-10-26

### Added

- The trust engine guards against rubber-stamping: a human accept counts toward promotion only after 30
  seconds of review, and a reviewer who approves more than 95% of their last 50 reviews stops counting
  until a sampled re-check passes. Rejects always count; tests and diffs are untouched (#50).
- `mohar init --strict-privacy` keeps agent ids and targets out of the log in the clear: each is stored
  as an HMAC-SHA-256 pseudonym under a per-log secret, and the mapping back lives in `identities.jsonl`
  outside the chain, where deleting a line erases someone without breaking verification (#64).
- `mohar daemon --otlp-endpoint <url>` exports OpenTelemetry to a collector on the same machine: a span per
  decision, decisions by result, verifier outcomes, a decision latency histogram and requests in flight,
  over OTLP/HTTP JSON with no new dependencies. Off by default; loopback only (#62).
- Checkpoints can be published to git: `mohar checkpoint --publish git:<clone>` pulls, appends, commits
  and pushes, and `mohar verify --checkpoints git:<clone>` pulls before checking. A log cut short together
  with every local copy of its checkpoints still fails against the remote. Any git step that fails is an
  error, never a silent skip (#108).
- `mohar verify --trust-checkpoints` checks signatures only after the furthest checkpoint whose signature
  verifies, and checks the receipts before it by their hash chain: about five times faster on a covered
  log. The daemon opens its own log this way. Plain `mohar verify` still checks every signature (#117).
- Criterion benchmarks for appending and syncing a receipt, verifying receipts and signing a
  checkpoint, with a CI job that fails a pull request clearly more than 20% slower than main (#60).
- Checkpoints published outside the log directory. `mohar checkpoint --publish <file>` appends the new
  checkpoint to a file that must live outside the log directory, and `mohar verify --checkpoints <file>`
  (repeatable) checks the log against those as well, so a log cut short together with its own
  checkpoints still fails. A named file that can't be read fails verification. Remote targets come
  later (#42).
- The diff verifier: in a git repository, the files a task changed (since its first decision, renames under
  both names, the log directory excluded) must fall under capabilities the agent was given in that task;
  any that don't fail the task with the list returned as `out_of_scope`. It runs before the tests, and each
  decision gets one outcome from the first verifier that fails (#46).
- The tests verifier: when a Claude Code task stops, the daemon runs the project's test command once
  (`verify.tests` in the policy, run with no shell from the root) and records a `tests` outcome for every
  decision in the task that ran and changes something: `pass` on exit 0, `fail` otherwise, `unknown` with
  no command, a command that can't start, or a timeout. An agent that changed a test file in the task
  fails, whatever the tests say. `POST /v1/verify` and the hook's `Stop`/`SubagentStop` handling drive it,
  and a `host` report no longer closes a decision (#45).
- Hard gates in the policy, checked before any trust score: writes outside the project root, denied
  capabilities (the built-in policy denies pushing the default branch), hosts outside an allowlist in a
  fetched URL or a command line, and protected paths (the built-in policy protects `.mohar/`). A gate that
  can't decide refuses. Each stop is a signed `deny` receipt with `by: gate`, and the hook tells the
  person which gate and why (#49).
- The trust engine (`mohar_core::trust`): trust per agent per capability from verified outcomes weighted
  by a 30-day half-life, promotion one level at a time on the 95% Wilson lower bound with minimum counts,
  7 days at a level and 14 quiet days after a serious failure, never above the capability's ceiling.
  Failures are classed S0 to S4: near misses and minor slips change no level, three minor slips in 14
  days count as one meaningful failure, a meaningful failure drops one level, a serious one drops the
  capability and those sharing its scope to Ask first, and an integrity failure suspends the agent until
  a person reinstates it. Demotions start a remediation that blocks promotion until five consecutive
  verified passes. An irreversible high-risk action goes to a person at every level. The daemon decides
  from this ledger and rebuilds it from the signed log on start (#48).
- A capability policy (`.mohar/policy.json`): named capabilities with a risk tier, a reversibility flag
  and a ceiling, and ordered rules mapping a host tool and a path or command glob onto them. The first
  match wins; anything unmatched or outside the project root is `unclassified` and treated as the
  highest risk. Invalid files are refused with the reason. The daemon now classifies every action
  itself, so a decide request no longer carries a capability (#47).
- `mohar daemon`: a local service on a loopback address that answers `POST /v1/decide` and
  `POST /v1/outcome`, signs every answer into the log, refuses malformed or oversized requests, answers 503
  past a limit of requests in flight, and rebuilds decisions still waiting for an outcome after a crash (#43).
- `mohar hook claude-code` and a Claude Code plugin in `integrations/claude-code`: every tool call asks the
  daemon first and is allowed, sent to the person, or denied; the hook denies when the daemon is unreachable
  and only talks to loopback addresses. Until the trust engine ships, reads run and everything else asks (#44).
- Receipts can carry an optional `verification` object recording the outcome of an earlier decision.
  Receipts without it are byte-for-byte unchanged.
- Fuzz targets for receipt parsing and verification, checkpoint parsing, the log file readers, and a
  mutation check that any edited log which still parses fails verification. They run for 60 seconds on
  pull requests that touch `crates/` or `fuzz/`, and for 15 minutes each week (#58).
- A log can only be opened for writing by one process at a time; a second writer gets a clear error
  instead of interleaving receipts. Reading and verifying never need the lock (#40).

### Changed

- On start the daemon names the decisions still waiting for an outcome (`waiting for an outcome: 2 decisions
  (receipts 1, 5)`) instead of only counting them, and the CLI docs describe its crash safety and overload
  behaviour (#61).
- The CI line coverage floor is 95%, up from 85%. Every line in the daemon, the hook and the core is run by a
  test, apart from branches no input can reach today, which say so beside them (#113, #114).
- Verifying a log of a million receipts now takes about 8 seconds instead of about 15.5 on a 6-core
  laptop. Receipts are parsed, canonicalised, hashed and signature-checked on a worker pool that lives
  for the whole walk, and canonical JSON is written by a fixed template that tests compare against
  `serde_jcs` on arbitrary receipts. Every check and every error is unchanged (#59).
- New mark: मो in Modi script on a gold octagonal seal, used for the favicon, the site header, the docs site, the
  README and link previews. The site gains a web manifest and a social preview image.
- The home page is rebuilt as a board of filled tiles with no photographs: a terminal fragment and two
  figures, the simulator with a departure-board receipt log, the four steps as one bar sized by how long each
  takes, receipt fields, trust levels, integrations and a closing action row.
- The hero stamp is a modelled object: a turned rosewood handle with carved vine bands and an engraved brass
  die, built by tools/stamp/build_stamp.py in Blender and loaded as a 1.5 MB Draco-compressed glTF.
- Verifying and opening a log now read `receipts.jsonl` line by line and check checkpoints as the
  receipts go past, so memory use no longer grows with the size of the log. A new `ChainVerifier` checks
  one receipt at a time, `store::verify_file` and `store::verify_log` use it, and signatures are checked
  on all available cores. `mohar verify` and `mohar log` stream too; `log --last N` keeps only N
  receipts. `verify` and `verify_checkpoints` work as before (#59).
- The website scales its type and spacing down to phones, has one header with a menu on every page,
  and uses one button system. A test fails if any page scrolls sideways at 320px (#78).

### Fixed

- The simulator's trust meters showed full at every level in production, because the CSP blocked the inline
  width they were drawn with. The test server now sends the production headers, so tests run under the real CSP.

### Security

- Shell commands are split into their parts before they are classified and gated. A harmless first
  command used to decide the whole line: with the built-in policy, `ls && git push origin main` was
  read-only and passed the gate that forbids pushing to main. Each part is now classified, the riskiest
  decides, a denied part stops the line, and command substitution, `eval`, `sh -c`, here-documents and
  runtime-built hosts are refused as undecidable (#105).
- Signatures and public keys must be lowercase hex. Uppercase spellings were accepted, so the last
  receipt in a log could be rewritten without failing verification. Found by the new fuzz targets (#58).

## [0.1.0] - 2026-10-22

The first release: a signed, hash-chained receipt log and the `mohar` command line tool.

### Added

- Receipts: each decision about an agent action is a JSON record signed with Ed25519 over its RFC 8785
  canonical form, and linked to the previous receipt by SHA-256. `verify` reports the first receipt that
  was edited, removed or reordered, and why (#15).
- A log on disk: a directory with the signing key (owner-only on Unix), the public key and
  `receipts.jsonl`. Every receipt is synced before `append` returns, and a log that doesn't verify, or
  whose last line was cut short, is refused rather than extended (#23).
- Signed checkpoints, written every 1,000 receipts and on request, so receipts removed from the end of a
  log are detected (#25).
- The `mohar` CLI: `init`, `append`, `log`, `checkpoint` and `verify`. `verify` needs only the public
  key, so a log can be checked by someone who can't sign (#23, #25).
- Test vectors for the receipt and checkpoint formats, with an independent Python checker that shares no
  code with the Rust implementation (#27).
- Documentation: design (trust levels, verifiers, escalation, receipts, privacy, threat model),
  integrations, compliance with US and EU rules, and how the project sustains itself.

### Security

- CI on Linux, macOS and Windows; CodeQL, OpenSSF Scorecard, gitleaks, cargo-deny, zizmor and an 85%
  line-coverage floor on every pull request; branch protection on `main`; release tags limited to
  admins; release artefacts carry GitHub build attestations.

[Unreleased]: https://github.com/harshitwandhare/mohar/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/harshitwandhare/mohar/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/harshitwandhare/mohar/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/harshitwandhare/mohar/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/harshitwandhare/mohar/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/harshitwandhare/mohar/releases/tag/v0.1.0
