# CLI reference

`mohar [--dir <path>] [--segment-mib <n>] <command>`

`--dir` is the log directory, `.mohar` by default. It applies to every command.

`--segment-mib` is the size at which `append` and the daemon close `receipts.jsonl` into a segment, 64 by
default. `0` never rotates. Closing a segment signs a checkpoint for the log as it stands, moves the file
to `segments/<seq of its first receipt>.jsonl` (20 digits) and starts an empty `receipts.jsonl`. Old
segments can be archived or deleted oldest first: `verify` then starts from the checkpoint that closed
the last one removed, and fails if that checkpoint is gone or a segment is missing between two that
remain. The daemon rebuilds trust from the segments still present, so outcomes in archived segments
stop counting.

Exit status: `0` on success, `1` when `verify` finds a break, `2` on any other error (the message goes
to standard error).

## `mohar init [--strict-privacy]`

Creates a new log in `--dir`: `key.ed25519` (the signing seed, owner-only on Unix), `public.key`,
an empty `receipts.jsonl` and `checkpoints.jsonl`. Refuses to touch a directory that already holds a
log.

`--strict-privacy` is for deployments where a file path or an agent name can itself be personal data,
such as notes about patients. It adds `privacy.key`, a second 32-byte secret kept beside the signing
key, and from then on every agent id and target goes into `receipts.jsonl` only as
`hmac-sha256:<hex>`, the HMAC-SHA-256 of the value under that secret. The same value always gets the
same pseudonym, so trust still adds up per agent. The clear value is written to `identities.jsonl`,
one `{"id": ..., "value": ...}` line per pseudonym, synced before the receipt that uses it. That file
is outside the chain: delete a line to erase someone, or the whole file to erase everyone, and
`mohar verify` still passes because verification needs neither file. A log in this mode refuses to
open for writing once `privacy.key` is gone, so new receipts are never written in the clear by
accident. The mode is chosen at `init` and can't be switched on or off later.

## `mohar append`

Signs and appends one receipt, then prints its sequence number. The receipt is synced to disk before
the command returns.

| Flag | Meaning |
|---|---|
| `--agent` | Agent identifier |
| `--capability` | Capability the action falls under, such as `fs.edit.docs` |
| `--tool` | The host tool that would run it |
| `--target` | The path, branch or host it acts on |
| `--args-sha256` | SHA-256 of the exact arguments |
| `--result` | `allow`, `escalate` or `deny` |
| `--level` | The agent's trust level on this capability (default `0`) |
| `--by` | What decided it: `gate`, `score`, `human`, `predicted` or `budget` (default `human`) |

Opening the log verifies the whole chain and its checkpoints first. A log that doesn't verify is
refused, and nothing is appended to it. Only one process may write to a log at a time.

## `mohar checkpoint [--publish <file | git:<clone>>]`

Signs a checkpoint over the log as it stands (how many receipts, and the hash of the last one). A
checkpoint is also written automatically every 1,000 receipts.

A checkpoint kept only beside the log can be deleted along with the receipts it covers. `--publish`
also sends the new checkpoint somewhere outside the log directory (the command refuses a target inside
it):

- a file: the checkpoint is appended to it. This only helps if the file lives where the log's operator
  can't rewrite it, such as another machine or an append-only share.
- `git:<clone>`: a clone of a git repository. Mohar pulls (fast-forward only), appends the checkpoint to
  `checkpoints.jsonl` at the top of the clone, commits and pushes, using git's own configuration for
  the commit author and credentials. If any step fails the command exits 2 and says the checkpoint was
  not published. The checkpoint is still signed and kept in the log directory.

What a git target protects against: an operator who can write to the machine with the log but not to
the remote's history. That holds when the remote is a branch they can't force-push or delete, in a
repository someone else administers. What it doesn't protect against: anyone who can rewrite that
branch, an operator who stops publishing (the remote then shows the last checkpoint that reached it,
which is still enough to catch receipts removed before it), or a stolen signing key. Any other URL is
refused. It is never taken for a local path.

## `mohar log [--last N]`

Prints receipts, oldest first, one per line, across every segment still present. Doesn't need the
signing key or the writer lock.

## `mohar verify [--public-key <file>] [--checkpoints <file | git:<clone>>]... [--trust-checkpoints] [--from <count>]`

Checks every receipt and every checkpoint against the public key (`public.key` in the log directory
by default). Prints `ok: ...` or the first break with its index and reason. Doesn't need the signing
key, so anyone can verify a log they were given.

`--checkpoints` adds published checkpoints to the check and can be given more than once. A `git:` source
is pulled first, so an auditor's own clone sees what was pushed. A log that
lost receipts and its own checkpoints together still fails against them. A file named here that can't
be read, or a clone that can't be pulled, is an error (exit 2), never an empty list.

`--trust-checkpoints` checks signatures only on receipts after the furthest checkpoint, once every
checkpoint's own signature has verified. Receipts before it are still parsed, hashed and linked, so a
change to any of them still fails. This is about five times faster on a log that is mostly covered by
checkpoints. It can't catch a receipt the key holder wrote with a bad signature before a checkpoint, so
leave it off when auditing someone else's log. The design notes (receipt format) give the argument.

`--from <count>` starts at the signed checkpoint for that many receipts and reads nothing before it,
for an auditor who already checked the log up to there. It is an error (exit 1) when no checkpoint has
that count. The receipt after the checkpoint must link to its head, and every line after the start
counts, so an old receipt copied further down still fails. The output then names the range checked:
`ok: receipts 2 to 3 (2 of 4) and 1 checkpoints verified`.

## `mohar export --from <YYYY-MM-DD> --to <YYYY-MM-DD> --out <folder>`

Writes an evidence folder for the days from `--from` to `--to`, in UTC, for a lead to hand to an
auditor. The folder holds:

- `receipts.jsonl`, the receipts from the last checkpoint at or before the range to the first checkpoint
  after it. The receipts at either end that fall outside the range are there so the slice starts and
  ends at a signed checkpoint.
- `checkpoints.jsonl` with those checkpoints, and `public.key`.
- `policy.json`, when the log directory has one.
- `approvals.csv`: one row per escalated action dated in the range, with who it went to, the answer,
  who gave it and when. An answer to a question asked before the range has the question's columns
  empty, and a question still unanswered at the end of the range says so.
- `failures.csv`: every outcome a verifier failed and every refusal marked a mistake, dated in the
  range, with the agent's level on that capability on its decision just before and just after (empty
  when the range holds none).
- `README.md`, saying what each file is and how to check it.

Run `mohar verify --dir <folder>` on it (the README gives the exact command, with `--from` when the
slice doesn't start at receipt 0). Changing or cutting any receipt fails, because the last checkpoint
signs the hash of the last receipt. Only receipts dated in the range reach the two tables. Cells that a
spreadsheet would run as a formula start with an apostrophe.

The export stops, and writes nothing, when the log or any of its checkpoints doesn't verify, when a
receipt's time isn't a UTC time, when nothing is dated in the range, when no checkpoint comes after the
range yet (run `mohar checkpoint` first), or when the folder already exists. The folder is built beside
the target, verified, and only then renamed into place. On a strict-privacy log the folder holds the
same pseudonyms as the receipts, and identities.jsonl and the keys never go into it. It reads the log's
files without taking the writer lock, so it runs while the daemon does.

The folder is evidence toward Articles 12 and 14 of the EU AI Act. It is not legal advice, and it does
not show compliance on its own.

## `mohar daemon [--addr <host:port>] [--max-inflight <n>] [--otlp-endpoint <url>]`

Serves decisions and outcomes to agent hosts on this machine, from the log in `--dir`, which it holds
open for writing while it runs. It listens on `127.0.0.1:7878` by default and refuses any address that
isn't loopback. It prints `listening on <address>` once bound, then, if any earlier decisions are still
waiting for an outcome, a line naming them: `waiting for an outcome: 2 decisions (receipts 1, 5)`
(the first ten, then how many more).

Crash safety: every receipt is synced to disk before the daemon answers, so a daemon killed between a
decision and its outcome loses nothing. On the next start it verifies the log, rebuilds the decisions
still waiting from it and lists them as above. Each can be given its outcome by `receipt_seq`.

Overload: at most `--max-inflight` requests (default 64) are handled at once. Past that the daemon
answers 503 with `{"error": "too many requests in flight"}` straight away, writes nothing, and queues
nothing. A slot frees as soon as its request ends or times out (5 seconds). The hook treats a 503 like
any refusal and denies.

Telemetry: with `--otlp-endpoint http://127.0.0.1:4318` the daemon sends OpenTelemetry over OTLP/HTTP with
JSON bodies to a collector on this machine. It refuses an endpoint that isn't a loopback address, so
nothing leaves the machine unless that collector forwards it. Every half second it sends a `mohar.decide`
span for each decision (attributes `mohar.result`, `mohar.by`, `mohar.capability`, `mohar.receipt_seq`)
and cumulative metrics: `mohar.decisions` by result, `mohar.outcomes` by verifier and result,
`mohar.decide.duration` (a histogram in milliseconds) and `mohar.inflight`. Spans carry no agent ids,
targets or arguments. Export runs on its own thread, so a collector that is down or slow loses telemetry
and never delays or changes a decision. Without the flag nothing is collected.

Thirteen endpoints, JSON in and out:

```
POST /v1/decide   {agent, tool, target, args_sha256, call_id?}  ->  {result, level, receipt_seq, lessons}
POST /v1/outcome  {receipt_seq | call_id, verifier, result, evidence_sha256, reviewer?, review_secs?}  ->  {receipt_seq, recheck}
POST /v1/verify   {agent, task}  ->  {verified, result}
POST /v1/person   {by, act, agent, capability?, lesson?, until?}  ->  {receipt_seq}
POST /v1/approve  {receipt_seq, by, action_sha256}  ->  {receipt_seq, until}
POST /v1/approve  {by, batch: [{receipt_seq, action_sha256}]}  ->  {receipt_seqs, until}
POST /v1/refuse   {receipt_seq, by, action_sha256, wrong?}  ->  {receipt_seq}
POST /v1/escalation  {receipt_seq}  ->  {agent, action, action_sha256, to, level, passes, failures, suspended}
POST /v1/batch  {by}  ->  {by, batches: [{agent, capability, items: [{receipt_seq, action_sha256, action}]}]}
POST /v1/predictions  {}  ->  {people: {<id>: {predicted_today, checks, agreed}}}
POST /v1/load  {}  ->  {people: {<id>: {set, per_hour, flagged, asked, held, agents, flooding}}}
POST /v1/rechecks  {}  ->  {open: [{receipt_seq, reviewer}]}
POST /v1/trust  {}  ->  {at, log: {receipts, head}, trust: [{agent, capability, level, suspended, passed, failed, evidence, lower_bound, since, days_at_level, latest, remediation, next}]}
POST /v1/receipts  {after?, limit?}  ->  {log: {receipts, head}, oldest, gap, receipts: [{hash, receipt}]}
POST /v1/checkpoint  {}  ->  {checkpoint: {v, count, head, ts, sig}}
```

`args_sha256` is the SHA-256 of the call's arguments as RFC 8785 canonical JSON. That form writes every
number as a 64-bit float, so integers past 9007199254740991 (2^53 - 1) round to a neighbour and two
different calls would share a hash. The Claude Code hook and `mohar mcp-proxy` deny a call with such a
number anywhere in its arguments, before asking the daemon, and say to send it as a string. A client
that calls `/v1/decide` itself should refuse them too, since the daemon only sees the hash.

When the policy has a `people` section, an `escalate` answer from `/v1/decide` also carries `approver`:
`to` (the people who may answer), `via` (`delegator`, `reporting_tree` or `owners`) and `action_sha256`,
the SHA-256 of the exact action as canonical JSON. One of them approves with `/v1/approve`, naming that
hash. Someone the escalation wasn't routed to gets a 403, and a hash of any other action gets a 409. In
both cases nothing is written. An approval is a signed receipt (receipt spec section 5.1) that lets that
agent run that exact action once within the hour: the next `/v1/decide` for it is `allow`, decided by
`human`, and a different target, different arguments or a different agent still escalate. Gates and
suspensions are checked first and an approval never overrides them. `/v1/refuse` takes the same body
and records a no, which closes the escalation without letting anything run. With `"wrong": true` the
person says the action itself was a mistake: the refusal receipt carries `wrong` and counts against the
agent on that capability as a minor failure (design section 4), live and on replay. Without it, a
refusal (the wrong time, the wrong person) says nothing about the agent. `/v1/approve` with `wrong`
gets a 400. The escalate receipt names
the people it went to (`decision.to`), so an answer is checked against the log and still works after a
restart, as do unused approvals. An escalation that named nobody went to the host's prompt and gets a
403 here. The Claude Code hook denies a routed
escalation with the approvers' names instead of asking whoever is at the prompt.

Related low-risk questions can be answered together. `/v1/batch` lists a person's open escalations that
qualify, grouped by agent and capability: only capabilities that are low risk, reversible and need one
approver, one entry per distinct action, groups of two or more, at most 50 entries each. `/v1/approve`
and `/v1/refuse` take a `batch` of 2 to 50 `{receipt_seq, action_sha256}` entries instead of one (a
refused batch may say `wrong` for all of them). Each
entry is checked as a single answer would be (403, 404 and 409 as above), the batch must be one agent on
one such capability (409 otherwise), and no action may appear twice (400). If any entry fails, nothing
is written. Otherwise every action gets its own approve or refuse receipt, so a batch is recorded and
replayed exactly like the single answers it stands for and needs nothing new in the receipt spec.

A `human` outcome must name the `reviewer` and the `review_secs` they spent (any other verifier gets a 400
if it sends them). Both are signed into the receipt, and the reviewer goes through the pseudonyms in
strict privacy mode. A person's accept counts toward trust only if they spent at least 30 seconds and
haven't approved more than 95% of their last 50 reviews. A reject always counts. The daemon rebuilds
each reviewer's window and flag from the log on start.

One accept in ten (a draw fixed by the log's seed), and every accept by a reviewer flagged for
rubber-stamping, is drawn for a second person to re-check. The outcome's answer says `"recheck": true`
and `/v1/rechecks` lists the open ones. The re-check goes to the same endpoint with `verifier` `recheck`,
the `receipt_seq` of the accept, `pass` or `fail`, and the second person's `reviewer` and `review_secs`.
The first reviewer can't re-check their own accept (403), and an accept that isn't open gets a 404. A
pass clears the first reviewer's flag, so their accepts count again and their budget is whole again. A
fail keeps it. Either way it changes nothing about the agent. Open re-checks and cleared flags are rebuilt
from the log on start.

Three endpoints only read, for pages such as `mohar dashboard`. Like the rest they take a POST with a JSON
body. A browser asks the daemon before a page on another site may send one, the daemon refuses that
check, and the request is never sent.

`/v1/trust` reports every agent and capability on record at the moment `at`. `risk`, `reversible` and
`ceiling` come from the policy, so a page can tell a read that runs at every level from a capability
still to be earned. `level` is the level a decision would be made at now. `passed` and `failed` count verified outcomes, `evidence` is the same
outcomes weighted by age (half weight after 30 days) and `lower_bound` is the Wilson bound over them.
`since` is when the current level began and `days_at_level` how long ago that was. Both are null for a
record that has never moved. `latest` is the last verified outcome (`at`, `passed`, `verifier`).
`remediation` is the open plan (`verifier`, `passes_left`, `must_exercise`, `deadline`, `overdue`). `next`
says what the next level needs: its `level`, the weighted `outcomes` and `lower_bound` it asks for,
`not_before` (seven days at the level, fourteen after a serious failure) and `waiting_on`. That list
names what is still missing, in this order: `remediation`, `days_at_level`, `quiet_after_serious`,
`outcomes`, `lower_bound`. `next` is null at the capability's ceiling, for a high-risk irreversible
capability at Supervised, and for a suspended agent. Reading changes nothing: a promotion happens at a
decision, and replay of the log puts it at that decision's time, so a restarted daemon reports the same
figures.

`/v1/receipts` returns receipts from the live log in order, each with its `hash`, so a page can check
that every `prev` matches the hash before it and follow the log from the last `seq` it saw. With `after`
it returns the receipts after that `seq`, and without it the latest ones. `limit` is 1 to 1,000 and
defaults to 100. The daemon keeps the newest 1,000 receipts in memory. `oldest` is the first of those,
and `gap` is true when receipts after `after` are older than that and have to be read from the log
itself. Both endpoints give `log`, the number of receipts and the hash of the last one, so a page can
say which receipt its figures stop at. In strict privacy mode they show ids as the log holds them,
which means pseudonyms.

`/v1/checkpoint` signs a checkpoint over the log as it stands and appends it to `checkpoints.jsonl`,
the same one `mohar checkpoint` writes. That command opens the log for writing, so it can't run while
the daemon holds it. `mohar dashboard` asks for one before each export download.

`/v1/people` takes `{"agents": [...]}`, up to 1,000 agent ids, and says who is who. `people` lists
everyone the policy names (owners, then members, then those who delegate) with the `name`, `title` and
`team` the people directory gives them, each null when it gives none. `agents` gives each id asked about
with `runs_for`, the person whose delegation it runs under by the first matching delegation, or null.
None of this is written to the log. A strict-privacy log answers `"strict": true` and uses ids the way
its receipts do. The page asks by pseudonym, the daemon maps each one back through `identities.jsonl`
to match delegations, and `runs_for` and every person in `people` are given by pseudonym. The file is
read again on every request. Delete the line of someone the log has written and they are named by
nobody, nothing runs for them, and a team named after them (a manager's team, when a person has no
department) shows no name. A person the log has never written has no line to delete, so they are
named: the daemon works out their pseudonym for the answer and writes it nowhere. It tells the two
apart by the log itself, since an erased person's pseudonym is still in the receipts. Once older
segments are archived it can no longer tell, so then only people still in the file are named. A
line whose pseudonym doesn't belong to its value is ignored, so editing the file can erase a mapping
but never move one. No clear id is in the answer.

`/v1/person` records what a person did as a signed receipt (receipt spec section 5.1) and applies it:
`promote` with `lesson` (the `failure` hash from a lesson) shares that lesson with every agent on its
capability. `withdraw` with `lesson` takes a lesson the person judged wrong away from its agent and the
team for good. `release` lets an agent's quarantined lessons through again. `extend` with `capability` and
`until` (seconds since the epoch) moves a remediation plan's deadline later. An act that would change
nothing, such as releasing an agent with no quarantine or moving a deadline earlier, gets a 409 and writes
nothing. The daemon replays these receipts on start, so they survive a restart. `by` is recorded as
given. The daemon only listens on loopback, and anyone who can reach it can name any person.

Lessons: every verified failure (any verifier but `host`, and only `fail`, never `unknown`) becomes a
lesson for that agent on that capability, signed with the log's key. `/v1/decide` returns the five most
recent for the capability it classified, oldest first, each as `{at, finding, failure, fix}`: when it
was verified (seconds since the epoch), what failed (`the tests verifier failed Edit on docs/a.md`), the
hash of the outcome receipt that failed, and the hash of the next verified pass by that agent on that
capability, or `null` until there is one. After an S3 or S4 failure the agent's lessons up to then are
withheld until a person releases them, apart from the lesson of that failure itself. The book is rebuilt from the outcome receipts on every start, so
there is no separate file to edit or lose. In strict privacy mode the finding names the pseudonymous
target, as the receipt does.

The Claude Code hook hands these lessons to the agent with the call, as the hook's `additionalContext`:
one line per finding, each cut at 300 characters, with "(since fixed)" once a later pass fixed it.
Without lessons the hook adds no context.

When the classified capability is under a remediation plan, the answer also carries `remediation`:
`{verifier, passes_left, deadline, overdue}`, or `null` without one. A plan is overdue once its deadline
has passed. From then on, passes stop counting until a person extends it. The daemon prints one
`remediation overdue: <agent> on <capability>` line per overdue plan when it starts, and the hook adds
the same notice to the reason a person sees.

`/v1/verify` verifies a finished task and records one outcome for every decision in the task that ran and
changes something, from the first verifier that fails:

1. `diff`: in a git repository, the files that changed since the task began (renames under both names,
   the log directory excluded) must all fall under capabilities the agent was given in the task. Any that
   don't are returned as `out_of_scope` and the task fails. Outside a git repository this check is
   skipped.
2. `tests`: the project's test command (below), run once.

One outcome per decision, so a single action never counts twice. `decide`
requests name their task with `task` (the Claude Code hook sends the session id). If the agent changed one
of the project's test files in the task, the result is `fail` whatever the tests say. No command, a
command that can't start, or one that runs past its timeout gives `unknown`, which never counts.

`result` is `allow`, `escalate` or `deny`. `verifier` is `tests`, `diff`, `replay`, `human` or `host`;
`host` is the host's own report that a tool ran and never counts toward trust. Unknown fields, bad hashes
and oversized bodies are refused with a 4xx and recorded nowhere. Past `--max-inflight` requests at once
(default 64) the daemon answers 503 and queues nothing.

The daemon decides which capability an action falls under from its policy (below). A request can't name
one. The trust engine then answers from the agent's verified record on that capability (design, section
4):

- Actions with risk `none` run.
- At Ask first, everything else goes to a person.
- At Supervised, low-risk reversible actions run.
- At Trusted, actions run inside the capability's gates.
- An irreversible high-risk action always goes to a person.
- A suspended agent is denied.

Every answer is a signed receipt.

Trust is rebuilt from the log each time the daemon starts, by replaying every verified outcome. It is
stored nowhere else. An outcome counts only from a real verifier (`tests`, `diff`, `replay`, `human`)
with a `pass` or `fail` result. A `host` report or an `unknown` result never does. A failure's severity
comes from its capability: low-risk reversible failures are minor, medium-risk ones meaningful, and
high-risk or irreversible ones serious. Until remediation plans can name what a pass must exercise
(#87), every verified pass counts toward ending remediation.

### The policy file

The daemon reads `<dir>/policy.json` when it starts and refuses to start if the file is invalid. Without
one it uses a built-in policy rooted at its working directory. A policy names capabilities and an ordered
list of rules. The first rule that matches an action's tool and target wins:

```json
{
  "version": 1,
  "root": "..",
  "capabilities": {
    "fs.edit.docs": { "risk": "low",  "reversible": true,  "ceiling": 2 },
    "db.migrate":   { "risk": "high", "reversible": false, "ceiling": 1 }
  },
  "rules": [
    { "tools": ["Edit", "Write"], "paths": ["docs/**"], "capability": "fs.edit.docs" },
    { "tools": ["Bash"], "commands": ["*migrate*"], "capability": "db.migrate" }
  ]
}
```

- `risk` is `none`, `low`, `medium` or `high`. `ceiling` is the highest level an agent may reach on the
  capability, 0 to 2, and a high-risk irreversible capability can't go above 1.
- A rule gives either `paths` (globs over the target relative to `root`, where `*` and `?` stay within a
  directory and `**` crosses directories) or `commands` (globs over a command, where `*` matches
  anything), never both. `tools` limits it to those host tools.
- A `Bash` command line is split into the commands it runs (at `;`, `&&`, `||`, `|`, `&`, newlines and
  subshell brackets, with quotes and escapes respected) and each one is matched on its own. The riskiest
  decides the line's capability, and a denied capability anywhere in the line stops all of it, so
  `ls && git push origin main` is a push to main. A line Mohar can't read through (command or process
  substitution, a here-document, `eval`, `source`, a shell run with `-c`, an unclosed quote) is
  `unclassified` and refused. When `allowed_hosts` is set, a command that uses a variable next to a
  URL or a network program (`curl $HOST/x`) is refused too, since the host can't be known.
- Output redirection is a write. `ls > notes.md` is classified as a `Write` to `notes.md` as well as an
  `ls`, the riskier of the two deciding, and the target goes through the same gates as an edit, so
  `echo x > .mohar/policy.json` is refused as a protected path. `>`, `>>`, `>|`, `&>`, `2>` and `<>`
  all count. Copying a descriptor (`2>&1`) and writing to `/dev/null`, `/dev/stdout` or `/dev/stderr`
  don't. A target Mohar can't name before the shell runs (a variable, a glob, a `~`) is refused.
- `root` defaults to the directory that holds the log directory. `..` in a target is resolved first, so a
  path can't climb out of the root.
- An action that matches no rule, or names a path outside the root, is `unclassified`: high risk,
  irreversible, ceiling 0.
- Unknown fields, unknown capability names in rules and the reserved name `unclassified` are refused.

### Verification

```json
"verify": {
  "tests": {
    "command": ["cargo", "test", "--locked"],
    "timeout_secs": 600,
    "test_paths": ["tests/**", "**/*_test.*"]
  }
}
```

`command` is run directly from the root, with no shell, so nothing in it is interpreted. The evidence
recorded is the SHA-256 of the exit status and everything the command printed.

### Gates

Gates are checked before any trust score, and no record outweighs them. A gate stop is a `deny` receipt
with `by: gate`, and the answer names the gate and the reason, which the Claude Code hook shows the
person. A gate that can't decide (a write with no path, a URL it can't parse) refuses.

```json
"gates": {
  "deny_capabilities": ["git.push.main"],
  "allowed_hosts": ["api.github.com", "*.example.com"],
  "protected_paths": [".mohar/**", "tests/**"]
}
```

- Writes (`Edit`, `MultiEdit`, `Write`, `NotebookEdit`) outside the project root are always refused.
- `deny_capabilities`: capabilities no agent may use at any level. Each must be defined.
- `allowed_hosts`: when set, a `WebFetch` URL or any URL in a command line must go to a listed host;
  `*.example.com` matches subdomains only. When absent, this gate is off.
- `protected_paths`: globs (relative to the root) no agent may write to.

The built-in policy denies `git.push.main` and protects `.mohar/**`, so an agent can't rewrite its own
policy or log.

Capabilities that touch the same paths, hosts or database can be grouped into scopes. When a failure on
a high-risk or irreversible capability drops it to Ask first, every other capability in its scopes drops
with it, for that agent only. Each name must be defined under `capabilities`.

```json
"scopes": {
  "prod-db": ["db.migrate.prod", "db.seed.prod"]
}
```

`gates.two_person` lists capabilities whose escalations need two different people to approve. Such an
escalation also goes to the owners, so there are two people to ask. It stays open after the first
approval, the same person approving again gets a 409, a refusal by anyone asked ends it, and the action
runs only once both have approved. Separately, an agent's sponsor (the person a delegation names as
having handed it authority) can't `release` it after a serious failure: `/v1/person` answers 403 and a
different person has to.

A `people` section routes escalations. The person who delegated to the agent decides if they hold the
capability. If they don't, it goes to the first person up their reporting tree who does, and failing that to any owner. `holds` and
`agent` are globs (`*` matches anything). Owners are required, every name in `reports_to` and `from` must
be listed under `members`, and a reporting line that loops is refused. Without the section, the host's own
prompt decides.

```json
"people": {
  "owners": ["user:owner-1"],
  "members": {
    "user:dev-1": {"holds": ["fs.edit.docs"], "reports_to": "user:lead-1"},
    "user:lead-1": {"holds": ["fs.edit.*"]}
  },
  "delegations": [{"agent": "agent:claude-code/*", "from": "user:dev-1"}]
}
```

The reporting lines can come from the identity provider instead of being typed out. `people.directory`
names a SCIM 2.0 user export (a ListResponse, as `GET /Users` returns it from Okta, Entra ID or any other
SCIM server), relative to the project root. Members are matched by `userName`. Each one reports to the
nearest person up their chain of enterprise `manager` links who is also listed under `members`. People in
between who aren't listed are passed over. A member the export doesn't contain keeps the `reports_to`
written in the policy. Attribute names are matched without case, as SCIM does.

The team dashboard also reads `displayName` (or `name.formatted`), `title` and the enterprise
`department` of each person the policy names. A department is that person's team. Without one, the
team is their direct manager's, named after the manager ("Asha Rao's team"). These stay in the daemon's
memory and are never written to the log.

```json
"people": {
  "owners": ["user:owner-1"],
  "directory": ".mohar/users.json",
  "members": {"user:dev-1": {"holds": ["fs.edit.docs"]}, "user:lead-1": {"holds": ["fs.edit.*"]}}
}
```

The daemon reads the export once, when it starts, so restart it after exporting again. Loading fails if the
file can't be read, if a manager id isn't in it, if two users share an id or a `userName`, if a manager
chain loops, if a listed member is inactive (`"active": false`), or if a member's `reports_to` in the
policy names someone other than the export does.

#### Predicted answers

A member can let the daemon answer some escalations for them, from their own past answers. `predict`
names the capabilities, each with the paths the target must match and how many answers a day may be
predicted:

```json
"user:dev-1": {
  "holds": ["fs.edit.docs"],
  "predict": {"fs.edit.docs": {"paths": ["docs/guide/**"], "per_day": 20}}
}
```

The daemon keeps each person's approvals and refusals of escalations and trains a calibrated logistic
regression on them (`mohar_core::predict`). When an escalation goes to that one person, on a capability
they switched on, inside their paths and daily count, and the model puts the chance of yes at 0.98 or
more, the daemon answers yes for them. The receipt says `"by": "predicted"` and names them in
`decision.to`, and `/v1/decide` returns `predicted` (`by` and `p_yes`) instead of `approver`. It never
answers no: anything else goes to the person as before. A model needs 30 answers and, for someone who
always says yes, about 50 before it is sure enough.

One prediction in twenty still goes to the person as an ordinary escalation, and isn't marked as a check.
Their answer to it counts toward `/v1/predictions`: `checks` is how many they answered, `agreed` how many
of those were yes, as the model would have said. `predicted_today` is today's count against `per_day`
(UTC days). All of it is rebuilt from the log on start.

Loading the policy fails if `predict` names a capability that is above low risk, can't be undone, needs
two people (`gates.two_person`), or isn't one the person holds, or has no paths or a `per_day` of 0. An
escalation that goes to several people, such as every owner, is never predicted. Nothing is predicted in
strict privacy mode, where the log holds no paths or names to rebuild the checks from.

#### Escalation budgets

A member can limit how many new requests reach them in an hour. List an owner under `members` to give
them one too:

```json
"user:dev-1": {"holds": ["fs.edit.docs"], "escalations_per_hour": 20}
```

`people.escalation_timeout_secs` gives each level a time to answer. Asking again after it moves the
question one level up: the next person in the reporting tree who holds the capability, then the owners.
`approver.to` says who has it now. Past the last level `/v1/decide` returns `deny` with `timed_out` (the
last people asked), the receipt says `"by": "timeout"`, and answers to the earlier escalations get a 404.
Asking again after that starts from the first level. Left out, a question stays with its first level.

Each distinct action by each agent counts once in a sliding hour, from when it was first asked, so an
agent asking again about the same thing costs nothing. When several people could answer, the request goes
only to those with room. When fewer have room than the capability needs (one, or two under
`gates.two_person`), the request is held: `/v1/decide` returns `deny` with `held` (`to`, the people who
are full, and `retry_after`, in seconds), and the receipt says `"by": "budget"` and names them in
`decision.to`. Nobody is asked and there is nothing to answer. A hold isn't a mark against the agent: it
is not a near miss and changes no trust. The Claude Code hook tells the agent who is full and when to ask
again.

A model's yes asks nobody, so it uses no budget and isn't held, and neither is using an approval already
given. One in twenty still goes to the person as a check, and that does count.

A reviewer the rubber-stamping guard has flagged gets half the budget they set, rounded up, until a
passed re-check clears the flag.

`/v1/load` reports everyone with a budget, with these fields:

- `set`: the budget in the policy
- `per_hour`: the one in force
- `flagged`: whether they are flagged for rubber-stamping
- `asked`: questions this hour
- `held`: holds this hour
- `agents`: how many of those holds came from each agent
- `flooding`: the agents asking this person far more than usual

An agent is flooding when it has
asked at least 5 distinct things this hour and at least three times its average hourly count to the same
person over the 23 hours before, so it shows up before the budget runs out. All of it is rebuilt from the log on start, and it works in strict privacy mode, where
`agents` holds pseudonyms. Loading the policy fails if the budget is 0.

The built-in policy (`mohar_core::policy::BUILTIN`) is a fuller example: reads, docs, tests, code and
config edits, read-only shell commands, pushes to a branch and to the default branch.

After a crash, decisions without an outcome are rebuilt from the log on the next start and can still be
given one by `receipt_seq`. `call_id`s live only for the life of the process.

## `mohar dashboard [--addr <host:port>] [--daemon <url>]`

Serves the team dashboard for the log in `--dir`, on `127.0.0.1:7879` unless `--addr` says otherwise,
and reads it through the daemon at `--daemon` (default `http://127.0.0.1:7878`). The page, its
stylesheets and script are built into the binary and run under the same Content-Security-Policy as the
site. The page loads nothing from another host.

The page asks `GET /api/log`. The dashboard then asks the daemon for its newest 1,000 receipts, for
`/v1/trust` and for `/v1/people` about the agents in those receipts, checks each receipt's signature against the log's `public.key` and each link of the chain
between them, and answers with the receipts in canonical form, so the page can check the chain again
by hashing each line. The answer names the log directory, the daemon, the public key, the number of
receipts in the log and the newest hash. If the daemon doesn't answer, answers with an error, or sends a
receipt that doesn't verify, `/api/log` answers 502 with a sentence saying so, and the page shows that
sentence and no figures.

Only loopback addresses are accepted. Requests must use GET and carry a `Host` header naming the
dashboard's own address (`127.0.0.1:<port>` or `localhost:<port>`). Any other host is refused with 403,
so a page on another site can't read the log by pointing a name of its own at 127.0.0.1.

The project lead's view has a button that downloads the folder `mohar export` writes, for the days the
page shows, as one tar file. The page asks `GET /api/export?from=<YYYY-MM-DD>&to=<YYYY-MM-DD>` with the
header `X-Mohar-Export: 1`. The dashboard has the daemon sign a checkpoint with `/v1/checkpoint`, then
builds the folder with the same code as `mohar export`, up to that checkpoint, so receipts written
meanwhile stay out. It checks the folder with the same verification as `mohar verify` before it answers.
The answer is `application/x-tar` with every file under `mohar-evidence-<from>-to-<to>/`. Unpack it and
run the `mohar verify` command its README names. Without the header the answer is 403, since a page
on another site can make a browser send a plain GET here. Bad days are 400, a daemon that doesn't
answer is 502, and a log that doesn't verify or a range with no receipts is 409. Each comes with a
sentence the page shows in place of a download.

Names, titles and teams come from `people.directory`. The manager's view groups agents by the team of
the person each one runs for, with a row per team and a total row. An agent no delegation names a
person for, or whose person the directory gives no team, is shown as unassigned. Without a directory the
views show ids as the log holds them. On a strict-privacy log they still show names and teams, for
people whose mapping is in `identities.jsonl` and for people the log hasn't written yet. Anyone erased
from it is shown by pseudonym, the agents that run for them are unassigned, and a team named after
them loses its name, so its people count as unassigned too.

## `mohar approve <seq> --by <id> [--yes] [--daemon <url>]` and `mohar refuse ... [--wrong]`

Answer an escalation as one of the people it was routed to. The command reads it from the daemon
(`/v1/escalation`, which changes nothing) and prints the agent, the exact action, its SHA-256, who was
asked and the agent's record on that capability: its level and its verified passes and failures. It then
asks for confirmation, or answers straight away with `--yes`, and sends the hash of what it printed, so a
different action can't be answered by mistake. Exits 0 when the answer is recorded, 1 when the person
says no or the daemon refuses it (wrong person, already answered), and 2 when the daemon can't be reached.
`mohar refuse --wrong` says the action itself was a mistake, so the refusal counts against the agent.
Leave it off when the problem is timing or who was asked.

```
$ mohar approve 41 --by user:lead-1
escalation 41
  agent    agent:claude-code/docs-writer
  action   Edit src/a.rs (fs.edit.code)
  args     sha256:c41b...
  hash     sha256:7e02...
  asked    user:lead-1
  record   level 0, 3 verified passes, 1 failure
approve this exact action as user:lead-1? [y/N]
```

## `mohar hook claude-code [--daemon <url>]`

The command Claude Code runs for `PreToolUse` and `PostToolUse`. It reads the hook payload on stdin, asks
the daemon, and prints Claude Code's `permissionDecision`: `allow`, `ask` (for `escalate`) or `deny`. It
denies when the daemon can't be reached, answers with an error, or the payload can't be read, and it only
ever talks to a loopback address. `PostToolUse` is recorded as a `host` outcome matched by `tool_use_id`.
Subagents are identified as `agent:claude-code/<agent_type>`, the main agent as `agent:claude-code/main`.
On `Stop` and `SubagentStop` it asks the daemon to verify the session's task, and reports the result on
stderr.

## `mohar mcp-proxy --server <name> [--agent <id>] [--daemon <url>] -- <command> [args...]`

Puts the daemon in front of a stdio MCP server. Configure the MCP client to start this command where it
used to start the server. The proxy starts the server as its child and carries messages both ways.

```json
{"mcpServers": {"files": {"command": "mohar",
  "args": ["mcp-proxy", "--server", "files", "--", "npx", "-y", "some-files-server"]}}}
```

Every `tools/call` goes to `/v1/decide` first. The tool reaches the daemon as `mcp__<name>__<tool>`, the
name Claude Code gives MCP tools, so one policy file covers both. The target is the argument named
`file_path`, `path`, `url`, `query` or `command`, if there is one. Only `allow` forwards the call.
Anything else, including a daemon that is down or answers with an error, gets an answer from the proxy
instead: a tool result with `isError: true` whose text says why, so the model can read it. An escalation
is refused too, because the proxy has no way to ask a person. When the daemon named an approver, the
text says who.

The proxy forwards what it decided on: each message is parsed and written out again, so a line with a
key given twice can't read as one method to the proxy and another to the server. A line it can't parse
(`-32700`), a JSON-RPC batch (`-32600`), a message over 8 MiB, and a tool call with a repeated id still
running are answered with a JSON-RPC error and never forwarded. A tool call with no id is dropped, since
it can't be answered. Everything else passes unchanged: `initialize`, `tools/list`, notifications, the
server's own requests and the client's answers to them. When the server answers a forwarded call, the
proxy passes the answer on and then records a `host` outcome for it (evidence: the SHA-256 of the
`result` or `error`).

Agents are recorded as `agent:mcp` unless `--agent` says otherwise. Give the same id as the host's hook
(`agent:claude-code/main`) to share one record. When the client closes the proxy's input, the server's
input is closed, and the proxy exits with the server's status once its output ends.

Not done yet: asking a person through MCP elicitation, and passing lessons to the model. On Windows, give
a server that is a `.cmd` script by its full name (`npx.cmd`).

## `mohar mcp-proxy --server <name> --listen <addr> --url <server> [--agent <id>] [--daemon <url>]`

The same gate for an MCP server that speaks Streamable HTTP. Start the proxy, then give the MCP client the
address it prints in place of the server's.

```console
$ mohar mcp-proxy --server files --listen 127.0.0.1:7900 --url http://127.0.0.1:3000/mcp
listening on http://127.0.0.1:7900/mcp
```

Tool calls are decided, refused and recorded as they are for a stdio server. A refused call is answered
with HTTP 200 and a tool result with `isError: true`, so the model sees the reason. A body that isn't one
readable JSON-RPC message is answered with HTTP 400 and a JSON-RPC error. Every POST is written again by
the proxy from the message it decided on, with its own `Content-Length` and `Content-Type`.

The client's other headers pass through, including `Authorization`, `Mcp-Session-Id` and
`MCP-Protocol-Version`, so sessions and versions stay between the client and the server. If `Mcp-Method`
names another method than the body, or `Mcp-Name` another tool, the request is refused with `-32020`
(`HeaderMismatch`). GET and DELETE, which protocol versions before 2026-07-28 use for event streams and
for ending a session, pass without a body. Answers are passed on as they arrive, event streams included,
and a client that disconnects ends the request at the server too.

Both ends stay on this machine. `--listen` takes a loopback address only, and `--url` must be `http://`
and resolve to one, because without TLS the arguments and tokens would cross the network in the clear
(HTTPS servers are #282). Requests whose `Host` isn't this machine, or whose `Origin` is a web page from
elsewhere, get a 403. The proxy serves the one path in `--url`, up to 64 connections at once, requests up
to 8 MiB, and refuses chunked or compressed request bodies. `--exit-on-stdin-eof` stops it when the
process that started it closes the pipe.

`Mcp-Param-*` headers, which repeat tool arguments, pass through unchecked: the spec makes the server
compare them with the body. A server that skips that check could act on an argument the daemon never saw.
If the connection to the server breaks mid-answer and the client picks the stream up again with
`Last-Event-ID`, the answer arrives on another request and no `host` outcome is recorded for the call.
