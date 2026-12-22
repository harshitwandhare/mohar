# Mohar receipts, format version 1

Spec version 1.12.2

This document describes the receipts and checkpoints Mohar writes, apart from the Rust code, so a
verifier can be written in any language. It covers receipt format `v: 1`. The reference implementation is
`crates/mohar-core` in this repository. [`spec/vectors/check.py`](vectors/check.py) is a second,
independent one in Python. Where this document and either implementation disagree, that is a bug in one
of the three, and the [test vectors](vectors/README.md) decide which.

The key words MUST, MUST NOT, SHOULD and MAY are used as described in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
when they appear in capitals.

## 1. Encodings

| What | Written as |
|---|---|
| Hash | `sha256:` followed by the 64 lowercase hex digits of a SHA-256 digest |
| Public key | `ed25519:` followed by the 64 lowercase hex digits of a 32-byte Ed25519 public key |
| Signature | `ed25519:` followed by the 128 lowercase hex digits of a 64-byte Ed25519 signature |
| Timestamp | RFC 3339 in UTC, such as `2026-10-14T14:22:07.311Z` |

Hex MUST be lowercase. A verifier MUST treat any other spelling of the same bytes (uppercase digits, a
missing prefix, extra whitespace inside the value) as a failure, so that each receipt has exactly one
encoding and one hash.

## 2. Receipt

A receipt is a JSON object with these keys, and no others:

| Key | Type | Meaning |
|---|---|---|
| `v` | integer | Format version. MUST be `1`. |
| `seq` | integer | Position in the log, starting at 0. |
| `prev` | hash | Hash of the previous receipt (section 4). |
| `ts` | timestamp | When the decision was made. |
| `agent.id` | string | Stable identifier of the agent that asked. |
| `agent.key` | public key | The key of the daemon that signed the receipt. |
| `action.capability` | string | Capability the action falls under, such as `fs.edit.tests`. |
| `action.tool` | string | The host's tool, such as `Edit` or `Bash`. |
| `action.target` | string | What the action touches: a path, a branch, a host. |
| `action.args_sha256` | string | SHA-256 of the exact arguments; an approval is bound to them. |
| `decision.result` | string | `allow`, `escalate` or `deny`. |
| `decision.level` | integer | The agent's trust level on this capability at the time: 0 ask first, 1 supervised, 2 trusted. |
| `decision.by` | string | What decided: `gate`, `score`, `human`, `predicted`, `budget` or `timeout` (added in 1.9.0). |
| `decision.review` | `true` | Present only when the allowed action was sampled for a person to review. |
| `decision.to` | array of strings | Present only on an escalation that was routed to named people (added in 1.4.0): any one of them may answer. On a `predicted` decision (added in 1.6.0), the one person whose answer was predicted. On a `budget` decision (added in 1.7.0), the people who had no room. In strict privacy mode, pseudonyms like `agent.id`. |
| `sig` | signature | Signature over the receipt without `sig` (section 3). |
| `verification` | object | Present only on a receipt that records an outcome (section 5). |
| `verification.reviewer` | string | On a `human` outcome (added in 1.5.0): who reviewed it. On a `recheck` (added in 1.8.0): who re-checked it. In strict privacy mode, a pseudonym like `agent.id`. |
| `verification.review_secs` | integer | On a `human` outcome (added in 1.5.0) or a `recheck` (added in 1.8.0): how many seconds the person spent on it. |
| `person` | object | Present only on a receipt that records what a person did (section 5.1, added in 1.2.0). |

Rules for every receipt:

- An object MUST NOT hold a key this section doesn't list, at any depth. A verifier MUST fail a receipt
  that does. The canonical bytes are built from the receipt as written, so an implementation that dropped
  unknown keys while parsing would verify a receipt carrying a field nobody signed.
- The optional keys are written only when they say something. `decision.review` MUST be absent or
  `true`. `false` MUST fail. `decision.to`, when present, MUST be a non-empty array of strings. `[]` MUST fail. `verification.reviewer` and
  `verification.review_secs` MUST be absent or set. `null` MUST fail. A `human` outcome without both
  still verifies, but the reference daemon doesn't let it change trust. `verification` and `person` MUST each be absent or an object. `null` MUST
  fail. Inside `person`, `lesson` and `until` MUST be absent or set. `null` MUST fail. `person.wrong` MUST
  be absent or `true`. `false` MUST fail.
- A key MUST NOT appear twice in one object. A verifier MUST fail a line that repeats one.
- `seq`, `decision.level`, `verification.of`, `verification.review_secs` and `person.until` are
  integers from 0 to 2^53 - 1 (9007199254740991). Writers MUST keep them in that range, and a verifier
  MUST fail a receipt where one is outside it. RFC 8785 writes numbers as 64-bit floats, so past 2^53 - 1
  two integers can share one spelling, and libraries disagree on which of them still have a canonical
  form: some refuse them all, some still write the ones that survive a round trip through a float, such
  as 2^53. The rule doesn't depend on which library a verifier uses.
- `ts` is recorded, not checked. Nothing in this format proves when a receipt was written. The checkpoints
  published outside the machine (section 6) bound it in time.

## 3. Canonical form, hash and signature

The canonical bytes of a receipt are its JSON Canonicalization Scheme form, as defined in
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): keys sorted, no whitespace, strings escaped as the RFC
says.

- The **signed bytes** are the canonical bytes of the receipt with the `sig` key removed. `sig` MUST be an
  Ed25519 signature ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) over them.
- The **hash** of a receipt is SHA-256 over its canonical bytes with `sig` included.
- A receipt or checkpoint holding an integer past 2^53 - 1 (section 2) has no canonical bytes here, so it
  has no hash and its signature can't verify, whatever bytes it was signed over.

## 4. Chain

A log is a sequence of receipts, oldest first.

- The receipt at position `i` MUST have `seq` equal to `i`.
- The first receipt's `prev` MUST be `sha256:` followed by 64 zeros.
- Every later receipt's `prev` MUST equal the hash of the receipt before it.

Editing, removing or reordering any receipt therefore breaks the chain at a known position, unless whoever
did it holds the signing key and signs everything after it again. Removing receipts from the end leaves a
shorter chain that still verifies. Only a checkpoint kept somewhere else shows it (section 6).

## 5. Outcomes

A receipt that records the checked outcome of an earlier decision carries `verification`:

| Key | Type | Meaning |
|---|---|---|
| `evidence_sha256` | string | SHA-256 of what the verifier looked at: a test log, a diff, a review. |
| `kind` | string | `tests`, `diff`, `replay`, `human`, `host` for the host's own report that a tool ran, or `recheck` (added in 1.8.0) for a second person's look at a `human` accept. |
| `of` | integer | `seq` of the decision this is the outcome of. |
| `result` | string | `pass`, `fail` or `unknown`. |

An outcome receipt MUST name, in `of`, an earlier receipt that is itself a decision (has no
`verification`), and MUST repeat that decision's `agent`, `action` and `decision` exactly. These rules are
part of Level 3 (section 8). The reference verifier writes outcomes this way but doesn't yet refuse a log
that breaks them. `check.py` checks them on `v1.json`.

A `recheck` is the exception: its `of` names an earlier `human` outcome receipt with `result` `pass`, and
it repeats that receipt's `agent`, `action` and `decision`. It carries `reviewer` and `review_secs`, its
`reviewer` MUST differ from the checked outcome's, and its `result` is `pass` or `fail`. It says whether the
first reviewer was still reading. It is not an outcome of the agent's action, and the reference daemon
never counts it toward the agent's trust. A passed re-check clears that reviewer's rubber-stamping flag.

### 5.1 Person acts

Added in spec 1.2.0. `approve` added in 1.3.0, `refuse` in 1.4.0, `wrong` in 1.10.0 and `withdraw` in 1.11.0. A person can
change the trust state in six ways, and each one is a receipt of its own that carries `person`:

| Key | Type | Meaning |
|---|---|---|
| `act` | string | `promote` a lesson to the team, `withdraw` a lesson from its agent and the team, `release` an agent's quarantined lessons, `extend` a remediation plan's deadline, or `approve` or `refuse` one escalated action. |
| `by` | string | Stable identifier of the person. In strict privacy mode, a pseudonym like `agent.id`. |
| `lesson` | hash | For `promote` and `withdraw`: the hash of the failed outcome receipt the lesson was learned from. |
| `until` | integer | For `extend`: the new deadline. For `approve`: when the approval lapses unused. Seconds since the Unix epoch. |
| `wrong` | `true` | For `refuse` only: the person said the action itself was a mistake. Absent otherwise. |

The rest of the receipt says what the act applies to. `agent.id` is the agent concerned. `action.capability`
is the capability (empty for `release`, which covers all of the agent's lessons), `action.tool` is
`mohar`, `action.target` is empty, and `action.args_sha256` is the SHA-256 of the canonical `person`
object without `by`. `decision` is `{"result": "allow", "level": 0, "by": "human"}`.

A person receipt MUST NOT carry `verification`. `lesson` MUST be present exactly when `act` is `promote` or `withdraw`,
`until` exactly when it is `extend`, and `action.capability` MUST be empty exactly when it is `release`.
A person receipt is never a decision waiting for an outcome. These rules are part of Level 3, like
section 5's. The reference daemon writes person receipts this way and, when it replays a log, lets one
that breaks them change nothing.

A `withdraw` says the person judged that lesson wrong. Its `agent.id` is the lesson's agent and its
`action.capability` the lesson's capability. From then on no agent is given the lesson, neither its own
agent nor the team, no release brings it back, and a later `promote` of it changes nothing. Withdrawing it
again changes nothing either.

`approve` and `refuse` receipts are different in one way: `agent` and `action` are the escalated action itself,
copied exactly, so the receipt signs the very action that was answered. `action.tool` is the host's tool,
never `mohar`, `action.capability` is not empty and `lesson` is absent. `until` is present on `approve` and
absent on `refuse`, and `wrong` is absent on every act but `refuse`. `by` SHOULD be one of the escalation's
`decision.to`. Either answer closes every escalated decision of that action by that agent. A `refuse` with
`wrong` that closed an escalation is evidence against the agent: the reference daemon counts it as a
minor failure on `action.capability`. A `refuse` without it says only that the action didn't run. The approval is
bound to the SHA-256 of the action's canonical form (RFC 8785, the four `action` keys only), which is what
the person was shown. An approval lets the next
decision for exactly that action, before `until`, be `{"result": "allow", "by": "human"}`. That decision
uses the approval up. A later one needs another.

A decision with `by` `predicted` (section 2) is a yes that a model of one person's past answers gave
for them, without asking. Its `decision.to` names that person and nobody else, and its `result` is
`allow`. The reference daemon writes one only on a low-risk, reversible capability the person switched
prediction on for, inside the paths and daily count they set. How sure the model was is not recorded.

A decision with `by` `budget` is a request held because the people it would have gone to had used up the
hourly budget they set. Its `result` is `deny` and its `decision.to` names those people. Nobody was asked,
so nobody answers it, and it says nothing about the agent: a verifier MUST NOT read it as a gate stop. The
reference daemon counts the distinct actions each person was asked in the last hour from the `escalate`
receipts that name them, so a log rebuilds the counts without any other state. The budgets themselves are
in the policy, not the log.

A decision with `by` `timeout` (added in 1.9.0) is a question that everyone on the chain had their time to
answer and nobody did. Its `result` is `deny` and it has no `decision.to`. The earlier `escalate` receipts
for the same action by the same agent name who was asked, each with the level it had reached. It closes
every one of them, so an `approve` for that action after it SHOULD be refused. Like a `budget` decision it
says nothing about the agent: a verifier MUST NOT read it as a gate stop. The timeout is in the policy, not
the log.

Who the person is rests on whoever runs the daemon: `by` is recorded, not authenticated. Binding it to a
key the person holds is future work.

## 6. Checkpoint

A checkpoint is a signed statement that the log held `count` receipts and that the last of them hashed to
`head`. It is a JSON object with these keys, and no others:

| Key | Type | Meaning |
|---|---|---|
| `v` | integer | MUST be `1`. |
| `count` | integer | How many receipts the log held, from 0 to 2^53 - 1. |
| `head` | hash | Hash of the receipt at position `count - 1`. |
| `ts` | timestamp | When it was signed. |
| `sig` | signature | Ed25519 over the canonical bytes of the checkpoint without `sig`. |

A checkpoint with `count` 0 vouches for nothing. For any other checkpoint, a verifier MUST fail the log if
it holds fewer than `count` receipts, or if the hash of the receipt at `count - 1` isn't `head`. A
checkpoint in the log's own directory can be deleted
together with the receipts it covers, so it is the published ones, kept where the log's owner can't
rewrite them, that catch a deleted tail.

## 7. Files

A log directory holds:

- `receipts.jsonl`: one receipt per line, oldest first.
- `checkpoints.jsonl`: the checkpoints the daemon signed, one per line.
- `public.key`: the log's public key, one line.

Lines end in LF. A verifier SHOULD skip blank lines and MUST fail any other line it can't read as one
receipt or checkpoint. Published checkpoints use the same one-object-per-line form wherever they are kept
(a file on another machine, a git repository).

### 7.1 Segments

A log that rotates also holds a `segments/` directory (added in spec 1.1.0). Each file in it is a closed
segment: receipts in the same one-per-line form, named by the `seq` of its first receipt as 20 decimal
digits followed by `.jsonl`, such as `00000000000000004012.jsonl`. `receipts.jsonl` holds the receipts after
the last segment. The chain runs on across files unchanged: the first receipt of a segment links to the
last receipt of the one before.

For a log with a `segments/` directory, a verifier reads `checkpoints.jsonl` as well, and:

- MUST fail a file in `segments/` with any other name;
- reads the segments in order of their names, then `receipts.jsonl`, which may be missing;
- MUST fail when a segment's name isn't the number of receipts read before it, counting from where the
  log starts;
- MUST fail a closed segment unless some checkpoint has `count` equal to the number of receipts in the
  log at its end;
- starts the log at the first segment's number. With no segments left, it starts at the `seq` of the
  first receipt in `receipts.jsonl`, or, with no receipts, at the largest `count` in `checkpoints.jsonl`.
  Starting anywhere but 0 needs a checkpoint with exactly that `count`: its `head` is what the first
  receipt's `prev` must equal, and the verifier MUST fail if checkpoints with that `count` disagree on
  `head` or none exists;
- skips, apart from their signatures, checkpoints for a count at or before the start, since the receipts
  they vouched for were archived.

The checkpoints used are the log's own for Level 1, and the log's own together with the published ones
for Level 2. A log without `segments/` is read exactly as before 1.1.0, so archiving is only possible once
a log has rotated: cutting the start off a log that never rotated still fails.

## 8. Conformance levels

A verifier reports the highest level a log reaches. A tool that writes or checks logs may claim a level
when it passes every vector for that level and every level below it.

**Level 1: a signed hash chain.** Every receipt meets sections 1 to 4 and its signature verifies against
the public key in the log directory. This shows the log hasn't been changed by anyone without the key. It
doesn't show whose key that is, and it doesn't show that nothing was removed from the end.

**Level 2: a pinned key and published checkpoints.** Level 1, and also:

- the verifier was given the public key some way other than the log directory (pinned in a repository,
  sent by the log's owner, taken from a release), and every receipt verifies against that pinned key;
- at least one checkpoint published outside the machine is supplied, every one of them verifies against
  the pinned key, and the log still holds what each vouched for (section 6).

A log rewritten with a new key, or cut short, stays at Level 1. `mohar verify --public-key <file>
--checkpoints <source>` runs the Level 2 checks.

**Level 3: outcomes bound to the work.** Level 2, and also every outcome receipt meets section 5, every
person receipt meets section 5.1, and
receipts are bound to the commit diff they cover, so a receipt can't be moved onto different code. Format
version 1 has no field for that binding yet. Level 3 will be completed in a minor version of this spec, and
until then no log can claim it.

## 9. Versioning

The spec has its own version number, `MAJOR.MINOR.PATCH`, separate from the `mohar` crates. A release of
one doesn't force a release of the other.

- A major version changes the receipt's `v`. Anything that changes the bytes of an existing receipt, or turns a
  log that verified into one that doesn't, is a major change.
- A minor version adds something optional: a new key that is absent unless used, or a new level. Logs that were
  valid stay valid. Because unknown keys fail (section 2), a verifier written for an older minor version
  fails a receipt that uses a newer key. That is deliberate, since it can't check what it doesn't know.
- A patch version clarifies wording or adds test vectors, and changes no rule.

Every version is listed in [the changelog](../CHANGELOG.md) under the crate release that first ships it.

## 10. Test vectors

- [`vectors/v1.json`](vectors/v1.json): a fixed test-only key, four receipts with their canonical bytes,
  hashes and signatures, and a checkpoint. Checks byte-level agreement.
- [`vectors/conformance-v1.json`](vectors/conformance-v1.json): logs that reach Level 2, logs that stop at
  Level 1 (no pinned key, nothing published, a deleted tail, a rewrite with another key, a forged
  checkpoint) and logs that reach no level (a bad signature, a broken link, a removed receipt, uppercase
  hex, an unknown version, unsigned keys), each with the level a verifier must report. Since 1.1.0 it
  also has rotated logs (section 7.1): across segments, with every segment archived, and ones that must
  fail (no checkpoint closing a segment or at the archive point, a missing segment, a segment named at
  the wrong start, conflicting checkpoints, a misnamed file). Since 1.2.0 it has a log with a person
  receipt (section 5.1) and three that add a null or unknown key to one after it was signed. Since 1.10.0
  it has a refusal that says `wrong`, and refusals with `wrong` changed, removed or added as `false`
  after signing. Since 1.11.0 it has a person receipt that withdraws a lesson. Since 1.12.0 it has a receipt holding
  2^53, signed over its plain JSON, which must reach no level.

The Rust tests regenerate both files from fixed seeds and check every case with the Rust verifier;
`check.py` checks the same files in CI and must agree.

```bash
python spec/vectors/check.py spec/vectors/conformance-v1.json
python spec/vectors/check.py --log .mohar --pinned-key owner.key --checkpoints published.jsonl
```

## 11. Security notes

- Whoever holds the signing key can rewrite anything after the last checkpoint published outside their
  reach. Publish checkpoints often, to a place they can't change.
- A verifier that reads the key from the log directory checks only that the log agrees with itself. Pin
  the key.
- The format records decisions and outcomes. It doesn't make them correct.

## 12. Mapping to other formats

Two individual Internet-Drafts describe signed, chained records of what an agent did. Neither is an IETF
standard. [`spec/vectors/export.py`](vectors/export.py) converts the `person-receipt` conformance log into
both, signs the result again with the test seed (neither format signs the bytes Mohar signs), and checks
it against each draft's own rules. CI rebuilds the files in [`spec/vectors/export/`](vectors/export/) and
fails if they change, if any breaks its draft's rules, or if a checker accepts one of a list of broken
records, each refused for the reason it was built to show. The export is one way: nothing reads these
formats back into Mohar.

Both drafts were read again on 2026-12-19, at the revisions named below. Before that the export followed
sharif-09 and sahu-00 (read 2026-11-01). Rereading turned up two sharif-09 rules it had missed: a session
starts with a genesis record, and a `tool_response` names the call it answers.

### 12.1 draft-sharif-agent-audit-trail-12 (11 December 2026)

| Mohar | sharif-12 | Notes |
|---|---|---|
| `seq` | `sequence_number` | Plus one, since the genesis record is 0. |
| `prev` | `prev_hash` | Recomputed: SHA-256 of the previous record's JCS form, plain hex, `null` for the first. |
| `ts` | `timestamp` | Copied. |
| `agent.id` | `agent_id` | Prefixed `urn:mohar:agent:` to make it a URI. |
| `agent.key` | `principal.principal_id`, `signer_kid` | The daemon that signed, as a `service` principal. |
| `action.tool` | `action_detail.tool_name` | |
| `action.args_sha256` | `action_detail.parameters_hash` | |
| `action.capability`, `action.target` | none | Lost. `policy_ref` carries the capability on person records only. |
| `decision.result` | `outcome` | allow to `success`, escalate to `escalated`, deny to `denied`. |
| `decision.by` = `human` | `human_override` | The operator is not in a v1 decision receipt, so `operator_id` is `unknown`. |
| `decision.level`, `decision.by`, `decision.review` | none | Lost. `trust_level` means identity assurance there, not earned trust. |
| `verification` | `action_type` `tool_response`, `action_detail.response_hash`, `outcome` | pass to `success`, fail to `failure`. |
| `verification.of` | `action_detail.parent_call_id` | The `record_id` of the decision it checks. |
| `verification.kind` | none | Lost. |
| `person` | `action_type` `decision`, `decision_type` `mohar.<act>`, `human_override.operator_id` | `until` and `lesson` are lost. |
| `sig` | `signature`, `sig_alg` `Ed25519` | A new signature over SHA-256 of the JCS form, base64url. |

Fields sharif-12 requires that Mohar doesn't record, and what the export writes: `record_id` and
`session_id` (UUIDs derived from a hash, version bits set), `agent_version` (`0.0.0`), `trust_level`
(`L0`: the agent itself holds no key), `principal.authority_ref` (`null`), `record_phase` (`pre_execution`
for decisions, `post_execution` for outcomes, `concurrent` for person acts). Each log is one session,
opened by a `lifecycle` record with `event` `session_start` and the first receipt's time. It leaves out
the optional `recording_mode`: the daemon is a separate process from the agent, but nothing in Mohar makes
it run as a separate operating system user, which is what section 5.2 of the draft asks of an independent
recorder.

Two rules added since -09 bear on the export. From `L2` up, `authority_ref` must name an authorization
that can be checked without the agent. The export writes `L0`, and the check refuses an `L2` record with
a null `authority_ref`. Section 6.1 now limits numbers to integers within 2^53 - 1 either way, the same
limit as section 2 of this spec, and asks for a conformant RFC 8785 serializer. The export refuses any
other number, and any key outside the Basic Multilingual Plane, before it serializes. Within those
limits Python's sorted compact JSON gives the same bytes as RFC 8785.

Mohar checkpoints and sharif-11's completeness statements both sign a record count. A completeness
statement also names a scope (agents, sessions, a time range), an `as_of` instant, and a Merkle root over
the records in scope, and it sits inside the chain as a record. A checkpoint covers the whole log up to
`count`, names only the head hash, and lives outside the log. The nearest statement to a checkpoint
would have the whole log as its scope. The export writes neither.

### 12.2 draft-sahu-agent-action-receipts-01 (29 November 2026)

| Mohar | sahu-01 | Notes |
|---|---|---|
| `seq` | `step_id`, `seq` | `step_id` as a decimal string, `seq` as the position in the exported log, from 0. |
| `action.tool` | `action_id` | |
| `action`, `decision`, `verification`, `person` | `params` | Kept whole, plus `mohar_seq`, so nothing is lost. |
| `decision.result`, `verification.result` | `success` | `true` for allow, a pass, or a person act; `false` otherwise. |
| `ts` | `ts_ms` | Milliseconds since the epoch. |
| `agent.id` | `actor.agent` | |
| `prev` | `prev_hash` | Recomputed over the exact bytes of the previous line, absent on the first. |
| `agent.key`, `sig` | `public_key`, `signature` | A new Ed25519 signature over the draft's ordered bytes, in hex. |

The check follows section 8 of the draft: a repeated `step_id` fails at the later line, and with `seq` in
use a gap and a repeated position fail as separate conditions at the line where they start. `seq` and
Mohar's own `seq` are the same number for a log read from its start, and `mohar_seq` keeps Mohar's value
for logs that don't start at 0.

A sahu-01 head assertion is the same statement as a Mohar checkpoint: a signed count and the hash of
the last record, kept away from the log so that a cut tail shows. The export turns the latest published
checkpoint of the case into one (`draft-sahu-agent-action-receipts-01.head.json`), with the checkpoint's
`count` and time, over the first `count` lines. The check refuses it against the log cut one line
shorter, against the whole log (it was made at four lines of five), and when it is signed without the
draft's `agent-receipt-head-v1:` prefix.

### 12.3 Open questions for the drafts' authors

- sharif-12 still requires `record_id` and `session_id` to be fresh UUIDv4 values, which are random. A
  converter that must give the same output for the same input can only derive them from a hash with the
  version bits set. Is a hash-derived identifier with version 4 acceptable, or should the draft allow
  UUIDv8 or any string?
- sharif-12's `trust_level` measures how well the agent's identity is attested. A record has no field
  for authority the agent has earned on a kind of action. Would the authors take an optional field for
  it, or should it go inside `action_detail`?
- sharif-12 has no outcome for "the tool ran, nothing checked it yet". Mohar's `unknown` result is
  written as `success`, which overstates it. Would `unverified` fit the `outcome` list?
- sahu-01 still tells verifiers to ignore members it doesn't define and leave them out of the signed
  bytes. An unsigned member can then ride along on a valid receipt, the problem section 2 of this spec
  refuses by failing any unknown key. Would the draft consider refusing them, or signing them?

Two questions from the 2026-11-01 reading are settled and were removed. sharif's `parent_call_id` on a
`tool_response` already links an outcome to the call it answers (it was in -09, and the export missed
it). sahu-01 states that chaining over the exact line bytes is deliberate and that a verifier must not
re-serialize a log.
