# Mohar for OpenAI Codex

`mohar hook codex` is the command Codex runs before and after every tool call and when a task ends.
It asks the local Mohar daemon about each call and records what ran, the same way the Claude Code
plugin does.

## Install

Start the daemon in the project (`mohar init`, then `mohar daemon`), and put the hooks where Codex reads
them. For one project:

```sh
mkdir -p .codex
mohar hook codex --print-config > .codex/hooks.json
```

Codex runs project hooks only after you trust them with `/hooks`, and again after every change to the
file. `~/.codex/hooks.json` covers every project for one user. For a team, an admin declares the same
hooks under `[hooks]` in `requirements.toml` and sets `allow_managed_hooks_only = true`, so a user or a
project can't drop them. `hooks.json` in this folder is the same file, and a test keeps the two equal.

## What it does

- `PreToolUse` asks the daemon. An allow prints nothing and Codex runs the tool. A deny exits with code 2
  and the reason on stderr, which Codex shows to the model.
- `PostToolUse` records the host's report of the call. It never counts toward trust.
- `Stop` and `SubagentStop` ask the daemon to verify the task, which runs the project's tests.
- Lessons from verified failures go back to the model as `additionalContext` with an allow.

Receipts name the agent `agent:codex/main`. Codex's payload doesn't say which agent asked or which Codex
version is running, so neither is recorded.

## Differences from Claude Code

Codex has no "ask" answer for a hook: it treats one as a failed hook and runs the tool. So a call the
daemon would hand to a person is denied here. To get such a call through, name an approver under `people`
in the Mohar policy. They approve the exact call with `mohar approve`, and the agent's next try runs.
Codex reads files through its shell, and the built-in policy only lets no-risk actions run before
trust is earned, so on a fresh log even `ls` waits for an approver.

Edits come in as `apply_patch`, with the patch text as the command. A patch that adds or updates one
file is decided as a write or an edit of that file, with its path resolved against the payload's `cwd`,
so the usual path rules and gates apply. A patch that touches more than one file, deletes a file or
moves one is denied with a reason, and the model can send one patch per file instead (#306 tracks
deciding the whole patch).

## Limits

Codex lets a tool run when a hook errors, times out or answers in a shape it doesn't support, and it has
no switch to change that for command hooks. The hook is written so that every case it can't decide still
ends in a deny with exit code 2, but a hook that never starts (Mohar not on `PATH`, a hook left untrusted)
blocks nothing. Codex also skips hooks for some tools: hosted web search, MCP Apps calls and
`write_stdin` polling. On Codex, Mohar is a guardrail that keeps a signed record. The CI receipt
check (#91) is the backstop for work that got past it.

Hook behaviour follows the Codex hooks page as read in December 2026.
