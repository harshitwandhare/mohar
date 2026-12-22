# Integrations

Mohar doesn't replace the tools agents already run in. It plugs into them at the point where a tool call
is about to happen, asks the local Mohar daemon for a decision, and records the result.

How strong that is depends on the host. This page labels each one honestly:

- Enforced means the host lets Mohar block the action and the agent can't switch it off from inside.
- Blocking but bypassable means Mohar can block, but an agent running as the same OS user could edit the
  configuration. Pair it with a sandbox or a separate OS user.
- Advisory means the host's hooks fail open on errors or timeouts, so Mohar records and warns but can't
  guarantee a block.

Status: the Claude Code adapter, the local daemon and the trust engine are built: the daemon answers from
each agent's verified record per capability. Every other row is designed, not built,
and lands in Phase 6.

## Install the Claude Code plugin

1. Install `mohar` ([getting started](getting-started.md)), create a log with `mohar init` and start the
   daemon with `mohar daemon`. Keep it running: every tool call waits on it, and if it's down, tool calls
   are denied.
2. In Claude Code, run `/plugin marketplace add harshitwandhare/mohar` and then
   `/plugin install mohar@mohar`, or load it from a clone with
   `claude --plugin-dir path/to/mohar/integrations/claude-code`. Its `hooks/hooks.json` runs
   `mohar hook claude-code` on every `PreToolUse` and `PostToolUse`, and on `Stop` and `SubagentStop` to
   verify the finished task, with `onFailure: "block"` (Claude Code
   2.1.295 or later) so a hook that can't run blocks the call instead of letting it through.
3. Without the plugin system, put the same `hooks` object in `~/.claude/settings.json` (for you) or
   `.claude/settings.json` (for a project).

For a team, deliver the hooks through managed settings so users can't remove them: put the `hooks` object
and `"allowManagedHooksOnly": true` in `managed-settings.json` (`/etc/claude-code/` on Linux and WSL,
`/Library/Application Support/ClaudeCode/` on macOS, `C:\Program Files\ClaudeCode\` on Windows), or set
them in the admin console. A user hook is advisory, because the person running Claude Code can turn it off.
A managed one is not.

## Coding agent hosts

| Host | Seam | Strength | Plan |
|---|---|---|---|
| **Claude Code** | Settings hooks: `PreToolUse` returns allow, deny or ask; `PermissionRequest`; `PostToolUse` for outcomes; `SubagentStart` for child agents. Hook events carry `agent_id` for subagents. | Enforced when delivered through managed settings with managed hooks only; blocking, bypassable as a user hook. | A plugin with `hooks.json` that calls the local daemon, distributed through managed settings for teams. |
| **OpenAI Codex** | `PreToolUse`, `PermissionRequest`, `PostToolUse`, `Stop` hooks in `hooks.json`, `config.toml` or managed `requirements.toml`. A hook can deny (exit 2) but not ask, and hook errors and timeouts don't block the tool call. Edits arrive as `apply_patch`. | Advisory. | `mohar hook codex`, on main (`integrations/codex`). Escalations are denied until a named approver approves the exact call, and a one-file patch is decided as an edit of that file. Deciding each file of a larger patch is #306. |
| **awslabs/cli-agent-orchestrator (CAO)** | Event plugins today are observers only (`post_*` events, no veto). Because CAO launches the real Claude Code and Codex binaries, their hooks still apply inside CAO sessions. | Inherits the strength of the provider underneath. | Contribute `pre_*` events with veto upstream (CAO issue #671). Map CAO's terminal identity and allowlists onto Mohar capabilities so children narrow from their parent. |

| **Google Antigravity CLI** (`agy`, which replaced Gemini CLI for consumers in 2026) | `PreToolUse` hook that returns allow, ask or deny and can rewrite arguments. | Blocking; fail-open behaviour not yet confirmed. | The same `mohar-hook` binary with a host profile. |
| **GitHub Copilot** (coding agent, CLI, VS Code agent mode) | Hooks under `.github/hooks`; it also reads Claude Code's settings file. | Blocking where configured. | Host profile for `mohar-hook`; organisation policy for distribution. |
| **Cursor, Devin Desktop (formerly Windsurf), Kiro, Cline, OpenHands** | Each has a documented pre-tool hook that can deny or ask. Most fail open on a crash or timeout unless told not to. | Blocking when configured to fail closed. | Generated configs for `mohar-hook`, each with fail-closed set. |
| **Goose, Aider** | No documented pre-tool hook. | None at the tool call. | The MCP gateway for tools they reach through MCP, and the CI check below for everything else. |

All host facts above were read from each product's current documentation in October 2026. Hook
semantics change between versions, so every receipt records the host's name and version.

### Fail closed

A hook that crashes or times out lets the tool call through on most hosts. Every Mohar host profile sets
the host's fail-closed option where one exists (Claude Code's `onFailure: "block"`, for example), and the
daemon answers within a fixed budget so a slow decision is a deny, not a pass. For teams, the hooks and the
Mohar settings are delivered through each host's managed configuration (Claude Code managed settings with
managed hooks only, Codex `requirements.toml`), and the gates deny agent writes to the files that hold
them.

### A check for hosts without a hook

A GitHub Action (and the same command for other CI) verifies, on every pull request, that each commit an
agent made carries receipts that verify against the repository's Mohar key, and fails the check when they
don't. That covers agents with no usable hook after the fact: their work can't merge without a record.

### Order of work

1. Claude Code plugin (hooks, `http` handler straight to the daemon, managed-settings bundle).
2. MCP gateway, the floor for every MCP client.
3. Codex.
4. Copilot and VS Code.
5. Cursor.
6. Antigravity CLI.
7. ADK and agent-SDK libraries.
8. Config generators for Devin Desktop, Kiro, Cline and OpenHands on top of `mohar-hook`.
9. The CI receipt check.

## Agent frameworks

| Framework | Seam | Strength | Plan |
|---|---|---|---|
| **Google ADK** (Go, Python) | A global `Plugin` registered on the `Runner` with a before-tool callback; a non-empty return skips the tool. Applies to every agent and sub-agent on that runner. | Enforced inside the process. | Go: `integrations/adk-go`, shipped. Python is #297. Both call the daemon over local HTTP. |
| **Microsoft Agent Framework** | Function middleware that can terminate or fail a tool call before it runs. | Enforced inside the process. | Middleware package. |
| **LangChain / LangGraph** | `AgentMiddleware.wrap_tool_call` can skip calling the tool. | Enforced inside the process. | Middleware package. |
| **CrewAI** | `pre_tool_call` hooks; a hook stops a call by raising `HookAborted`, but any other exception is swallowed. | Advisory unless the hook is written to fail closed. | Hook that converts every error into `HookAborted`. |

## Protocols

| Protocol | Seam | Plan |
|---|---|---|
| **MCP** | A proxy that sits between the agent and its MCP servers and sees every tool call. | `mohar mcp-proxy` ships for stdio servers and for Streamable HTTP servers on the same machine: decide, then forward or refuse, then record (see the CLI reference). HTTPS servers are #282. Works with any MCP client. |
| **A2A** | Extensions plus client and executor interceptors. A2A 1.0 leaves the meaning of an authorization decision open (section 7.6.4). | Carry the delegation chain and the decision receipt as an A2A extension; contribute test vectors for signed AgentCards (A2A #2122). |

## Governance platforms

| Project | Relationship |
|---|---|
| **Microsoft Agent Governance Toolkit** | Its policy, identity and audit layers overlap Mohar's edges; its documented gaps (outcome verification, per-capability trust, routing to the right person) are Mohar's core. Plan: a Mohar plugin for its approval and trust interfaces, not a competing runtime. |
| **Paperclip** | Runs agents as an org chart with approvals. Plan: Mohar supplies earned, per-capability trust and verified outcomes behind Paperclip's approvals. |
| **Entire** | Records coding-agent sessions beside commits. Plan: read Entire checkpoints as evidence for the diff and replay verifiers. |
| **mitchellh/vouch** | Gates which humans may contribute to a repository. Plan: vouch-compatible agent identities that start untrusted and earn rights through merged, verified work. |

## The interface every adapter uses

Every adapter makes the same two calls to the daemon on the local machine:

```
POST /v1/decide   { agent, tool, target, args_sha256, call_id? }  ->  { result, level, receipt_seq, lessons }
POST /v1/outcome  { receipt_seq, verifier, result, evidence_sha256 }  ->  { receipt_seq }
```

If the daemon can't be reached, adapters on enforcing hosts deny. That is the fail-closed rule from the
design.
