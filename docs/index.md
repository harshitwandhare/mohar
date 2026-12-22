# Mohar documentation

Mohar is an open-source trust layer for AI agents. It records every agent action as a signed,
hash-chained receipt, lets an agent earn permission one capability at a time from outcomes that were
actually checked, takes that permission away the moment a gated action fails, and sends only the actions
an agent hasn't earned to a person.

!!! note "Status"
    Mohar is early. Released in 0.4: the receipt log and `mohar` CLI, the trust engine with gates,
    the daemon and the Claude Code plugin, escalation to the right person, predicted answers, a proxy
    for stdio MCP servers and the [benchmark](benchmark.md). Other hosts are in progress. The
    [roadmap](ROADMAP.md) and its milestones say exactly what exists.

## Start here

- [Install and first log](getting-started.md) walks through it: install `mohar`, record decisions, verify the chain,
  and see what happens when someone edits or truncates it.
- The [CLI reference](cli.md) lists every command and flag.
- The [design](design.md) covers capabilities, trust levels and the rules that move them, verification,
  escalation, receipts, privacy and the threat model.
- [Receipts and checkpoints](formats.md) gives the formats, with test vectors and an independent checker.
- [Integrations](integrations.md) explains how Mohar plugs into Claude Code, Codex, CAO, ADK, MCP and A2A,
  and how strong each seam is.
- [Compliance](compliance.md) shows how Mohar maps onto HIPAA, GDPR, SOC 2, ISO 27001 and 42001 and the
  EU AI Act, control by control.

## Versions

These docs are versioned. The selector at the top switches between `latest` (the newest release), each
release, and `dev` (the `main` branch). Docs for a release never change after it ships.
