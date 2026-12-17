# Mohar plugin for Google ADK (Go)

A plugin for the [Go Agent Development Kit](https://github.com/google/adk-go) that asks a local
`mohar daemon` before every tool call. It is registered once on the `Runner`, so it covers the root
agent and every sub-agent that runner starts.

```go
import (
	moharadk "github.com/harshitwandhare/mohar/integrations/adk-go"
	"google.golang.org/adk/plugin"
	"google.golang.org/adk/runner"
)

p, err := moharadk.New(moharadk.Config{}) // asks http://127.0.0.1:7878
if err != nil {
	return err
}
r, err := runner.New(runner.Config{
	AppName:        "app",
	Agent:          root,
	SessionService: sessions,
	PluginConfig:   runner.PluginConfig{Plugins: []*plugin.Plugin{p}},
})
```

There is no tagged release of this module yet, so `go get
github.com/harshitwandhare/mohar/integrations/adk-go@main` pins a pseudo-version. It needs
`google.golang.org/adk` v1.10.0 or later.

## What it does

Before a tool runs, the plugin sends `/v1/decide` the agent (`agent:adk/<app>/<agent name>`), the tool
(`adk__<tool name>`, so policy rules name ADK tools apart from host tools), a target picked from the
arguments the way the Claude Code hook picks one, the SHA-256 of the arguments' RFC 8785 form, and a
call id. The tool runs only on an allow. Anything else, including a daemon that can't be reached or an
answer that can't be read, skips the tool, and the model gets a result whose `error` says why and
which receipt recorded it. The plugin can't ask a person, so an escalation is a refusal that names who
has to approve.

After an allowed call, the plugin records a host outcome (`verifier: host`, `result: unknown`) with
the hash of what the tool returned, or of its error. Host outcomes never count toward trust.

The argument hash must match what the daemon and the other adapters compute, so
`testdata/args-sha256.json` holds shared vectors that both this package and the Rust hook are tested
against. Arguments the hash can't tell apart from a similar call, such as a number past 2^53 - 1 or
text that isn't valid UTF-8, are refused without asking the daemon.

## Limits

- ADK runs streaming function tools without calling any tool callback. A model request that offers
  one fails before the model is called, since the plugin could neither ask about those calls nor
  record them.
- An agent's own `BeforeToolCallbacks` run after the plugin and can change the arguments in place
  before the tool runs. The decision covers the arguments as they were when it was asked. Don't give
  an agent callbacks that rewrite arguments if the decision has to cover what actually ran.
- The daemon address must be plain `http` on a loopback address. A host name is resolved once, when
  the plugin is made, and every address it has must be loopback.
