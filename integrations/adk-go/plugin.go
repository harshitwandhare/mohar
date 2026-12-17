// Package moharadk asks the Mohar daemon before every tool call an ADK agent makes.
//
// Register the plugin on the Runner and it applies to every agent and sub-agent that runner
// starts:
//
//	p, err := moharadk.New(moharadk.Config{})
//	r, err := runner.New(runner.Config{
//		AppName: "app", Agent: root, SessionService: session.InMemoryService(),
//		PluginConfig: runner.PluginConfig{Plugins: []*plugin.Plugin{p}},
//	})
//
// Before a tool runs, the plugin sends the call to /v1/decide. Only an allow lets it run; any other
// answer, and a daemon that can't be reached, skips the tool and gives the model a result whose
// "error" says why. After an allowed call, the plugin records a host outcome, as the Claude Code
// hook does. ADK runs streaming tools without any tool callback, so a model request that offers one
// is refused before the model is called.
package moharadk

import (
	"fmt"
	"iter"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/adk/agent"
	"google.golang.org/adk/model"
	"google.golang.org/adk/plugin"
	"google.golang.org/adk/tool"
)

// DefaultDaemon is where `mohar daemon` listens unless told otherwise.
const DefaultDaemon = "http://127.0.0.1:7878"

// maxTarget matches the daemon's limit on a target's length, in characters.
const maxTarget = 4096

// Config sets up the plugin. The zero value asks the daemon at DefaultDaemon.
type Config struct {
	// Daemon is the daemon's URL. It must be plain http on a loopback address, so tool arguments
	// never leave the machine.
	Daemon string
	// Timeout bounds each request to the daemon. Zero means 5 seconds, as in the Claude Code hook.
	Timeout time.Duration
}

// gate holds what the callbacks share.
type gate struct {
	daemon *daemon
	// prefix makes call ids unique across plugins sharing a daemon.
	prefix string
	next   atomic.Uint64
	// allowed maps an allowed tool call (invocation and function call id) to the call id the daemon
	// knows it by, until its outcome is recorded. ADK runs a turn's tool calls concurrently.
	mu      sync.Mutex
	allowed map[string]string
}

// New returns the plugin, or an error if the daemon address is not a loopback http URL.
func New(cfg Config) (*plugin.Plugin, error) {
	g, err := newGate(cfg)
	if err != nil {
		return nil, err
	}
	return plugin.New(plugin.Config{
		Name:                "mohar",
		BeforeModelCallback: g.beforeModel,
		BeforeToolCallback:  g.beforeTool,
		AfterToolCallback:   g.afterTool,
	})
}

func newGate(cfg Config) (*gate, error) {
	raw := cfg.Daemon
	if raw == "" {
		raw = DefaultDaemon
	}
	addr, err := loopback(raw)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &gate{
		daemon:  newDaemon(addr, timeout),
		prefix:  fmt.Sprintf("adk-%d-%d", os.Getpid(), time.Now().UnixNano()),
		allowed: map[string]string{},
	}, nil
}

// loopback checks that the daemon URL is plain http on a loopback address and returns the address
// to dial. A host name is resolved once, here, and every address it has must be loopback.
func loopback(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.Port() == "" ||
		(u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("mohar: daemon %q must look like http://127.0.0.1:7878", raw)
	}
	ips, err := net.LookupIP(u.Hostname())
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("mohar: can't resolve the daemon host %q", u.Hostname())
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return "", fmt.Errorf("mohar: daemon %q resolves to %s, which is not a loopback address", raw, ip)
		}
	}
	return net.JoinHostPort(ips[0].String(), u.Port()), nil
}

// streaming is the method ADK's streaming function tools have. ADK runs those without calling any
// tool callback, so the plugin could neither ask about them nor record them.
type streaming interface {
	RunStream(agent.ToolContext, any) iter.Seq2[string, error]
}

// beforeModel refuses a model request that offers a tool the plugin would never see called.
func (g *gate) beforeModel(_ agent.CallbackContext, req *model.LLMRequest) (*model.LLMResponse, error) {
	for name, t := range req.Tools {
		if _, ok := t.(streaming); ok {
			return nil, fmt.Errorf("mohar: tool %q streams, and ADK runs streaming tools without "+
				"the callback Mohar checks calls in, so this agent was not run", name)
		}
	}
	return nil, nil
}

// agentID names the agent by app and agent name, so its record carries across sessions.
func agentID(ctx agent.ToolContext) string {
	return fmt.Sprintf("agent:adk/%s/%s", ctx.AppName(), ctx.AgentName())
}

func callKey(ctx agent.ToolContext) string {
	return ctx.InvocationID() + "\x00" + ctx.FunctionCallID()
}

// refused is the result the model sees instead of the tool's.
func refused(why string) map[string]any {
	return map[string]any{"error": why}
}

func (g *gate) beforeTool(ctx agent.ToolContext, t tool.Tool, args map[string]any) (map[string]any, error) {
	hash, err := argsSHA256(args)
	if err != nil {
		return refused(fmt.Sprintf("Mohar %v; the call was not made", err)), nil
	}
	call := fmt.Sprintf("%s-%d", g.prefix, g.next.Add(1))
	req := map[string]any{
		"agent":       agentID(ctx),
		"tool":        "adk__" + t.Name(),
		"target":      target(args),
		"args_sha256": hash,
		"call_id":     call,
	}
	ok, why := g.daemon.decide(req)
	if !ok {
		return refused(why), nil
	}
	g.mu.Lock()
	g.allowed[callKey(ctx)] = call
	g.mu.Unlock()
	return nil, nil
}

// afterTool records that an allowed call ran. This is the host's report, not verification, and a
// failure can't undo the call, so it is reported on stderr and the result goes on unchanged.
func (g *gate) afterTool(ctx agent.ToolContext, _ tool.Tool, _, result map[string]any, err error) (map[string]any, error) {
	key := callKey(ctx)
	g.mu.Lock()
	call, ok := g.allowed[key]
	delete(g.allowed, key)
	g.mu.Unlock()
	if !ok {
		return nil, nil // refused here, so nothing ran
	}
	var evidence any = result
	if err != nil {
		evidence = map[string]any{"error": err.Error()}
	}
	g.daemon.outcome(map[string]any{
		"call_id":         call,
		"verifier":        "host",
		"result":          "unknown",
		"evidence_sha256": evidenceSHA256(evidence),
	})
	return nil, nil
}

// target is what the call acts on, picked from the arguments the same way the Rust hook does.
func target(args map[string]any) string {
	for _, key := range []string{"file_path", "notebook_path", "path", "url", "pattern", "query", "command"} {
		if s, ok := args[key].(string); ok {
			r := []rune(s)
			if len(r) > maxTarget {
				r = r[:maxTarget]
			}
			return string(r)
		}
	}
	return ""
}

// approvers lists the people an answer names, or "" when it names nobody.
func approvers(v any) string {
	list, _ := v.([]any)
	var names []string
	for _, n := range list {
		if s, ok := n.(string); ok && s != "" {
			names = append(names, s)
		}
	}
	return strings.Join(names, " or ")
}
