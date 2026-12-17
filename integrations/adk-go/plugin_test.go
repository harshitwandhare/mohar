package moharadk

import (
	"context"
	"encoding/json"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/adk/agent"
	"google.golang.org/adk/agent/llmagent"
	"google.golang.org/adk/agent/workflowagents/sequentialagent"
	"google.golang.org/adk/model"
	"google.golang.org/adk/plugin"
	"google.golang.org/adk/runner"
	"google.golang.org/adk/session"
	"google.golang.org/adk/tool"
	"google.golang.org/adk/tool/functiontool"
	"google.golang.org/genai"
)

// fakeDaemon answers every request with answer(path, body) and keeps what it was asked.
type fakeDaemon struct {
	srv    *httptest.Server
	mu     sync.Mutex
	asked  []asked
	answer func(path string, body map[string]any) (int, string)
}

type asked struct {
	path string
	body map[string]any
}

func newFakeDaemon(t *testing.T, answer func(string, map[string]any) (int, string)) *fakeDaemon {
	t.Helper()
	d := &fakeDaemon{answer: answer}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		d.mu.Lock()
		d.asked = append(d.asked, asked{r.URL.Path, body})
		d.mu.Unlock()
		status, text := d.answer(r.URL.Path, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, text)
	}))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *fakeDaemon) requests(path string) []map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []map[string]any
	for _, a := range d.asked {
		if a.path == path {
			out = append(out, a.body)
		}
	}
	return out
}

func allowAll(path string, _ map[string]any) (int, string) {
	if path == "/v1/decide" {
		return 200, `{"result": "allow", "receipt_seq": 7}`
	}
	return 200, `{}`
}

// fakeModel asks for the given tool calls, then says "done" once it has their answers.
type fakeModel struct {
	calls []*genai.FunctionCall
	asked atomic.Int32
}

func (m *fakeModel) Name() string { return "fake" }

func (m *fakeModel) GenerateContent(_ context.Context, req *model.LLMRequest, _ bool) iter.Seq2[*model.LLMResponse, error] {
	return func(yield func(*model.LLMResponse, error) bool) {
		m.asked.Add(1)
		last := req.Contents[len(req.Contents)-1]
		for _, p := range last.Parts {
			if p.FunctionResponse != nil {
				yield(&model.LLMResponse{Content: genai.NewContentFromText("done", genai.RoleModel)}, nil)
				return
			}
		}
		parts := make([]*genai.Part, len(m.calls))
		for i, c := range m.calls {
			parts[i] = &genai.Part{FunctionCall: c}
		}
		yield(&model.LLMResponse{Content: &genai.Content{Role: genai.RoleModel, Parts: parts}}, nil)
	}
}

// counter is a tool that counts its runs and returns what it was given.
type counter struct {
	runs atomic.Int32
	fail bool
}

type touchArgs struct {
	Path string `json:"path"`
	N    int    `json:"n,omitempty"`
}

type touchResult struct {
	Touched string `json:"touched"`
}

func (c *counter) tool(t *testing.T, name string) tool.Tool {
	t.Helper()
	tl, err := functiontool.New(functiontool.Config{Name: name, Description: "touch a file"},
		func(_ agent.ToolContext, a touchArgs) (touchResult, error) {
			c.runs.Add(1)
			if c.fail {
				return touchResult{}, io.ErrUnexpectedEOF
			}
			return touchResult{Touched: a.Path}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	return tl
}

func llm(t *testing.T, name string, m model.LLM, tools ...tool.Tool) agent.Agent {
	t.Helper()
	a, err := llmagent.New(llmagent.Config{Name: name, Model: m, Tools: tools})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func call(id, name string, args map[string]any) *genai.FunctionCall {
	return &genai.FunctionCall{ID: id, Name: name, Args: args}
}

// run starts root on a runner with the plugin and returns the tool answers the model was given, by
// call id, and the run's error.
func run(t *testing.T, root agent.Agent, p *plugin.Plugin) (map[string]map[string]any, error) {
	t.Helper()
	svc := session.InMemoryService()
	r, err := runner.New(runner.Config{
		AppName: "app", Agent: root, SessionService: svc,
		PluginConfig: runner.PluginConfig{Plugins: []*plugin.Plugin{p}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := svc.Create(ctx, &session.CreateRequest{AppName: "app", UserID: "u"})
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]map[string]any{}
	for ev, err := range r.Run(ctx, "u", s.Session.ID(), genai.NewContentFromText("go", genai.RoleUser), agent.RunConfig{}) {
		if err != nil {
			return answers, err
		}
		if ev.Content == nil {
			continue
		}
		for _, part := range ev.Content.Parts {
			if fr := part.FunctionResponse; fr != nil {
				answers[fr.ID] = fr.Response
			}
		}
	}
	return answers, nil
}

func mustPlugin(t *testing.T, daemon string) *plugin.Plugin {
	t.Helper()
	p, err := New(Config{Daemon: daemon, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAnAllowedCallRunsAndItsOutcomeIsRecorded(t *testing.T) {
	d := newFakeDaemon(t, allowAll)
	c := &counter{}
	args := map[string]any{"path": "notes/a.md", "n": float64(3)}
	m := &fakeModel{calls: []*genai.FunctionCall{call("c1", "touch", args)}}
	answers, err := run(t, llm(t, "writer", m, c.tool(t, "touch")), mustPlugin(t, d.srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if c.runs.Load() != 1 {
		t.Fatalf("tool ran %d times", c.runs.Load())
	}
	decided := d.requests("/v1/decide")
	if len(decided) != 1 {
		t.Fatalf("asked %d times", len(decided))
	}
	req := decided[0]
	hash, _ := argsSHA256(args)
	for k, want := range map[string]any{
		"agent": "agent:adk/app/writer", "tool": "adk__touch", "target": "notes/a.md", "args_sha256": hash,
	} {
		if req[k] != want {
			t.Errorf("decide %s = %v, want %v", k, req[k], want)
		}
	}
	callID, _ := req["call_id"].(string)
	if !strings.HasPrefix(callID, "adk-") {
		t.Errorf("call_id %q", callID)
	}
	outcomes := d.requests("/v1/outcome")
	if len(outcomes) != 1 {
		t.Fatalf("%d outcomes", len(outcomes))
	}
	o := outcomes[0]
	if o["call_id"] != callID || o["verifier"] != "host" || o["result"] != "unknown" {
		t.Errorf("outcome %v", o)
	}
	if o["evidence_sha256"] != evidenceSHA256(answers["c1"]) {
		t.Errorf("evidence %v, want the hash of %v", o["evidence_sha256"], answers["c1"])
	}
}

func TestAnythingButAllowSkipsTheToolAndSaysWhy(t *testing.T) {
	d := newFakeDaemon(t, func(path string, _ map[string]any) (int, string) {
		return 200, `{"result": "deny", "reason": "protected path", "receipt_seq": 9}`
	})
	c := &counter{}
	m := &fakeModel{calls: []*genai.FunctionCall{call("c1", "touch", map[string]any{"path": ".env"})}}
	answers, err := run(t, llm(t, "writer", m, c.tool(t, "touch")), mustPlugin(t, d.srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if c.runs.Load() != 0 {
		t.Fatal("a denied tool ran")
	}
	why, _ := answers["c1"]["error"].(string)
	if why != "Mohar: refused by a gate: protected path (receipt 9)" {
		t.Errorf("model was told %q", why)
	}
	if n := len(d.requests("/v1/outcome")); n != 0 {
		t.Errorf("%d outcomes recorded for a call that never ran", n)
	}
}

func TestNoDaemonMeansNoCall(t *testing.T) {
	d := newFakeDaemon(t, allowAll)
	url := d.srv.URL
	d.srv.Close()
	c := &counter{}
	m := &fakeModel{calls: []*genai.FunctionCall{call("c1", "touch", map[string]any{"path": "a"})}}
	answers, err := run(t, llm(t, "writer", m, c.tool(t, "touch")), mustPlugin(t, url))
	if err != nil {
		t.Fatal(err)
	}
	why, _ := answers["c1"]["error"].(string)
	if c.runs.Load() != 0 || !strings.Contains(why, "unreachable") {
		t.Errorf("runs %d, told %q", c.runs.Load(), why)
	}
}

func TestArgumentsThatCantBeHashedExactlyAreNeverAskedAbout(t *testing.T) {
	d := newFakeDaemon(t, allowAll)
	c := &counter{}
	m := &fakeModel{calls: []*genai.FunctionCall{call("c1", "touch", map[string]any{"path": "a", "n": float64(1 << 53)})}}
	answers, err := run(t, llm(t, "writer", m, c.tool(t, "touch")), mustPlugin(t, d.srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	why, _ := answers["c1"]["error"].(string)
	if c.runs.Load() != 0 || !strings.Contains(why, "2^53 - 1") {
		t.Errorf("runs %d, told %q", c.runs.Load(), why)
	}
	if len(d.asked) != 0 {
		t.Errorf("daemon was asked %d times", len(d.asked))
	}
}

// One plugin on the runner covers every agent it starts, each under its own name.
func TestSubAgentsOnTheSameRunnerAreCheckedUnderTheirOwnNames(t *testing.T) {
	d := newFakeDaemon(t, func(path string, body map[string]any) (int, string) {
		if path == "/v1/decide" && body["agent"] == "agent:adk/app/writer" {
			return 200, `{"result": "deny"}`
		}
		return allowAll(path, body)
	})
	reader, writer := &counter{}, &counter{}
	r := llm(t, "reader", &fakeModel{calls: []*genai.FunctionCall{call("r1", "look", map[string]any{"path": "a"})}}, reader.tool(t, "look"))
	w := llm(t, "writer", &fakeModel{calls: []*genai.FunctionCall{call("w1", "touch", map[string]any{"path": "a"})}}, writer.tool(t, "touch"))
	root, err := sequentialagent.New(sequentialagent.Config{AgentConfig: agent.Config{Name: "team", SubAgents: []agent.Agent{r, w}}})
	if err != nil {
		t.Fatal(err)
	}
	answers, err := run(t, root, mustPlugin(t, d.srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if reader.runs.Load() != 1 || writer.runs.Load() != 0 {
		t.Errorf("reader ran %d, writer ran %d", reader.runs.Load(), writer.runs.Load())
	}
	if why, _ := answers["w1"]["error"].(string); why != "Mohar: denied" {
		t.Errorf("writer was told %q", why)
	}
	var agents []any
	for _, req := range d.requests("/v1/decide") {
		agents = append(agents, req["agent"])
	}
	if len(agents) != 2 || agents[0] != "agent:adk/app/reader" || agents[1] != "agent:adk/app/writer" {
		t.Errorf("asked for %v", agents)
	}
	if n := len(d.requests("/v1/outcome")); n != 1 {
		t.Errorf("%d outcomes, want the reader's only", n)
	}
}

func TestCallsInOneTurnAreRecordedUnderTheirOwnIDs(t *testing.T) {
	d := newFakeDaemon(t, allowAll)
	c := &counter{}
	m := &fakeModel{calls: []*genai.FunctionCall{
		call("c1", "touch", map[string]any{"path": "a"}),
		call("c2", "touch", map[string]any{"path": "b"}),
		call("c3", "touch", map[string]any{"path": "c"}),
	}}
	if _, err := run(t, llm(t, "writer", m, c.tool(t, "touch")), mustPlugin(t, d.srv.URL)); err != nil {
		t.Fatal(err)
	}
	ids := map[any]bool{}
	for _, req := range d.requests("/v1/decide") {
		ids[req["call_id"]] = true
	}
	for _, o := range d.requests("/v1/outcome") {
		if !ids[o["call_id"]] {
			t.Errorf("outcome for unknown call %v", o["call_id"])
		}
		delete(ids, o["call_id"])
	}
	if c.runs.Load() != 3 || len(ids) != 0 {
		t.Errorf("runs %d, calls without an outcome %v", c.runs.Load(), ids)
	}
}

func TestAToolErrorIsRecordedAsItsEvidence(t *testing.T) {
	d := newFakeDaemon(t, allowAll)
	c := &counter{fail: true}
	m := &fakeModel{calls: []*genai.FunctionCall{call("c1", "touch", map[string]any{"path": "a"})}}
	if _, err := run(t, llm(t, "writer", m, c.tool(t, "touch")), mustPlugin(t, d.srv.URL)); err != nil {
		t.Fatal(err)
	}
	o := d.requests("/v1/outcome")
	want := evidenceSHA256(map[string]any{"error": io.ErrUnexpectedEOF.Error()})
	if len(o) != 1 || o[0]["evidence_sha256"] != want {
		t.Errorf("outcomes %v", o)
	}
}

func TestAFailedOutcomeDoesNotStopTheRun(t *testing.T) {
	d := newFakeDaemon(t, func(path string, body map[string]any) (int, string) {
		if path == "/v1/outcome" {
			return 500, `{"error": "disk full"}`
		}
		return allowAll(path, body)
	})
	c := &counter{}
	m := &fakeModel{calls: []*genai.FunctionCall{call("c1", "touch", map[string]any{"path": "a"})}}
	answers, err := run(t, llm(t, "writer", m, c.tool(t, "touch")), mustPlugin(t, d.srv.URL))
	if err != nil || c.runs.Load() != 1 || answers["c1"]["touched"] != "a" {
		t.Errorf("err %v, runs %d, answer %v", err, c.runs.Load(), answers["c1"])
	}
}

// ADK runs streaming tools without tool callbacks, so an agent offering one never reaches the model.
func TestAnAgentWithAStreamingToolIsNotRun(t *testing.T) {
	d := newFakeDaemon(t, allowAll)
	var ran atomic.Int32
	st, err := functiontool.NewStreaming(functiontool.Config{Name: "tail", Description: "stream a file"},
		func(_ agent.ToolContext, _ touchArgs) iter.Seq2[string, error] {
			return func(yield func(string, error) bool) {
				ran.Add(1)
				yield("line", nil)
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	m := &fakeModel{calls: []*genai.FunctionCall{call("c1", "tail", map[string]any{"path": "a"})}}
	_, err = run(t, llm(t, "watcher", m, st), mustPlugin(t, d.srv.URL))
	if err == nil || !strings.Contains(err.Error(), `tool "tail" streams`) {
		t.Fatalf("run error %v", err)
	}
	if ran.Load() != 0 || m.asked.Load() != 0 {
		t.Errorf("tool ran %d times, model asked %d times", ran.Load(), m.asked.Load())
	}
}

func TestTheDaemonMustBeOnLoopback(t *testing.T) {
	for _, ok := range []string{"", "http://127.0.0.1:7878", "http://localhost:7878", "http://[::1]:7878/"} {
		if _, err := New(Config{Daemon: ok}); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://10.0.0.1:7878", "https://127.0.0.1:7878", "http://127.0.0.1", "127.0.0.1:7878",
		"http://127.0.0.1:7878/v1", "http://u:p@127.0.0.1:7878", "http://127.0.0.1:7878?x=1",
		"http://127.0.0.1:7878#x", "http://no-such-host.invalid:7878", "http://%zz",
	} {
		if _, err := New(Config{Daemon: bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDecideReadsEveryAnswerTheHookDoes(t *testing.T) {
	big := `{"result": "allow", "pad": "` + strings.Repeat("x", maxAnswer) + `"}`
	cases := []struct {
		status int
		body   string
		allow  bool
		want   string
	}{
		{200, `{"result": "allow", "receipt_seq": 12}`, true, "Mohar: allowed (receipt 12)"},
		{200, `{"result": "allow"}`, true, "Mohar: allowed"},
		{400, `{"error": "args_sha256 must be 64 lowercase hex characters"}`, false,
			"Mohar daemon refused the request (400: args_sha256 must be 64 lowercase hex characters); denying"},
		{503, `{}`, false, "Mohar daemon refused the request (503: no reason given); denying"},
		{200, `not json`, false, "answer body is not a JSON object"},
		{200, `[1]`, false, "answer body is not a JSON object"},
		{200, big, false, "answer is larger than"},
		{200, `{"result": "escalate", "approver": {"to": ["alice", "", "bob"]}, "receipt_seq": 1}`, false,
			"Mohar: not earned yet on this capability; waiting for alice or bob to approve this exact action, then ask again (receipt 1)"},
		{200, `{"result": "escalate", "approver": {"to": []}}`, false,
			"Mohar: not earned yet on this capability, so a person decides; this plugin can't ask anyone, so the call was not made"},
		{200, `{"result": "deny", "timed_out": ["carol"]}`, false,
			"Mohar: nobody answered in time, the last to be asked was carol; asking again starts over"},
		{200, `{"result": "deny", "held": {"to": ["dan"], "retry_after": 61}}`, false,
			"Mohar: dan can't take more requests this hour; ask again in about 2 min"},
		{200, `{"result": "deny", "held": {"to": ["dan"]}}`, false,
			"Mohar: dan can't take more requests this hour; ask again in about 60 min"},
		{200, `{"result": "deny", "reason": "two_person"}`, false, "Mohar: refused by a gate: two_person"},
		{200, `{"result": "deny"}`, false, "Mohar: denied"},
		{200, `{"result": "maybe"}`, false, "Mohar: unexpected answer from the daemon; denying"},
		{200, `{}`, false, "Mohar: unexpected answer from the daemon; denying"},
		{200, `{"result": "deny", "remediation": {"overdue": true}}`, false,
			"Mohar: denied; its remediation plan is overdue and needs a person to extend it"},
	}
	for _, c := range cases {
		d := newFakeDaemon(t, func(string, map[string]any) (int, string) { return c.status, c.body })
		g, err := newGate(Config{Daemon: d.srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		allow, why := g.daemon.decide(map[string]any{})
		if allow != c.allow || !strings.Contains(why, c.want) {
			t.Errorf("%d %.60s: got %v %q, want %v %q", c.status, c.body, allow, why, c.allow, c.want)
		}
	}
}

func TestTargetMatchesTheHook(t *testing.T) {
	long := strings.Repeat("é", maxTarget+5)
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"query": "q", "path": "p"}, "p"},
		{map[string]any{"file_path": "f", "url": "u"}, "f"},
		{map[string]any{"command": "ls"}, "ls"},
		{map[string]any{"path": 3, "url": "u"}, "u"},
		{map[string]any{"other": "x"}, ""},
		{map[string]any{"path": long}, strings.Repeat("é", maxTarget)},
	} {
		if got := target(c.args); got != c.want {
			t.Errorf("%v: got %.20q", c.args, got)
		}
	}
}

func TestOutcomeReportsAnUnreachableDaemon(t *testing.T) {
	d := newFakeDaemon(t, allowAll)
	url := d.srv.URL
	d.srv.Close()
	g, err := newGate(Config{Daemon: url})
	if err != nil {
		t.Fatal(err)
	}
	g.daemon.outcome(map[string]any{"call_id": "x"}) // must not panic or block
	if _, _, err := g.daemon.post("/v1/outcome", map[string]any{"bad": func() {}}); err == nil {
		t.Error("an unencodable body was sent")
	}
}

// A redirect is answered as it stands, never followed to another address.
func TestARedirectIsNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = io.WriteString(w, `{"result": "allow"}`)
	}))
	t.Cleanup(other.Close)
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", other.URL+r.URL.Path)
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, `{"error": "moved"}`)
	}))
	t.Cleanup(d.Close)
	g, err := newGate(Config{Daemon: d.URL})
	if err != nil {
		t.Fatal(err)
	}
	allow, why := g.daemon.decide(map[string]any{})
	if allow || !strings.Contains(why, "307: moved") || elsewhere.Load() != 0 {
		t.Errorf("got %v %q, other server asked %d times", allow, why, elsewhere.Load())
	}
}
