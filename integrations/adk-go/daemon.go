package moharadk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// maxAnswer caps what is read from the daemon, as the Rust hook does.
const maxAnswer = 1 << 20

// daemon talks to `mohar daemon` at one loopback address.
type daemon struct {
	addr   string
	client *http.Client
}

func newDaemon(addr string, timeout time.Duration) *daemon {
	dialer := &net.Dialer{Timeout: timeout}
	return &daemon{
		addr: addr,
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				// Always the address checked in New, whatever the request says, and never a proxy.
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, network, addr)
				},
				Proxy:             nil,
				DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// post sends JSON and returns the status and the decoded answer.
func (d *daemon) post(path string, body map[string]any) (int, map[string]any, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	resp, err := d.client.Post("http://"+d.addr+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return 0, nil, err
	}
	if len(text) > maxAnswer {
		return 0, nil, fmt.Errorf("answer is larger than %d bytes", maxAnswer)
	}
	var answer map[string]any
	if err := json.Unmarshal(text, &answer); err != nil || answer == nil {
		return 0, nil, fmt.Errorf("answer body is not a JSON object")
	}
	return resp.StatusCode, answer, nil
}

// decide asks about one call. It returns true only for an allow; otherwise the reason the model is
// given. Anything it can't read is a deny.
func (d *daemon) decide(req map[string]any) (bool, string) {
	status, answer, err := d.post("/v1/decide", req)
	if err != nil {
		return false, fmt.Sprintf("Mohar daemon unreachable at %s (%v); denying", d.addr, err)
	}
	if status != http.StatusOK {
		why, _ := answer["error"].(string)
		if why == "" {
			why = "no reason given"
		}
		return false, fmt.Sprintf("Mohar daemon refused the request (%d: %s); denying", status, why)
	}
	reason := func(what string) string {
		if seq, ok := answer["receipt_seq"].(float64); ok {
			return fmt.Sprintf("Mohar: %s (receipt %.0f)", what, seq)
		}
		return "Mohar: " + what
	}
	field := func(obj, key string) any {
		m, _ := answer[obj].(map[string]any)
		return m[key]
	}
	var why string
	switch answer["result"] {
	case "allow":
		return true, reason("allowed")
	case "escalate":
		if who := approvers(field("approver", "to")); who != "" {
			why = reason("not earned yet on this capability; waiting for " + who +
				" to approve this exact action, then ask again")
		} else {
			why = reason("not earned yet on this capability, so a person decides; " +
				"this plugin can't ask anyone, so the call was not made")
		}
	case "deny":
		gateWhy, _ := answer["reason"].(string)
		switch {
		case approvers(answer["timed_out"]) != "":
			why = reason("nobody answered in time, the last to be asked was " +
				approvers(answer["timed_out"]) + "; asking again starts over")
		case approvers(field("held", "to")) != "":
			wait, ok := field("held", "retry_after").(float64)
			if !ok {
				wait = 3600
			}
			why = reason(fmt.Sprintf("%s can't take more requests this hour; ask again in about %d min",
				approvers(field("held", "to")), (int(wait)+59)/60))
		case gateWhy != "":
			why = reason("refused by a gate: " + gateWhy)
		default:
			why = reason("denied")
		}
	default:
		why = reason("unexpected answer from the daemon; denying")
	}
	if field("remediation", "overdue") == true {
		why += "; its remediation plan is overdue and needs a person to extend it"
	}
	return false, why
}

// outcome records a host outcome. It can't undo anything, so a failure only goes to stderr.
func (d *daemon) outcome(req map[string]any) {
	status, answer, err := d.post("/v1/outcome", req)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("%d: %v", status, answer["error"])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "mohar: could not record the outcome of %v: %v\n", req["call_id"], err)
	}
}
