package moharadk

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

// FuzzCanonical feeds arbitrary JSON through the canonical writer. Whatever it accepts must come out
// as valid JSON that writes back to the same bytes, and nothing may panic.
func FuzzCanonical(f *testing.F) {
	raw, err := os.ReadFile("testdata/args-sha256.json")
	if err != nil {
		f.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Args json.RawMessage `json:"args"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		f.Fatal(err)
	}
	for _, c := range file.Cases {
		f.Add([]byte(c.Args))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		dec := json.NewDecoder(bytes.NewReader(in))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) != nil {
			return
		}
		first, err := write(v)
		if err != nil {
			return
		}
		dec = json.NewDecoder(bytes.NewReader([]byte(first)))
		dec.UseNumber()
		var again any
		if err := dec.Decode(&again); err != nil {
			t.Fatalf("wrote invalid JSON %q from %q: %v", first, in, err)
		}
		second, err := write(again)
		if err != nil || second != first {
			t.Fatalf("not stable: %q then %q (%v)", first, second, err)
		}
	})
}
