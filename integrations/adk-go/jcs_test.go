package moharadk

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

type vector struct {
	Name   string          `json:"name"`
	Args   json.RawMessage `json:"args"`
	SHA256 *string         `json:"sha256"`
}

func readVectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/args-sha256.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []vector `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) < 10 {
		t.Fatalf("only %d vectors", len(file.Cases))
	}
	return file.Cases
}

// The Rust hook checks the same file, so a call hashes the same whichever adapter sends it.
func TestVectorsMatchTheRustHook(t *testing.T) {
	for _, v := range readVectors(t) {
		// As ADK hands arguments over (numbers as float64), and with the number text kept.
		var floats map[string]any
		if err := json.Unmarshal(v.Args, &floats); err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(v.Args))
		dec.UseNumber()
		var numbers map[string]any
		if err := dec.Decode(&numbers); err != nil {
			t.Fatal(err)
		}
		for form, args := range map[string]map[string]any{"float64": floats, "json.Number": numbers} {
			got, err := argsSHA256(args)
			switch {
			case v.SHA256 == nil && err == nil:
				t.Errorf("%s (%s): hashed to %s, want a refusal", v.Name, form, got)
			case v.SHA256 != nil && err != nil:
				t.Errorf("%s (%s): refused (%v), want %s", v.Name, form, err, *v.SHA256)
			case v.SHA256 != nil && got != *v.SHA256:
				t.Errorf("%s (%s): got %s, want %s", v.Name, form, got, *v.SHA256)
			}
		}
	}
}

func write(v any) (string, error) {
	var b strings.Builder
	err := canonical(&b, v)
	return b.String(), err
}

func TestNumbersAreWrittenAsECMAScriptDoes(t *testing.T) {
	for _, c := range []struct {
		in   float64
		want string
	}{
		{0, "0"},
		{math.Copysign(0, -1), "0"},
		{1, "1"},
		{-1, "-1"},
		{0.5, "0.5"},
		{100, "100"},
		{123.456, "123.456"},
		{1e15, "1000000000000000"},
		{9007199254740991, "9007199254740991"},
		{0.000001, "0.000001"},
		{0.0000015, "0.0000015"},
		{1e-7, "1e-7"},
		{-1.5e-7, "-1.5e-7"},
		{1.23e-18, "1.23e-18"},
		{5e-324, "5e-324"},
	} {
		got, err := write(c.in)
		if err != nil || got != c.want {
			t.Errorf("%v: got %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestGoValuesHashAsTheirJSON(t *testing.T) {
	ok := []struct {
		in   any
		want string
	}{
		{map[string]any{"b": int(2), "a": int64(-3)}, `{"a":-3,"b":2}`},
		{map[string]any{"ab": 1, "a": 2, "": 3}, `{"":3,"a":2,"ab":1}`},
		{[]any{int8(1), int16(2), int32(3), uint8(4), uint16(5), uint32(6), uint(7), uint64(8)}, `[1,2,3,4,5,6,7,8]`},
		{float32(0.5), `0.5`},
		{int64(maxExact), `9007199254740991`},
		{int64(-maxExact), `-9007199254740991`},
		{uint64(maxExact), `9007199254740991`},
		{json.Number("1E2"), `100`},
		{"\x01 ", `"\u0001` + " " + `"`},
	}
	for _, c := range ok {
		got, err := write(c.in)
		if err != nil || got != c.want {
			t.Errorf("%#v: got %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	refused := []any{
		int64(maxExact + 1),
		int64(-maxExact - 1),
		uint64(maxExact + 1),
		uint(maxExact + 1),
		math.NaN(),
		math.Inf(1),
		json.Number("nope"),
		"bad \xff byte",
		map[string]any{"bad \xff": 1},
		[]string{"typed slices are not guessed at"},
		[]any{1, uint64(1 << 60)},
		map[string]any{"a": map[string]any{"b": int64(1) << 60}},
	}
	for _, in := range refused {
		if got, err := write(in); err == nil {
			t.Errorf("%#v: wrote %q, want a refusal", in, got)
		}
	}
}

// Two values that differ only in bytes Go's JSON encoder would replace must not share a hash.
func TestInvalidUTF8IsRefusedRatherThanReplaced(t *testing.T) {
	for _, args := range []map[string]any{{"s": "a\xffb"}, {"s": "a\xfeb"}} {
		if _, err := argsSHA256(args); err == nil {
			t.Errorf("%q hashed", args["s"])
		}
	}
}

func TestEvidenceAlwaysHashes(t *testing.T) {
	exact := evidenceSHA256(map[string]any{"ok": true})
	want, _ := argsSHA256(map[string]any{"ok": true})
	if exact != want {
		t.Errorf("canonical evidence: %s, want %s", exact, want)
	}
	// Past the exact range: plain JSON, and still told apart.
	a := evidenceSHA256(map[string]any{"id": uint64(1 << 60)})
	b := evidenceSHA256(map[string]any{"id": uint64(1<<60 + 1)})
	if a == b || len(a) != 64 {
		t.Errorf("large results: %s and %s", a, b)
	}
	// Not JSON at all.
	if got := evidenceSHA256(map[string]any{"f": func() {}}); len(got) != 64 {
		t.Errorf("unencodable result: %q", got)
	}
}
