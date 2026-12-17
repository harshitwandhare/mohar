package moharadk

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxExact is the largest integer RFC 8785 can tell from its neighbours: it writes every number as
// a 64-bit float, and 2^53 and 2^53 + 1 are the same float. The Rust hook refuses the same range.
const maxExact = 1<<53 - 1

// argsSHA256 is the SHA-256 of the RFC 8785 form of a call's arguments, matching
// `hook::args_sha256` in the Rust CLI. An approval is bound to this hash, so arguments that would
// share a hash with a different call are an error and the caller denies.
func argsSHA256(args map[string]any) (string, error) {
	var b strings.Builder
	if err := canonical(&b, args); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:]), nil
}

// evidenceSHA256 hashes what a tool gave back. Nothing is approved by this hash and the tool has
// already run, so a result that has no exact canonical form is hashed as plain JSON (Go writes map
// keys sorted), and one that isn't JSON at all by its printed form.
func evidenceSHA256(v any) string {
	var b strings.Builder
	if err := canonical(&b, v); err == nil {
		return sha(b.String())
	}
	if raw, err := json.Marshal(v); err == nil {
		return sha(string(raw))
	}
	return sha(fmt.Sprintf("%#v", v))
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// canonical writes v in RFC 8785 form. It takes the shapes decoded JSON has in Go (maps with string
// keys, slices of any, strings, bools, nil, float64 or json.Number) and Go integers. Anything else
// is refused, because two different values must never write the same bytes.
func canonical(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case string:
		return writeString(b, t)
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil {
			return fmt.Errorf("can't read the number %q", string(t))
		}
		return writeFloat(b, f)
	case float64:
		return writeFloat(b, t)
	case float32:
		return writeFloat(b, float64(t))
	case int:
		return writeInt(b, int64(t))
	case int8:
		return writeInt(b, int64(t))
	case int16:
		return writeInt(b, int64(t))
	case int32:
		return writeInt(b, int64(t))
	case int64:
		return writeInt(b, t)
	case uint8:
		return writeInt(b, int64(t))
	case uint16:
		return writeInt(b, int64(t))
	case uint32:
		return writeInt(b, int64(t))
	case uint:
		return writeUint(b, uint64(t))
	case uint64:
		return writeUint(b, t)
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		// RFC 8785 sorts names by their UTF-16 code units, which differs from Go's byte order for
		// characters past U+FFFF.
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := canonical(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("can't write an argument of type %T as canonical JSON", v)
	}
	return nil
}

func lessUTF16(a, b string) bool {
	x, y := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

func tooLarge() error {
	return fmt.Errorf("can't tell this call from a similar one: its arguments hold a number past " +
		"9007199254740991 (2^53 - 1), which canonical JSON rounds. Send it as a string")
}

func writeInt(b *strings.Builder, n int64) error {
	if n > maxExact || n < -maxExact {
		return tooLarge()
	}
	b.WriteString(strconv.FormatInt(n, 10))
	return nil
}

func writeUint(b *strings.Builder, n uint64) error {
	if n > maxExact {
		return tooLarge()
	}
	b.WriteString(strconv.FormatUint(n, 10))
	return nil
}

// writeFloat writes a number the way ECMAScript's Number.prototype.toString does, which is what
// RFC 8785 asks for.
func writeFloat(b *strings.Builder, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("can't write %v as JSON", f)
	}
	if math.Abs(f) > maxExact {
		return tooLarge()
	}
	if f == 0 {
		b.WriteByte('0') // -0 too
		return nil
	}
	if f < 0 {
		b.WriteByte('-')
		f = -f
	}
	// The shortest digits that read back as f, and where the decimal point goes (n).
	mant, exp, _ := strings.Cut(strconv.FormatFloat(f, 'e', -1, 64), "e")
	digits := strings.Replace(mant, ".", "", 1)
	e, _ := strconv.Atoi(exp) // FormatFloat always writes a decimal exponent
	k, n := len(digits), e+1
	switch {
	case k <= n && n <= 21:
		b.WriteString(digits + strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		b.WriteString(digits[:n] + "." + digits[n:])
	case -6 < n && n <= 0:
		b.WriteString("0." + strings.Repeat("0", -n) + digits)
	default:
		// Only numbers below 1e-6 get here: anything at 1e21 or more was refused above.
		b.WriteString(digits[:1])
		if k > 1 {
			b.WriteString("." + digits[1:])
		}
		b.WriteString("e-" + strconv.Itoa(1-n))
	}
	return nil
}

// writeString writes s with the escapes RFC 8785 uses: the two-character forms where JSON has
// them, \u00xx for other control characters, and everything else as it is.
func writeString(b *strings.Builder, s string) error {
	if !utf8.ValidString(s) {
		// Go's JSON encoder would replace the bad bytes, so two different strings could hash alike.
		return fmt.Errorf("an argument holds text that is not valid UTF-8")
	}
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return nil
}
