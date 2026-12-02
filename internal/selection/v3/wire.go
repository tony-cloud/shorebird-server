// Package v3 verifies the byte-preserving selection protocol used by hardened releases.
package v3

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Object = map[string]any
type Error string

func (e Error) Error() string { return string(e) }

const (
	Control        = 256 << 10
	Device         = 8 << 10
	Admission      = 4 << 20
	TrustLimit     = 32 << 10
	PackageLimit   = 2 << 30
	TransportLimit = 128 << 20
	NativeDefault  = 512 << 20
)

func require(ok bool, code Error) {
	if !ok {
		panic(code)
	}
}

// Only protocol refusals unwind nested parsers. Programming errors still propagate.
func checked[T any](f func() T) (value T, err error) {
	defer func() {
		if ex := recover(); ex != nil {
			if e, ok := ex.(Error); ok {
				err = e
			} else {
				panic(ex)
			}
		}
	}()
	return f(), nil
}
func Hash(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func number(v any) int64 {
	var s string
	switch n := v.(type) {
	case string:
		s = n
	case json.Number:
		s = n.String()
	default:
		panic(Error("malformed"))
	}
	i, e := strconv.ParseInt(s, 10, 64)
	require(e == nil, "malformed")
	return i
}
func pick(v Object, names ...string) Object {
	r := Object{}
	for _, n := range names {
		r[n] = v[n]
	}
	return r
}
func eq(a, b any) bool       { return reflect.DeepEqual(a, b) }
func decimal(n int64) string { return strconv.FormatInt(n, 10) }

func Canonical(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	// encoding/json still escapes the two JavaScript line separators. Only
	// replace an actual escape, leaving a quoted backslash and literal u2028 intact.
	raw := bytes.TrimSuffix(b.Bytes(), []byte{'\n'})
	var out bytes.Buffer
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			if bytes.HasPrefix(raw[i:], []byte(`\u2028`)) {
				out.WriteRune('\u2028')
				i += 5
				continue
			}
			if bytes.HasPrefix(raw[i:], []byte(`\u2029`)) {
				out.WriteRune('\u2029')
				i += 5
				continue
			}
			out.WriteByte(raw[i])
			i++
		}
		out.WriteByte(raw[i])
	}
	return out.Bytes()
}
func TargetID(release, target Object) string {
	return Hash(Canonical(Object{"release": release, "target": target}))
}
func GrantDigest(grant Object) string {
	return Hash(append([]byte("open-shorebird.selection-grant.v3:"), Canonical(grant)...))
}
func unbase(text string, max int, exact int, enc *base64.Encoding) []byte {
	require(len(text) <= enc.EncodedLen(max), "malformed")
	raw, e := enc.Strict().DecodeString(text)
	require(e == nil && len(raw) <= max && (exact < 0 || len(raw) == exact) && enc.EncodeToString(raw) == text, "malformed")
	return raw
}

func validEscapes(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		n, e := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if e != nil {
			return false
		}
		i += 4
		if n < 0xd800 || n > 0xdfff {
			continue
		}
		if n > 0xdbff || i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
			return false
		}
		n, e = strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
		if e != nil || n < 0xdc00 || n > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}

var integer = regexp.MustCompile(`^(0|[1-9][0-9]*|-[1-9][0-9]*)$`)

func parse(raw []byte, limit int, canonical bool) any {
	require(len(raw) <= limit && utf8.Valid(raw) && validEscapes(raw), "malformed")
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var next func(int) any
	next = func(depth int) any {
		t, err := d.Token()
		require(err == nil, "malformed")
		switch x := t.(type) {
		case json.Delim:
			require(depth < 16, "malformed")
			switch x {
			case '{':
				m := Object{}
				for d.More() {
					k := next(depth + 1)
					s, ok := k.(string)
					require(ok, "malformed")
					_, dupe := m[s]
					require(!dupe, "malformed")
					m[s] = next(depth + 1)
				}
				end, e := d.Token()
				require(e == nil && end == json.Delim('}'), "malformed")
				return m
			case '[':
				a := []any{}
				for d.More() {
					a = append(a, next(depth+1))
				}
				end, e := d.Token()
				require(e == nil && end == json.Delim(']'), "malformed")
				return a
			}
			panic(Error("malformed"))
		case string:
			require(strings.IndexFunc(x, func(r rune) bool { return r <= 31 || r == 127 }) == -1, "malformed")
		case json.Number:
			require(integer.MatchString(string(x)), "malformed")
		}
		return t
	}
	value := next(0)
	_, e := d.Token()
	require(e == io.EOF, "malformed")
	require(!canonical || bytes.Equal(raw, Canonical(value)), "malformed")
	return value
}

//go:embed schema/*.json
var schemas embed.FS

type shape struct {
	Type                                              string
	Ref                                               string `json:"$ref"`
	Const                                             json.RawMessage
	Enum                                              []string
	AnyOf                                             []shape
	Items                                             *shape
	MinItems, MaxItems, MinLength, MaxLength, Minimum int
	UniqueItems                                       bool
	Pattern                                           string
	Fields                                            map[string]shape `json:"properties"`
	Required                                          []string
	Defs                                              map[string]shape `json:"$defs"`
}

var docs = map[string]shape{}
var patterns = map[string]*regexp.Regexp{}

func init() {
	files, e := schemas.ReadDir("schema")
	if e != nil {
		panic(e)
	}
	for _, file := range files {
		raw, _ := schemas.ReadFile("schema/" + file.Name())
		var s shape
		if e := json.Unmarshal(raw, &s); e != nil {
			panic(e)
		}
		docs[file.Name()] = s
		indexPatterns(s)
	}
}
func indexPatterns(s shape) {
	if s.Pattern != "" {
		pattern := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(s.Pattern, `\u0000`, `\x00`), `\u001F`, `\x1f`), `\u007F`, `\x7f`)
		patterns[s.Pattern] = regexp.MustCompile(pattern)
	}
	for _, a := range s.AnyOf {
		indexPatterns(a)
	}
	for _, a := range s.Fields {
		indexPatterns(a)
	}
	for _, a := range s.Defs {
		indexPatterns(a)
	}
	if s.Items != nil {
		indexPatterns(*s.Items)
	}
}
func shapeOK(s shape, doc shape, v any) bool {
	if s.Ref != "" {
		ref := strings.Split(s.Ref, "#/$defs/")
		if ref[0] != "" {
			var ok bool
			doc, ok = docs[ref[0]]
			if !ok {
				return false
			}
		}
		if len(ref) == 1 {
			return shapeOK(doc, doc, v)
		}
		sub, ok := doc.Defs[ref[1]]
		return ok && shapeOK(sub, doc, v)
	}
	if s.Const != nil {
		return bytes.Equal(Canonical(v), s.Const)
	}
	if len(s.Enum) > 0 {
		for _, x := range s.Enum {
			if v == x {
				return true
			}
		}
		return false
	}
	if len(s.AnyOf) > 0 {
		for _, x := range s.AnyOf {
			if shapeOK(x, doc, v) {
				return true
			}
		}
		return false
	}
	switch s.Type {
	case "null":
		return v == nil
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return false
		}
		i, e := n.Int64()
		return e == nil && i >= int64(s.Minimum)
	case "string":
		x, ok := v.(string)
		return ok && len(x) >= s.MinLength && (s.MaxLength == 0 || len(x) <= s.MaxLength) && (s.Pattern == "" || patterns[s.Pattern].MatchString(x))
	case "array":
		a, ok := v.([]any)
		if !ok || len(a) < s.MinItems || s.MaxItems > 0 && len(a) > s.MaxItems {
			return false
		}
		seen := map[string]bool{}
		for _, item := range a {
			if !shapeOK(*s.Items, doc, item) {
				return false
			}
			if s.UniqueItems {
				k := string(Canonical(item))
				if seen[k] {
					return false
				}
				seen[k] = true
			}
		}
		return true
	case "object":
		m, ok := v.(Object)
		if !ok {
			return false
		}
		for _, k := range s.Required {
			if _, ok := m[k]; !ok {
				return false
			}
		}
		for k, v := range m {
			field, ok := s.Fields[k]
			if !ok || !shapeOK(field, doc, v) {
				return false
			}
		}
		return true
	}
	return false
}
func wireShape(kind string, v any) {
	doc := docs["selection-v3-wire.schema.json"]
	s, ok := doc.Defs[kind]
	require(ok && shapeOK(s, doc, v), "malformed")
}

// DecodeObject checks duplicate names, string encoding and nesting before a
// caller applies the schema for a local service document.
func DecodeObject(raw []byte, limit int) (Object, error) {
	return checked(func() Object { x, ok := parse(raw, limit, false).(Object); require(ok, "malformed"); return x })
}

func Parse(kind string, raw []byte, limit int) (Object, error) {
	return checked(func() Object {
		v := parse(raw, limit, false)
		wireShape(kind, v)
		o := v.(Object)
		semantics(kind, o)
		return o
	})
}
func objects(v any) []Object {
	a := v.([]any)
	r := make([]Object, len(a))
	for i, x := range a {
		r[i] = x.(Object)
	}
	return r
}
func sortedUnique(a []string) bool { return sort.StringsAreSorted(a) && !hasDuplicate(a) }
func hasDuplicate(a []string) bool {
	seen := map[string]bool{}
	for _, x := range a {
		if seen[x] {
			return true
		}
		seen[x] = true
	}
	return false
}
func words(v any) []string {
	a := v.([]any)
	r := make([]string, len(a))
	for i, x := range a {
		r[i] = x.(string)
	}
	return r
}
func validURLRune(r rune) bool { return unicode.IsSpace(r) || r == '\\' || r == '#' }

func WireSchema() []byte {
	raw, err := schemas.ReadFile("schema/selection-v3-wire.schema.json")
	if err != nil {
		panic(err)
	}
	return raw
}
