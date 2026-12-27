package run

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

const head = `# Settings of mcplibrary check. All of it: https://github.com/UnlistedRnD/mcplibrary-check#settings
targets: [claude, chatgpt, quality]
fail_on: required            # or: breaking, advice, never

# An exception needs a reason, and the result lists it.
# ignore:
#   - check: tokens_one
#     tool: name_of_the_tool
#     reason: why it is right as it is

# Every call below is switched off. Read it, fill in what is empty, and remove the line "run: false".
# Write secrets as ${NAME}; they come from the environment and are blacked out in all output.
`

// Propose writes a first settings file for the tools of a server. Nothing in it calls a tool before the maker has changed it.
// All names and values come from a stranger, so each is written as JSON, which cannot begin a new line.
func Propose(tools []check.Tool) []byte {
	var b, changing strings.Builder
	b.WriteString(head)
	n := 0
	for _, t := range tools {
		if !t.OnlyReads() {
			if t.Name != "" {
				fmt.Fprintf(&changing, "#   %s\n", check.Clean(t.Name, 100))
			}
			continue
		}
		if n++; n == 1 {
			b.WriteString("tests:\n")
		}
		propose(&b, t)
	}
	if n == 0 {
		b.WriteString("tests: []\n\n# No tool says that it only reads (readOnlyHint), and is called like that, so there is no proposal.\n")
	}
	if changing.Len() > 0 {
		b.WriteString("\n# These tools change data or do not say that they only read. Write a test only with data that may be lost:\n" + changing.String())
	}
	return []byte(b.String())
}

type field struct {
	Type        any    `json:"type"`
	Description string `json:"description"`
	Default     any    `json:"default"`
	Example     any    `json:"example"`
	Examples    []any  `json:"examples"`
	Enum        []any  `json:"enum"`
	Const       any    `json:"const"`
}

func (f field) value() any {
	switch {
	case f.Const != nil:
		return f.Const
	case len(f.Examples) > 0:
		return f.Examples[0]
	case f.Example != nil:
		return f.Example
	case f.Default != nil:
		return f.Default
	case len(f.Enum) > 0:
		return f.Enum[0]
	}
	return nil
}

var searchInputs = []string{"query", "q", "search", "term", "keyword", "text", "name"}

func propose(b *strings.Builder, t check.Tool) {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	_ = check.Unmarshal(t.Input, &s)
	with := map[string]any{}
	var gaps []string
	search := ""
	for name, raw := range s.Properties {
		var f field
		_ = check.Unmarshal(raw, &f)
		if f.Type == "string" && f.Enum == nil && slices.Contains(searchInputs, strings.ToLower(name)) && (search == "" || name < search) {
			search = name
		}
		v := f.value()
		switch needed := slices.Contains(s.Required, name); {
		case v != nil && (needed || len(f.Examples) > 0):
			with[name] = v
		case needed:
			with[name] = nil
			gaps = append(gaps, strings.TrimSuffix(check.Clean(name, 64)+": "+check.Clean(f.Description, 80), ": "))
		}
	}
	slices.Sort(gaps)
	call := inline(t.Name)
	fmt.Fprintf(b, "  - call: %s\n    run: false\n    with: %s\n", call, inline(with))
	for _, g := range gaps {
		fmt.Fprintf(b, "    # fill in %s\n", g)
	}
	b.WriteString("    expect: { under_ms: 5000, under_tokens: 10000 }   # a long answer should say how to get the rest\n")
	if len(s.Required) > 0 {
		fmt.Fprintf(b, "  - call: %s\n    name: %s\n    run: false\n    with: {}\n    expect: { error: true, contains: %s }\n",
			call, inline(t.Name+" says which input is missing"), inline(slices.Min(s.Required)))
	}
	if search != "" {
		none := map[string]any{}
		for k, v := range with {
			none[k] = v
		}
		none[search] = "zzzz-nothing-has-this-name"
		fmt.Fprintf(b, "  - call: %s\n    name: %s\n    run: false\n    with: %s\n    expect: { contains: \"\" }   # fill in how it says that nothing was found\n",
			call, inline(t.Name+" says when nothing is found"), inline(none))
	}
}

// inline writes a value as JSON in one line. YAML reads it as the same value. A $ of a stranger must not name a variable of the environment,
// also not after the characters are gone that YAML does not take.
func inline(v any) string {
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if e.Encode(v) != nil {
		return "null"
	}
	s := strings.Map(func(r rune) rune {
		if r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0xfeff {
			return -1
		}
		return r
	}, strings.TrimSpace(out.String()))
	return strings.ReplaceAll(s, "${", "$ {")
}
