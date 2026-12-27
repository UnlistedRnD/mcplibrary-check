// Package compare finds what changed between two versions of a server. It uses no network.
package compare

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// File is the name under which a project keeps the tool list of its last release.
const File = "mcp-tools.json"

// Snapshot is what a server offers in one version.
type Snapshot struct {
	Format  int               `json:"format"`
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Scopes  []string          `json:"scopes,omitempty"`
	Tools   []json.RawMessage `json:"tools"`
	Prompts []check.Prompt    `json:"prompts,omitempty"`
}

// ErrFormat means that a file is no snapshot.
var ErrFormat = errors.New("this is not a file of mcplibrary snapshot")

// New makes a snapshot. Tools are sorted by name and their keys by letter, so that only real changes show in a pull request.
// Known keys, and what hide blacks out, are hidden in its texts, because it is meant to be committed.
func New(name, version string, tools []check.Tool, prompts []check.Prompt, scopes []string, hide func(string) string) (Snapshot, error) {
	s := Snapshot{Format: 1, Name: name, Version: version, Scopes: slices.Sorted(slices.Values(scopes)), Tools: []json.RawMessage{}, Prompts: slices.Clone(prompts)}
	sorted := slices.Clone(tools)
	slices.SortStableFunc(sorted, func(a, b check.Tool) int { return strings.Compare(a.Name, b.Name) })
	for _, t := range sorted {
		s.Tools = append(s.Tools, t.Raw)
	}
	slices.SortStableFunc(s.Prompts, func(a, b check.Prompt) int { return strings.Compare(a.Name, b.Name) })
	b, err := marshal(s)
	if err != nil {
		return Snapshot{}, err
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return Snapshot{}, err
	}
	if b, err = marshal(hidden(v, hide)); err != nil {
		return Snapshot{}, err
	}
	var out Snapshot
	return out, check.Unmarshal(b, &out)
}

// hidden changes the texts, never the names of fields.
func hidden(v any, hide func(string) string) any {
	switch v := v.(type) {
	case string:
		return check.HideKeys(hide(v))
	case []any:
		for i := range v {
			v[i] = hidden(v[i], hide)
		}
	case map[string]any:
		for k := range v {
			v[k] = hidden(v[k], hide)
		}
	}
	return v
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return bytes.TrimSpace(b.Bytes()), err
}

// JSON writes the file.
func (s Snapshot) JSON() ([]byte, error) {
	b, err := marshal(s)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

// Read reads a snapshot, or an answer of tools/list.
func Read(b []byte) (Snapshot, error) {
	var s Snapshot
	if err := check.Unmarshal(b, &s); err == nil && s.Format > 1 {
		return Snapshot{}, errors.New("the file comes from a newer mcplibrary")
	} else if err != nil || s.Format == 0 {
		tools, _, err := check.ParseTools(b)
		if err != nil {
			return Snapshot{}, ErrFormat
		}
		return New("", "", tools, nil, nil, func(s string) string { return s })
	}
	return s, nil
}

// List returns the tools as the checks read them.
func (s Snapshot) List() []check.Tool {
	b, err := json.Marshal(s.Tools)
	if err != nil {
		return nil
	}
	tools, _, _ := check.ParseTools(b)
	return tools
}
