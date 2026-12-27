// Package run reads mcplibrary.yaml and makes the calls a maker wrote down there. It is the only package that calls tools of a server.
package run

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/rules"
	"github.com/UnlistedRnD/mcplibrary-check/rules/program"
)

// File is the name of the settings.
const File = "mcplibrary.yaml"

// Config is the content of mcplibrary.yaml.
type Config struct {
	Targets []check.Target    `yaml:"targets"`
	FailOn  string            `yaml:"fail_on"`
	Env     map[string]string `yaml:"env"`
	Logins  []string          `yaml:"logins"`
	Ignore  []Ignore          `yaml:"ignore"`
	Tests   []Test            `yaml:"tests"`

	// Set are the values of Env as they are written, before variables are filled in.
	Set map[string]string `yaml:"-"`
	// Secrets are the values that came from the environment, without plain words and numbers. They are blacked out everywhere.
	Secrets []string `yaml:"-"`
	// Sent names the variables whose values go to the server in a call.
	Sent []string `yaml:"-"`
}

// Ignore is an exception. Without a tool it holds for all.
type Ignore struct {
	Check  string `yaml:"check" json:"check"`
	Tool   string `yaml:"tool" json:"tool,omitempty"`
	Reason string `yaml:"reason" json:"reason"`
}

// Test is one call and what it should answer.
type Test struct {
	Name  string `yaml:"name"`
	Call  string `yaml:"call"`
	With  Args   `yaml:"with"`
	Login string `yaml:"login"`
	// Run is false until the maker has read a proposed call.
	Run    *bool  `yaml:"run"`
	Expect Expect `yaml:"expect"`
	// Written are the values of the call as JSON, with the names of variables instead of their values.
	Written string `yaml:"-"`
}

// Args are the values of a call.
type Args map[string]any

// UnmarshalYAML keeps a date as it is written. YAML would make a point in time of it, and the server would get another text.
func (a *Args) UnmarshalYAML(n *yaml.Node) error {
	var keep func(n *yaml.Node)
	keep = func(n *yaml.Node) {
		if n.ShortTag() == "!!timestamp" {
			n.Tag = "!!str"
		}
		for _, c := range n.Content {
			keep(c)
		}
	}
	keep(n)
	return n.Decode((*map[string]any)(a))
}

// Expect is what an answer must be like. What is not named is not looked at.
type Expect struct {
	Contains    string `yaml:"contains"`
	Error       *bool  `yaml:"error"`
	UnderMS     int    `yaml:"under_ms"`
	UnderTokens int    `yaml:"under_tokens"`
}

// Title is how the test is called in the output.
func (t Test) Title() string {
	if t.Name != "" {
		return t.Name
	}
	return t.Call
}

// FailOn holds the values of fail_on.
var FailOn = []string{"required", "breaking", "advice", "never"}

var loginName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)

const (
	maxFile = 256 << 10
	maxKeys = 1000
)

// plain refuses what would take the reader minutes and gigabytes: it compares each key of a mapping with all others, keeps a message for each
// equal pair, and reads an anchor again wherever it is used. A list or mapping as a key has no value, so two of them are equal to it.
func plain(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fmt.Errorf("%s: line %d has an anchor (& or *). Write the values out", File, n.Line)
	}
	if n.Kind == yaml.MappingNode {
		if len(n.Content) > 2*maxKeys {
			return fmt.Errorf("%s: line %d has more than %d names in one place", File, n.Line, maxKeys)
		}
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if seen[key.Value] {
				return fmt.Errorf("%s: line %d has %q a second time", File, key.Line, check.Clean(key.Value, 100))
			}
			seen[key.Value] = true
		}
	}
	for _, c := range n.Content {
		if err := plain(c); err != nil {
			return err
		}
	}
	return nil
}

var unknownField = regexp.MustCompile(`line (\d+): field (.+) not found in type run\.(\w+)`)

// first cuts an error of the reader, which has a line for each wrong field, to its first ones.
func first(err error) error {
	if m := unknownField.FindStringSubmatch(err.Error()); m != nil {
		return fmt.Errorf("%s: line %s: there is no setting called %s. There are %s", File, m[1], check.Clean(m[2], 100), map[string]string{
			"Config": "targets, fail_on, ignore, env, logins, tests", "Ignore": "check, tool, reason",
			"Test": "call, name, with, login, run, expect", "Expect": "contains, error, under_ms, under_tokens"}[m[3]])
	}
	return fmt.Errorf("%s: %s", File, check.Clean(err.Error(), 250))
}

// Parse reads the settings. lookup finds a variable of the environment.
func Parse(b []byte, lookup func(string) (string, bool)) (Config, error) {
	var c Config
	if len(b) > maxFile {
		return c, fmt.Errorf("%s: the file is larger than %d KB", File, maxFile>>10)
	}
	var whole yaml.Node
	if err := yaml.Unmarshal(b, &whole); err != nil {
		return c, first(err)
	}
	if err := plain(&whole); err != nil {
		return c, err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return c, first(err)
	}
	for _, t := range c.Targets {
		if !slices.Contains([]check.Target{check.Claude, check.ChatGPT, check.Quality}, t) {
			return c, fmt.Errorf("%s: the target %q does not exist. There are claude, chatgpt and quality", File, t)
		}
	}
	if c.FailOn != "" && !slices.Contains(FailOn, c.FailOn) {
		return c, fmt.Errorf("%s: fail_on can be %s", File, strings.Join(FailOn, ", "))
	}
	for _, l := range c.Logins {
		if !loginName.MatchString(l) {
			return c, fmt.Errorf("%s: the login %q needs a name of small letters, digits and _", File, l)
		}
	}
	for _, i := range c.Ignore {
		if strings.TrimSpace(i.Reason) == "" {
			return c, fmt.Errorf("%s: the exception for %q needs a reason", File, i.Check)
		}
		_, website := rules.Get(i.Check)
		_, ours := program.Get(i.Check)
		if !website && !ours {
			return c, fmt.Errorf("%s: there is no check called %q", File, i.Check)
		}
	}
	for i, t := range c.Tests {
		if t.Call == "" {
			return c, fmt.Errorf("%s: test %d names no tool in call", File, i+1)
		}
		written, err := json.Marshal(t.With)
		if err != nil {
			return c, fmt.Errorf("%s: the values in with of test %d cannot be sent as JSON: names have to be texts and numbers cannot be endless", File, i+1)
		}
		for _, name := range slices.Sorted(maps.Keys(t.With)) {
			if t.With[name] == nil && t.Active() { // a proposal that nobody filled in
				return c, fmt.Errorf("%s: test %d has no value for %q. Fill it in, or take it out", File, i+1, check.Clean(name, 100))
			}
		}
		if t.With != nil {
			c.Tests[i].Written = string(written)
		}
		if t.Login != "" && !slices.Contains(c.Logins, t.Login) {
			return c, fmt.Errorf("%s: test %d names the login %q, which is not in logins", File, i+1, t.Login)
		}
	}
	x := expander{lookup: lookup}
	c.Set = maps.Clone(c.Env)
	for k, v := range c.Env {
		x.key = k
		if c.Env[k] = x.text(v); c.Env[k] == v && Secret(k, v) {
			x.found = append(x.found, v)
		}
	}
	for i := range c.Tests {
		if !c.Tests[i].Active() {
			continue
		}
		x.names = nil
		for k, v := range c.Tests[i].With {
			x.key = k
			c.Tests[i].With[k] = x.value(v)
		}
		c.Sent = append(c.Sent, x.names...)
		x.key = ""
		c.Tests[i].Expect.Contains = x.text(c.Tests[i].Expect.Contains)
	}
	c.Secrets = x.found
	slices.Sort(c.Sent)
	c.Sent = slices.Compact(c.Sent)
	if x.missing != nil {
		slices.Sort(x.missing)
		return c, fmt.Errorf("%s: the environment has no %s", File, check.Clean(strings.Join(slices.Compact(x.missing), ", "), 250))
	}
	return c, nil
}

var (
	secretName = regexp.MustCompile(`(?i)key|token|secret|pass|phrase|pwd|psw|pw$|_pw|auth|cred|pin|code|salt|private|session|cookie`)
	ordinary   = regexp.MustCompile(`^([A-Za-z]{1,12}|[0-9.]{1,10})$`)
	yesOrNo    = regexp.MustCompile(`(?i)^(true|false|yes|no|on|off|none|null)$`)
)

// Secret says that the value of a variable must not be seen. Only a plain word or number, such as production or 8080, may be shown,
// and only when the name of its variable does not sound like a secret.
func Secret(name, value string) bool {
	return !yesOrNo.MatchString(value) && (secretName.MatchString(name) || !ordinary.MatchString(value))
}

// Active says that the maker has switched the call on.
func (t Test) Active() bool { return t.Run == nil || *t.Run }

type expander struct {
	lookup         func(string) (string, bool)
	found, missing []string
	names          []string // of what was found
	key            string   // what the text is for
}

var variable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func (x *expander) text(s string) string {
	return variable.ReplaceAllStringFunc(s, func(m string) string {
		name := m[2 : len(m)-1]
		v, ok := x.lookup(name)
		if !ok {
			x.missing = append(x.missing, name)
			return ""
		}
		x.names = append(x.names, name)
		if Secret(name+" "+x.key, v) {
			x.found = append(x.found, v)
		}
		return v
	})
}

func (x *expander) value(v any) any {
	switch v := v.(type) {
	case string:
		return x.text(v)
	case []any:
		for i := range v {
			v[i] = x.value(v[i])
		}
	case map[string]any:
		for k := range v {
			v[k] = x.value(v[k])
		}
	}
	return v
}
