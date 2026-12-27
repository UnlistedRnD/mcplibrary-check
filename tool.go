package check

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Tool is one entry of the tool list as ParseTools reads it. Fields of a wrong type count as missing.
type Tool struct {
	Name        string
	Title       string
	Description string
	// The hints are nil when they are not set to true or false.
	ReadOnly    *bool
	Destructive *bool
	OpenWorld   *bool
	Input       json.RawMessage
	Output      json.RawMessage
	// Interface is the address of the interface the tool shows, empty for none.
	Interface string
	// SignIn says that the tool itself declares OAuth.
	SignIn bool
	// Hidden says that only the interface of the server may call the tool. The model never sees it.
	Hidden bool
	// Raw is the whole definition as it was sent.
	Raw json.RawMessage

	// label is the name as evidence. Many lines repeat it, so it is short however long the name is.
	label string
	// Many checks need these, so they are read only once: the inputs, whether required ones are listed, and all texts inside the definitions.
	inputs         []input
	requiredListed bool
	inside         []string
}

type wireTool struct {
	Name         string          `json:"name"`
	Title        string          `json:"title"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema"`
	Annotations  struct {
		Title       string          `json:"title"`
		ReadOnly    json.RawMessage `json:"readOnlyHint"`
		Destructive json.RawMessage `json:"destructiveHint"`
		OpenWorld   json.RawMessage `json:"openWorldHint"`
	} `json:"annotations"`
	SecuritySchemes []scheme `json:"securitySchemes"`
	Meta            struct {
		UI struct {
			ResourceURI string   `json:"resourceUri"`
			Visibility  []string `json:"visibility"`
		} `json:"ui"`
		OldResourceURI  string   `json:"ui/resourceUri"`
		OutputTemplate  string   `json:"openai/outputTemplate"`
		SecuritySchemes []scheme `json:"securitySchemes"`
	} `json:"_meta"`
}

type scheme struct {
	Type string `json:"type"`
}

// ErrNoToolList means that a text is not an answer of tools/list.
var ErrNoToolList = errors.New("this is not an answer of tools/list")

// ErrLargeTool means that already the first tool has more values than are read, or is nested too deeply.
var ErrLargeTool = errors.New("the first tool is too large to read")

// The most that is read of a tool list. The largest real one we know has 1.7 MB.
// The values are counted because each needs far more memory than text: 3 MB of tiny ones took 450 MB.
const (
	MaxTools      = 2000
	MaxToolBytes  = 3 << 20
	MaxToolValues = 50_000
	maxToolDepth  = 200
)

// ParseTools reads a pasted answer of tools/list: the whole JSON-RPC message, its result, or only the list. Lines of an event stream are accepted too.
// It stops after MaxTools tools, MaxToolBytes or MaxToolValues and then says that there are more.
func ParseTools(text []byte) (tools []Tool, more bool, err error) {
	text = bytes.TrimSpace(bytes.TrimPrefix(text, []byte("\ufeff")))
	if bytes.HasPrefix(text, []byte("event:")) || bytes.HasPrefix(text, []byte("data:")) {
		text = eventData(text)
	}
	if bytes.HasPrefix(text, []byte("[")) {
		return toolsOf(text)
	}
	var message struct {
		Tools  json.RawMessage `json:"tools"`
		Result struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if !readable(Unmarshal(text, &message)) {
		return nil, false, ErrNoToolList
	}
	if message.Tools == nil {
		message.Tools = message.Result.Tools
	}
	return toolsOf(message.Tools)
}

func eventData(text []byte) []byte {
	var out []byte
	for line := range bytes.Lines(text) {
		if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			out = append(out, data...)
		}
	}
	return bytes.TrimSpace(out)
}

func toolsOf(list json.RawMessage) (tools []Tool, more bool, err error) {
	if !bytes.HasPrefix(list, []byte("[")) || !json.Valid(list) {
		return nil, false, ErrNoToolList
	}
	list = bytes.ToValidUTF8(list, []byte("\ufffd")) // JSON readers take a broken letter, and a database refuses the whole list
	d := json.NewDecoder(bytes.NewReader(list))
	_, _ = d.Token()
	size, values := 0, 0
	for d.More() {
		if len(tools) == MaxTools || size > MaxToolBytes {
			return tools, true, nil
		}
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return nil, false, ErrNoToolList
		}
		n, depth := measure(raw)
		if values += n; values > MaxToolValues || depth > maxToolDepth {
			if len(tools) == 0 {
				return nil, false, ErrLargeTool
			}
			return tools, true, nil
		}
		size += len(raw)
		tools = append(tools, parseTool(raw))
	}
	return tools, false, nil
}

// Values returns how many values the definition holds.
func (t Tool) Values() int { return Values(t.Raw) }

// Values returns how many values a JSON text holds.
func Values(raw []byte) int {
	n, _ := measure(raw)
	return n
}

// measure counts the values of valid JSON and how deeply they are nested, without decoding them.
func measure(raw []byte) (values, depth int) {
	values = 1
	open, text := 0, false
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case text && c == '\\':
			i++
		case c == '"':
			text = !text
		case text:
		case c == ',':
			values++
		case c == '[' || c == '{':
			values++ // the first one inside; an empty one counts too
			open++
			depth = max(depth, open)
		case c == ']' || c == '}':
			open--
		}
	}
	return values, depth
}

// parseTool leaves a field of a wrong type empty and still reads the rest.
func parseTool(raw json.RawMessage) Tool {
	var w wireTool
	_ = Unmarshal(raw, &w)
	t := Tool{Name: w.Name, label: cmp.Or(tidy(w.Name, maxName), "tool without a name"), Title: w.Title, Description: w.Description, Raw: raw,
		ReadOnly: hint(w.Annotations.ReadOnly), Destructive: hint(w.Annotations.Destructive), OpenWorld: hint(w.Annotations.OpenWorld),
		Input: present(w.InputSchema), Output: present(w.OutputSchema)}
	if strings.TrimSpace(t.Title) == "" {
		t.Title = w.Annotations.Title
	}
	for _, uri := range []string{w.Meta.UI.ResourceURI, w.Meta.OldResourceURI, w.Meta.OutputTemplate} {
		if t.Interface == "" {
			t.Interface = uri
		}
	}
	for _, s := range slices.Concat(w.SecuritySchemes, w.Meta.SecuritySchemes) {
		t.SignIn = t.SignIn || s.Type == "oauth2"
	}
	t.Hidden = len(w.Meta.UI.Visibility) > 0 && !slices.Contains(w.Meta.UI.Visibility, "model")
	t.inputs, t.requiredListed = inputs(t.Input)
	for _, raw := range []json.RawMessage{t.Input, t.Output} {
		if v, err := anyValue(raw); err == nil {
			t.inside = appendTexts(t.inside, v)
		}
	}
	return t
}

// hint reads true or false. Anything else, such as "true" as a text, counts as not set.
func hint(raw json.RawMessage) *bool {
	switch string(raw) {
	case "true":
		return new(true)
	case "false":
		return new(false)
	}
	return nil
}

func present(raw json.RawMessage) json.RawMessage {
	if string(raw) == "null" {
		return nil
	}
	return raw
}

// readable says that JSON was read, perhaps without some fields of a wrong type.
func readable(err error) bool {
	var wrongType *json.UnmarshalTypeError
	return err == nil || errors.As(err, &wrongType)
}

func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }

// input is one property of an input definition.
type input struct {
	name string
	// key is the name in lower case with _ between its words.
	key string
	property
}

type property struct {
	Type             any             `json:"type"`
	Description      string          `json:"description"`
	Enum             []any           `json:"enum"`
	Const            json.RawMessage `json:"const"`
	Ref              string          `json:"$ref"`
	Default          json.RawMessage `json:"default"`
	Minimum          json.RawMessage `json:"minimum"`
	Maximum          json.RawMessage `json:"maximum"`
	ExclusiveMinimum json.RawMessage `json:"exclusiveMinimum"`
	ExclusiveMaximum json.RawMessage `json:"exclusiveMaximum"`
	AnyOf            []property      `json:"anyOf"`
	OneOf            []property      `json:"oneOf"`
}

// is says that the property accepts the type, also as one of several choices.
func (p property) is(kind string) bool {
	switch t := p.Type.(type) {
	case string:
		return t == kind
	case []any:
		return slices.Contains(t, any(kind))
	}
	return slices.ContainsFunc(p.choices(), func(c property) bool { return c.is(kind) })
}

func (p property) choices() []property { return slices.Concat(p.AnyOf, p.OneOf) }

func (p property) fixed() bool {
	return p.Enum != nil || p.Const != nil || p.Ref != "" || slices.ContainsFunc(p.choices(), property.fixed)
}

func (p property) limited() bool {
	return slices.ContainsFunc([]json.RawMessage{p.Minimum, p.Maximum, p.ExclusiveMinimum, p.ExclusiveMaximum}, bound) ||
		slices.ContainsFunc(p.choices(), property.limited)
}

// bound says that a limit is one. The largest whole number of JavaScript is what libraries such as Zod write when there is no limit.
func bound(raw json.RawMessage) bool {
	const largest = 1<<53 - 1
	n, err := strconv.ParseFloat(string(raw), 64)
	return raw != nil && (err != nil || math.Abs(n) < largest)
}

// inputs returns the properties of an input definition sorted by name, and whether required inputs are listed.
func inputs(definition json.RawMessage) (list []input, requiredListed bool) {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   json.RawMessage            `json:"required"`
	}
	_ = Unmarshal(definition, &s)
	for name, raw := range s.Properties {
		in := input{name: name, key: joined(name)}
		_ = Unmarshal(raw, &in.property)
		list = append(list, in)
	}
	slices.SortFunc(list, func(a, b input) int { return strings.Compare(a.name, b.name) })
	return list, s.Required != nil
}

// maxLooked is how many definitions, choices and fields of one tool are looked at for a description. References can make a small definition endless.
const maxLooked = 20_000

// undescribed returns the inputs without a description. An object without one is fine when its fields are described; otherwise those fields are named.
func (t Tool) undescribed() (out []string) {
	v, _ := anyValue(t.Input)
	top, _ := v.(map[string]any)
	left := maxLooked
	pay := func(n int) bool {
		left -= n
		return left >= 0
	}
	// about follows a reference inside the definition.
	about := func(v any) map[string]any {
		d, _ := v.(map[string]any)
		ref, _ := d["$ref"].(string)
		for _, place := range []string{"$defs", "definitions"} {
			if name, ok := strings.CutPrefix(ref, "#/"+place+"/"); ok {
				named, _ := top[place].(map[string]any)
				if found, _ := named[name].(map[string]any); found != nil && pay(len(found)+len(d)) {
					found = maps.Clone(found)
					maps.Copy(found, d)
					return found
				}
			}
		}
		return d
	}
	var look func(path string, v any, deeper int)
	look = func(path string, v any, deeper int) {
		if !pay(1) {
			return
		}
		d := about(v)
		if s, _ := d["description"].(string); strings.TrimSpace(s) != "" {
			return
		}
		inside := map[string]any{}
		choices := []any{d, d["items"]}
		for _, word := range []string{"anyOf", "oneOf", "allOf"} {
			more, _ := d[word].([]any)
			choices = append(choices, more...)
		}
		for _, c := range choices {
			properties, _ := about(c)["properties"].(map[string]any)
			if !pay(1 + len(properties)) {
				return
			}
			maps.Copy(inside, properties)
		}
		if len(inside) == 0 || deeper == 0 {
			out = append(out, path)
			return
		}
		for _, name := range slices.Sorted(maps.Keys(inside)) {
			look(path+"."+start(name, maxName), inside[name], deeper-1)
		}
	}
	properties, _ := top["properties"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		look(start(name, maxName), properties[name], 3)
	}
	return out
}

// Tokens estimates what the tool costs in every conversation. Clients hand the model its name, description and inputs;
// its output definition, icons and _meta are for the client.
func (t Tool) Tokens() int { return (len(t.Name) + len(t.Description) + len(t.Input) + 3) / 4 }

// asked is a property anywhere in an input definition.
type asked struct {
	// path is its name with those of the objects around it.
	path string
	// key is its own name in lower case with _ between its words.
	key         string
	description string
	yesOrNo     bool
}

// everyInput returns the properties of the input definition with those of inner objects, in a fixed order.
func (t Tool) everyInput() []asked {
	v, err := anyValue(t.Input)
	if err != nil {
		return nil
	}
	return appendAsked(nil, "", v)
}

// inner are the words of JSON Schema that hold further definitions, besides properties.
var inner = []string{"$defs", "additionalProperties", "allOf", "anyOf", "definitions", "items", "oneOf", "prefixItems"}

func appendAsked(out []asked, path string, v any) []asked {
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			out = appendAsked(out, path, e)
		}
	case map[string]any:
		properties, _ := v["properties"].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(properties)) {
			about, _ := properties[name].(map[string]any)
			description, _ := about["description"].(string)
			out = append(out, asked{path + name, joined(name), description, yesOrNo(about)})
			out = appendAsked(out, start(path+name, maxName)+".", properties[name])
		}
		for _, word := range inner {
			named, _ := v[word].(map[string]any)
			if word != "$defs" && word != "definitions" {
				out = appendAsked(out, path, v[word])
				continue
			}
			for _, name := range slices.Sorted(maps.Keys(named)) {
				out = appendAsked(out, path, named[name])
			}
		}
	}
	return out
}

// yesOrNo says that a definition accepts true and false, also as one of several choices.
func yesOrNo(definition map[string]any) bool {
	switch kind := definition["type"].(type) {
	case string:
		return kind == "boolean"
	case []any:
		return slices.Contains(kind, any("boolean"))
	}
	for _, word := range []string{"anyOf", "oneOf"} {
		choices, _ := definition[word].([]any)
		if slices.ContainsFunc(choices, func(c any) bool { d, _ := c.(map[string]any); return d != nil && yesOrNo(d) }) {
			return true
		}
	}
	return false
}

// texts returns every text of the definition that a model reads.
func (t Tool) texts() []string {
	return append([]string{t.Name, t.Title, t.Description}, t.inside...)
}

func appendTexts(out []string, v any) []string {
	switch v := v.(type) {
	case string:
		return append(out, v)
	case []any:
		for _, e := range v {
			out = appendTexts(out, e)
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			out = appendTexts(append(out, k), v[k])
		}
	}
	return out
}

// Verbs that tell from its name what a tool does.
var (
	readVerbs = []string{"get", "list", "search", "find", "read", "fetch", "query", "show", "view", "describe", "lookup", "count",
		"check", "explain", "compare", "analyze", "analyse", "summarize", "summarise", "preview", "validate", "calculate", "retrieve", "estimate"}
	destroyVerbs = []string{"delete", "remove", "destroy", "drop", "purge", "erase", "wipe", "revoke", "cancel", "overwrite", "truncate", "uninstall"}
	changeVerbs  = []string{"create", "update", "insert", "write", "set", "send", "post", "publish", "upload", "edit", "modify", "rename",
		"move", "archive", "add", "merge", "close", "assign", "reset", "approve", "grant", "save", "store", "put", "patch", "submit",
		"replace", "deploy", "install", "pay", "transfer", "book", "schedule"}
	// things are verbs that are also names of things, as in "store_info" or "take_home_pay_calculate". Next to one of facts they change nothing.
	things = []string{"set", "post", "archive", "store", "patch", "pay", "transfer", "book", "schedule"}
	facts  = []string{"info", "information", "details", "status", "history", "hours", "stats"}
	// drawn are things that a tool creates only to show them. Nothing is kept or changed.
	drawn = []string{"diagram", "diagrams", "chart", "charts", "graph", "plot", "image", "picture", "gif", "view", "preview", "visualization", "map",
		"report", "summary", "link", "url", "reproduction", "query", "example"}
)

// verb returns the first word of the name that says what the tool does, and its kind: read, draw, change, destroy or empty.
// In names such as "find_and_replace" or "get_or_create_user" the second one counts, because it does more.
func (t Tool) verb() (word, kind string) {
	name := words(t.Name)
	reads := func(w string) bool { return slices.Contains(readVerbs, w) || slices.Contains(facts, w) }
	for i, w := range name {
		switch {
		case slices.Contains(readVerbs, w):
			for j := i + 1; j < len(name)-1; j++ {
				switch next := name[j+1]; {
				case name[j] != "and" && name[j] != "or" || slices.Contains(things, next):
				case slices.Contains(destroyVerbs, next):
					return next, "destroy"
				case slices.Contains(changeVerbs, next):
					return next, "change"
				}
			}
			return w, "read"
		case slices.Contains(destroyVerbs, w):
			return w, "destroy"
		case slices.Contains(things, w) && slices.ContainsFunc(name, reads):
		case w == "create" && slices.ContainsFunc(name, func(w string) bool { return slices.Contains(drawn, w) }):
			return w, "draw"
		case slices.Contains(changeVerbs, w):
			return w, "change"
		}
	}
	return "", ""
}
