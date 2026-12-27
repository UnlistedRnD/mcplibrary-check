package check

import (
	"bytes"
	"cmp"
	"embed"
	"encoding/json"
	"errors"
	"iter"
	"regexp"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

//go:embed schemas/*.json
var schemaFiles embed.FS

// maxDepth is far above what a real definition needs.
const maxDepth = 60

// maxSchema is the size of one definition or project file that is still compared with a schema.
const maxSchema = 256 << 10

// maxParts is the number of objects and booleans in one definition. Each may be a schema, and the library compares every schema with all others.
const maxParts = 5000

// maxNumber is what the largest number of a computer needs, written out or as an exponent.
const maxNumber = 400

var (
	errTooDeep = errors.New("nested too deeply")
	errRemote  = errors.New("points to another address")
	errNumber  = errors.New("a number is too large")
	errTooBig  = errors.New("the text is too large to check")
)

type noLoader struct{}

// Load refuses: a definition of a stranger must never make us read a file or an address.
func (noLoader) Load(string) (any, error) { return nil, errRemote }

type anyPattern string

func (anyPattern) MatchString(string) bool { return true }
func (p anyPattern) String() string        { return string(p) }

func officialPattern(s string) (jsonschema.Regexp, error) { return regexp.Compile(s) }

func strangePattern(s string) (jsonschema.Regexp, error) { return anyPattern(s), nil }

// read decodes JSON of a stranger and refuses what would cost the schema library too much time or memory.
func read(raw []byte) (any, error) {
	if len(raw) > maxSchema {
		return nil, errTooBig
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	parts := maxParts
	return doc, harmless(doc, maxDepth, &parts)
}

// compile reads a schema. Only an official one gets its patterns and formats checked: the patterns of a stranger may be
// written for JavaScript, and they are never used.
func compile(raw []byte, official bool) (*jsonschema.Schema, error) {
	doc, err := read(raw)
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.UseLoader(noLoader{})
	c.UseRegexpEngine(strangePattern)
	if official {
		c.UseRegexpEngine(officialPattern)
		c.AssertFormat()
	}
	if err := c.AddResource(schemaPlace+"definition.json", doc); err != nil {
		return nil, err
	}
	return c.Compile(schemaPlace + "definition.json")
}

// schemaPlace is the address that the library needs for a definition. ownPlace takes it out of what people see.
const schemaPlace = "https://www.mcplibrary.io/"

func ownPlace(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, schemaPlace+"definition.json", ""), schemaPlace, "")
}

// harmless refuses deep nesting, too many parts and numbers such as 1e999999, for which the library would calculate a million digits.
func harmless(v any, left int, parts *int) error {
	if left == 0 {
		return errTooDeep
	}
	switch v.(type) {
	case bool, map[string]any:
		if *parts--; *parts < 0 {
			return errTooBig
		}
	}
	switch v := v.(type) {
	case json.Number:
		_, exponent, _ := strings.Cut(strings.ToLower(v.String()), "e")
		e, err := strconv.Atoi(cmp.Or(exponent, "0"))
		if len(v) > maxNumber || err != nil || e > maxNumber || e < -maxNumber {
			return errNumber
		}
	case []any:
		for _, e := range v {
			if err := harmless(e, left-1, parts); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, e := range v {
			if err := harmless(e, left-1, parts); err != nil {
				return err
			}
		}
	}
	return nil
}

// validate checks a document against one of the embedded official schemas.
func validate(file string, doc []byte) error {
	raw, err := schemaFiles.ReadFile("schemas/" + file)
	if err != nil {
		return err
	}
	schema, err := compile(raw, true)
	if err != nil {
		return err
	}
	v, err := read(doc)
	if err != nil {
		return err
	}
	return schema.Validate(v)
}

// explain turns an error of the schema library into one short line.
func explain(err error) string {
	var broken *jsonschema.SchemaValidationError
	if errors.As(err, &broken) {
		err = broken.Err
	}
	var invalid *jsonschema.ValidationError
	if !errors.As(err, &invalid) {
		return err.Error()
	}
	for len(invalid.Causes) > 0 {
		invalid = invalid.Causes[0]
	}
	text := invalid.ErrorKind.LocalizedString(message.NewPrinter(language.English))
	if len(invalid.InstanceLocation) == 0 {
		return text
	}
	return strings.Join(invalid.InstanceLocation, ".") + ": " + text
}

var plainName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

var repoName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,100}$`)

// schemaProblem is one fault of a definition, serious first.
type schemaProblem struct {
	code string
	text string
}

func (t Tool) schemaProblems() []schemaProblem {
	var out []schemaProblem
	var top map[string]json.RawMessage
	switch {
	case t.Input == nil:
		out = append(out, schemaProblem{"schema_missing", "inputSchema is missing"})
	case Unmarshal(t.Input, &top) != nil:
		out = append(out, schemaProblem{"schema_not_object", "inputSchema is not an object"})
	default:
		if string(top["type"]) != `"object"` {
			out = append(out, schemaProblem{"schema_not_object", `inputSchema has no "type": "object"`})
		}
		for _, word := range []string{"oneOf", "anyOf", "allOf"} {
			if top[word] != nil {
				out = append(out, schemaProblem{"schema_choice_on_top", "inputSchema has " + word + " at the top"})
			}
		}
		for _, in := range t.inputs {
			if !plainName.MatchString(in.name) {
				out = append(out, schemaProblem{"input_name", "input name " + in.name})
			}
		}
	}
	for name, raw := range t.definitions() {
		if raw == nil {
			continue
		}
		var load *jsonschema.LoadURLError
		_, err := compile(raw, false)
		switch {
		case errors.Is(err, errTooBig):
			out = append(out, schemaProblem{code: "too_large", text: name})
		case errors.As(err, &load):
			out = append(out, schemaProblem{"schema_remote", name + " points to " + shown(ownPlace(load.URL))})
		case err != nil:
			out = append(out, schemaProblem{"schema_invalid", name + ": " + ownPlace(explain(err))})
		}
	}
	return out
}

func (t Tool) definitions() iter.Seq2[string, json.RawMessage] {
	return func(yield func(string, json.RawMessage) bool) {
		_ = yield("inputSchema", t.Input) && yield("outputSchema", t.Output)
	}
}
