package compare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// Kind says what a change means for those who use the server already.
type Kind string

// The kinds of changes.
const (
	Breaking Kind = "breaking"
	Look     Kind = "look"
	Harmless Kind = "harmless"
)

// Change is one difference. Code names a rule of rules/program, empty for a harmless change.
type Change struct {
	Kind Kind   `json:"kind"`
	Code string `json:"code,omitempty"`
	Tool string `json:"tool,omitempty"`
	Text string `json:"text"`
}

// Result is what changed between two versions.
type Result struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Changes []Change `json:"changes"`
	// Announced says that the version number tells people that something breaks.
	Announced bool `json:"announced"`
	// Partly names the tools whose definitions were too large to compare to their end.
	Partly []string `json:"partly,omitempty"`
}

// Breaks counts the breaking changes.
func (r Result) Breaks() (n int) {
	for _, c := range r.Changes {
		if c.Kind == Breaking && c.Code != "version_too_small" {
			n++
		}
	}
	return n
}

type differ struct {
	changes []Change
	partly  []string
}

func (d *differ) add(kind Kind, code, tool, text string, a ...any) {
	d.changes = append(d.changes, Change{kind, code, tool, check.Clean(fmt.Sprintf(text, a...), 300)})
}

// Compare finds the changes from before to after. When ctx ends, it stops early.
func Compare(ctx context.Context, before, after Snapshot) Result {
	d := &differ{changes: []Change{}}
	e := &effort{stopped: ctx.Err, left: mostEffort, patterns: map[string]*regexp.Regexp{}}
	a, b := before.List(), after.List()
	inA, inB := places(a, toolName), places(b, toolName)
	for n, t := range a {
		if inA[t.Name] != n {
			continue
		}
		if i, ok := inB[t.Name]; ok {
			d.tool(e, t, b[i])
			continue
		}
		text := "the tool is gone"
		if i := slices.IndexFunc(b, func(n check.Tool) bool {
			_, old := inA[n.Name]
			return !old && bytes.Equal(n.Input, t.Input) && (n.Description == t.Description || len(t.Input) > 100)
		}); i >= 0 {
			text = "the tool is called " + b[i].Label() + " now"
		}
		d.add(Breaking, "tool_removed", t.Label(), "%s", text)
	}
	for _, t := range b {
		if _, old := inA[t.Name]; !old {
			d.add(Harmless, "", t.Label(), "new tool")
		}
	}
	d.prompts(before.Prompts, after.Prompts)
	rights := places(before.Scopes, func(s string) string { return s })
	for _, s := range after.Scopes {
		if _, old := rights[s]; before.Format != 0 && len(rights) > 0 && !old {
			d.add(Look, "right_new", "", "new sign-in right %s", s)
		}
	}
	if was, is := size(a), size(b); is*10 > was*12 && was > 0 {
		d.add(Look, "tokens_up", "", "the tool list grew from about %d to %d tokens", was, is)
	}
	r := Result{From: before.Version, To: after.Version, Changes: d.changes, Partly: d.partly}
	major, known := raised(before.Version, after.Version)
	r.Announced = major
	if r.Breaks() > 0 && known && !major {
		r.Changes = append([]Change{{Breaking, "version_too_small", "", check.Clean(before.Version+" to "+after.Version, 100)}}, r.Changes...)
	}
	return r
}

// places says where each name stands first. The lists come from a server and can be long.
func places[T any](list []T, name func(T) string) map[string]int {
	out := make(map[string]int, len(list))
	for i, x := range list {
		if _, known := out[name(x)]; !known {
			out[name(x)] = i
		}
	}
	return out
}

func toolName(t check.Tool) string { return t.Name }

func size(tools []check.Tool) (n int) {
	for _, t := range tools {
		if !t.Hidden {
			n += t.Tokens()
		}
	}
	return n
}

// raised says that the first number of the version went up; for 0.x the second one counts. It is not known without two versions, or when the version is the same,
// because then the new number is not chosen yet.
func raised(from, to string) (major, known bool) {
	a, okA := numbers(from)
	b, okB := numbers(to)
	if !okA || !okB || from == to {
		return false, false
	}
	return b[0] > a[0] || a[0] == 0 && b[0] == 0 && b[1] > a[1], true
}

func numbers(v string) (n [2]int, ok bool) {
	v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "-")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return n, false
	}
	for i := range n {
		var err error
		if n[i], err = strconv.Atoi(parts[i]); err != nil {
			return n, false
		}
	}
	return n, true
}

func (d *differ) prompts(before, after []check.Prompt) {
	now := places(after, func(p check.Prompt) string { return p.Name })
	was := places(before, func(p check.Prompt) string { return p.Name })
	for n, p := range before {
		if was[p.Name] != n {
			continue // the same name again; without this a hostile list would be compared with each of them
		}
		name := check.Clean(p.Name, 100)
		i, ok := now[p.Name]
		if !ok {
			d.add(Breaking, "prompt_removed", name, "the prompt is gone")
			continue
		}
		needed := map[string]bool{}
		for _, old := range p.Arguments {
			needed[old.Name] = needed[old.Name] || old.Required
		}
		for _, arg := range after[i].Arguments {
			if arg.Required && !needed[arg.Name] {
				needed[arg.Name] = true
				d.add(Breaking, "input_required", name, "new required argument %q", arg.Name)
			}
		}
	}
}

func (d *differ) tool(e *effort, a, b check.Tool) {
	name := a.Label()
	if a.Description != b.Description {
		d.add(Look, "description_changed", name, "the description changed")
	}
	yes := func(v *bool) bool { return v != nil && *v }
	switch {
	case yes(a.ReadOnly) && !yes(b.ReadOnly):
		d.add(Look, "hint_changed", name, "it said that it only reads, now it does not")
	case a.Destructive != nil && !*a.Destructive && yes(b.Destructive):
		d.add(Look, "hint_changed", name, "it says now that it can destroy data")
	}
	e.short = false
	if !bytes.Equal(a.Input, b.Input) {
		in := newWalk(d, e, name, false, a.Input, b.Input)
		in.schema(in.old, in.new, "", 0)
	}
	switch {
	case a.Output == nil || bytes.Equal(a.Output, b.Output):
	case b.Output == nil:
		d.add(Breaking, "output_removed", name, "the output schema is gone")
	default:
		out := newWalk(d, e, name, true, a.Output, b.Output)
		out.schema(out.old, out.new, "", 0)
	}
	if e.short {
		d.partly = append(d.partly, name)
	}
}

type object = map[string]any

func decode(raw json.RawMessage) object {
	var o object
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	_ = d.Decode(&o)
	return o
}

// walk compares two definitions of one tool.
type walk struct {
	d        *differ
	tool     string
	output   bool
	old, new object
	seen     *pairs
	// tried holds what try found out.
	tried map[[2]string][2]int
	// sums holds what sum found out. The definitions stay where they are, so their places in memory name them.
	sums   map[uintptr]string
	effort *effort
}

// add notes a change. After the effort is used up, what was read is not whole, so nothing follows from it.
func (w walk) add(kind Kind, code, tool, text string, a ...any) {
	if w.effort.spend(2000) {
		w.d.add(kind, code, tool, text, a...)
	}
}

// pairs holds the pairs of references that were compared, because definitions may point at themselves.
type pairs struct {
	met   map[[2]string]bool
	order [][2]string
}

func (p *pairs) add(pair [2]string) {
	p.met[pair] = true
	p.order = append(p.order, pair)
}

// effort is how much work a comparison is still worth, about one for each byte of memory. A hostile list could otherwise keep us busy.
// Whoever does something that can be large takes it from here first.
type effort struct {
	stopped func() error
	left    int
	// short says that something was not compared.
	short bool
	// patterns holds the patterns that were read, nil for one that Go does not know.
	patterns map[string]*regexp.Regexp
}

const (
	mostEffort = 300_000_000
	// maxDepth is deeper than a tool list that we read can be nested. Only references that lead in circles get there.
	maxDepth = 100
)

// spend takes n from what is left. Without anything left, or after a stop, the caller compares no further.
func (e *effort) spend(n int) bool {
	if e.left -= n; e.left < 0 || e.stopped() != nil {
		e.left, e.short = -1, true
	}
	return e.left >= 0
}

func newWalk(d *differ, e *effort, tool string, output bool, before, after json.RawMessage) walk {
	return walk{d: d, tool: tool, output: output, old: decode(before), new: decode(after), seen: &pairs{met: map[[2]string]bool{}}, tried: map[[2]string][2]int{}, sums: map[uintptr]string{}, effort: e}
}

// part is a definition with everything it points at. refs names what was followed, kinds the types that it allows.
type part struct {
	object
	refs  string
	kinds []string
	// own names one choice among the others, and text the whole form. Equal texts are equal definitions.
	own, text string
	// tags are the fixed values of this choice, such as {"type": {"const": "image"}}.
	tags []string
}

// flat joins a definition with its references inside the same schema and with its allOf. What stands nearest wins.
func (w walk) flat(root, o object) part {
	p := part{object: object{}}
	followed := map[string]bool{}
	refs := []string{}
	mine := false // the properties are in a map of ours
	var add func(o object)
	add = func(o object) {
		more, _ := o["properties"].(object)
		names, _ := o["required"].([]any)
		ref, _ := o["$ref"].(string)
		if !w.effort.spend(500 + 100*len(o) + 50*len(names) + 10*len(ref)) {
			return
		}
		for k, v := range o {
			known, had := p.object[k]
			switch {
			case k == "$ref" || k == "allOf":
			case !had && k == "required":
				p.object[k] = slices.Clip(names)
			case !had:
				p.object[k] = v
			case k == "required":
				list, _ := known.([]any)
				p.object[k] = append(list, names...)
			case k == "properties":
				all, _ := known.(object)
				n := len(more)
				if !mine {
					n += len(all)
				}
				if !w.effort.spend(100 * n) {
					return
				}
				if !mine {
					all, mine = maps.Clone(all), true
					if all == nil {
						all = object{}
					}
				}
				for name, def := range more {
					if _, nearer := all[name]; !nearer {
						all[name] = def
					}
				}
				p.object[k] = all
			}
		}
		if ref != "" && !followed[ref] {
			followed[ref] = true
			refs = append(refs, ref+" ")
			add(resolve(root, ref))
		}
		parts, _ := o["allOf"].([]any)
		for _, v := range parts {
			one, _ := v.(object)
			add(one)
		}
	}
	add(o)
	p.refs = short(strings.Join(refs, ""))
	return p
}

// short makes a name of a long text, so that it can be kept many times.
func short(s string) string {
	if len(s) <= 200 {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return string(sum[:])
}

var pointer = strings.NewReplacer("~1", "/", "~0", "~")

func resolve(root object, ref string) object {
	path, ok := strings.CutPrefix(ref, "#")
	path, err := url.PathUnescape(path)
	if !ok || err != nil {
		return nil
	}
	at := any(root)
	for name := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if path == "" {
			break
		}
		switch next := at.(type) {
		case object:
			at = next[pointer.Replace(name)]
		case []any:
			n, err := strconv.Atoi(name)
			if err != nil || n < 0 || n >= len(next) {
				return nil
			}
			at = next[n]
		default:
			return nil
		}
	}
	o, _ := at.(object)
	return o
}

// choices returns the forms of a definition that offers several, each with what stands beside them. Null is none of them; types looks at it.
func (w walk) choices(root object, p part, followed map[string]bool) (out []part) {
	name := "anyOf"
	list, ok := p.object[name].([]any)
	if !ok {
		name = "oneOf"
		list, ok = p.object[name].([]any)
	}
	if !ok {
		return []part{p}
	}
	delete(p.object, name)
	for _, v := range list {
		if w.effort.left < 0 {
			break
		}
		o, _ := v.(object)
		one := w.flat(root, o)
		if one.refs != "" && followed[one.refs] || slices.Equal(w.kinds(root, o, false, map[string]bool{}), []string{"null"}) {
			continue
		}
		if one.refs != "" {
			followed[one.refs] = true
		}
		joined := w.flat(root, object{"allOf": []any{one.object, p.object}})
		joined.refs, joined.own, joined.tags = short(p.refs+one.refs), short(p.own+w.sum(o)), tags(one.object)
		out = append(out, w.choices(root, joined, followed)...)
	}
	return out
}

func tags(o object) (out []string) {
	properties, _ := o["properties"].(object)
	for _, name := range keys(properties) {
		def, _ := properties[name].(object)
		if list, ok := fixed(def); ok && len(list) == 1 {
			out = append(out, short(strconv.Quote(name)+value(list[0])))
		}
	}
	return out
}

// tagged finds the forms by the values that only one of them has.
func tagged(list []part) map[string]int {
	out := map[string]int{}
	for i, p := range list {
		for _, t := range p.tags {
			if _, shared := out[t]; shared {
				out[t] = -1
			} else {
				out[t] = i
			}
		}
	}
	return out
}

func (w walk) schema(a, b object, path string, depth int) {
	if depth > maxDepth {
		w.effort.short = true
		return
	}
	was, is := w.sum(a), w.sum(b)
	if was == is && !strings.HasPrefix(was, pointing) {
		return
	}
	w.types(a, b, path)
	before, after := w.forms(w.old, a), w.forms(w.new, b)
	if !w.output {
		before, after = w.values(before, after, path)
	}
	// Every call that was right must still fit somewhere. In an answer it is the other way round: all that can come must be known.
	each, among := before, after
	if w.output {
		each, among = after, before
	}
	// Mostly nothing changed about a form, so the one that is written the same comes first, and then the one with a value that no other has.
	same, mine, theirs := map[string]part{}, map[string]int{}, map[string]int{}
	if len(among) > 1 {
		for _, y := range among {
			same[y.own] = y
		}
		mine, theirs = tagged(each), tagged(among)
	}
	for _, x := range each {
		if y, ok := same[x.own]; ok {
			w.pair(x, y, path, depth)
			continue
		}
		list := among
		partner := -1
		for _, t := range x.tags {
			if i, ok := theirs[t]; ok && i >= 0 && mine[t] >= 0 {
				if partner >= 0 && partner != i { // two values lead to two forms
					partner = -1
					break
				}
				partner = i
			}
		}
		if partner >= 0 {
			list = among[partner : partner+1]
		}
		if !w.effort.spend(400 * len(list)) {
			return
		}
		var fitting []part
		for _, y := range list {
			if alike(x, y) {
				fitting = append(fitting, y)
			}
		}
		// Among equals the one of the same name wins.
		slices.SortStableFunc(fitting, func(a, b part) int { return named(b, x) - named(a, x) })
		w.nearest(x, fitting, path, depth)
	}
}

// forms returns all forms of a definition, with their types and names.
func (w walk) forms(root, o object) []part {
	out := w.choices(root, w.flat(root, o), map[string]bool{})
	for i := range out {
		out[i].kinds = w.kinds(root, out[i].object, true, map[string]bool{})
		out[i].text = w.sum(o) + out[i].own
	}
	return out
}

// pointing begins the sum of a definition with a reference inside. What that points at can change, although the definition is the same.
const pointing = "$"

// sum is a short name for a definition, without what changes nothing for a call. Equal definitions have equal sums.
func (w walk) sum(v any) string {
	begin := "#"
	h := sha256.New()
	write := func(name string, v any) {
		s := w.sum(v)
		if strings.HasPrefix(s, pointing) {
			begin = pointing
		}
		_, _ = fmt.Fprintf(h, "%q:%q,", name, s)
	}
	switch v := v.(type) {
	case []any:
		for _, one := range v {
			write("", one)
		}
	case object:
		if len(v) == 0 {
			return begin
		}
		at := reflect.ValueOf(v).Pointer()
		if s, known := w.sums[at]; known {
			return s
		}
		defer func() { w.sums[at] = begin + string(h.Sum(nil)) }()
		for _, k := range keys(v) {
			named, _ := v[k].(object)
			switch k {
			case "title", "description", "default", "examples":
			case "properties", "patternProperties", "$defs", "definitions", "dependentRequired", "dependentSchemas", "dependencies": // names of the maker, which can be the same words
				_, _ = fmt.Fprintf(h, "%q{", k)
				for _, name := range keys(named) {
					write(name, named[name])
				}
				_, _ = fmt.Fprint(h, "}")
			case "$ref":
				begin = pointing
				fallthrough
			case "enum", "const", "required":
				_, _ = fmt.Fprintf(h, "%q=%s,", k, text(v[k]))
			default:
				write(k, v[k])
			}
		}
	default:
		_, _ = fmt.Fprint(h, text(v))
	}
	return begin + string(h.Sum(nil))
}

// alike says that two forms are of the same type, so that it makes sense to compare them.
func alike(x, y part) bool {
	return x.kinds == nil || y.kinds == nil || slices.ContainsFunc(x.kinds, func(t string) bool { return takes(y.kinds, t) })
}

func named(p, like part) int {
	if p.refs != "" && p.refs == like.refs {
		return 1
	}
	return 0
}

func takes(kinds []string, t string) bool {
	return slices.Contains(kinds, t) || t == "integer" && slices.Contains(kinds, "number")
}

// nearest compares a form with the one that breaks least.
func (w walk) nearest(x part, among []part, path string, depth int) {
	switch len(among) {
	case 0:
		return
	case 1:
		w.pair(x, among[0], path, depth)
		return
	}
	best, least := among[0], [2]int{-1}
	for _, y := range among {
		n := w.try(x, y, path, depth)
		if least[0] < 0 || slices.Compare(n[:], least[:]) < 0 {
			best, least = y, n
		}
		if n == [2]int{} || w.effort.left < 0 {
			break
		}
	}
	w.pair(x, best, path, depth)
}

// try returns how much breaks and how much changes between two forms, and leaves no trace. Forms can hold each other, and then
// the ways through them are without number, so each two are tried once. Until that is done they count as equal.
func (w walk) try(x, y part, path string, depth int) [2]int {
	two := [2]string{x.text, y.text}
	if n, known := w.tried[two]; known {
		return n
	}
	if !w.effort.spend(1000) {
		return [2]int{}
	}
	w.tried[two] = [2]int{}
	begin := len(w.seen.order)
	w.d = &differ{}
	w.pair(x, y, path, depth)
	for _, pair := range w.seen.order[begin:] {
		delete(w.seen.met, pair)
	}
	w.seen.order = w.seen.order[:begin]
	w.tried[two] = [2]int{Result{Changes: w.d.changes}.Breaks(), len(w.d.changes)}
	return w.tried[two]
}

// pair compares one of each with one of among.
func (w walk) pair(x, y part, path string, depth int) {
	if w.output {
		x, y = y, x
	}
	w.inside(x, y, path, depth)
}

// inside compares two forms of the same type.
func (w walk) inside(a, b part, path string, depth int) {
	// An empty definition is the same everywhere, like a reference.
	if (a.refs != "" || len(a.object) == 0) && (b.refs != "" || len(b.object) == 0) {
		pair := [2]string{a.text, b.text}
		if w.seen.met[pair] {
			return
		}
		w.seen.add(pair)
	}
	if !w.effort.spend(500) {
		return
	}
	if !w.output {
		w.limits(a.object, b.object, path)
	}
	w.fields(a.object, b.object, path, depth)
	x, okX := definition(a.object["items"])
	y, okY := definition(b.object["items"])
	if okX || okY {
		w.schema(x, y, path+"[]", depth+1)
	}
	x, okX = definition(a.object["additionalProperties"])
	y, okY = definition(b.object["additionalProperties"])
	switch {
	case okX && okY:
		w.schema(x, y, join(path, "*"), depth+1)
	case okX && b.object["additionalProperties"] == false && !w.output:
		w.add(Breaking, "input_removed", w.tool, "%s takes no names of your own any more", w.at(path))
	case a.object["additionalProperties"] == nil && b.object["additionalProperties"] == false && !w.output: // calls with an unknown name are rare
		w.add(Look, "limit_smaller", w.tool, "%s takes no unknown names any more", w.at(path))
	}
}

// definition reads a definition that may also be true, which allows everything.
func definition(v any) (object, bool) {
	if v == true {
		return object{}, true
	}
	o, ok := v.(object)
	return o, ok
}

func (w walk) fields(a, b object, path string, depth int) {
	oldProps, _ := a["properties"].(object)
	newProps, _ := b["properties"].(object)
	before, _ := a["required"].([]any)
	after, _ := b["required"].([]any)
	if !w.effort.spend((len(oldProps) + len(newProps) + len(before) + len(after)) * (100 + len(path))) {
		return
	}
	was, is := required(a), required(b)
	for _, name := range keys(oldProps) {
		at := join(path, name)
		after, ok := newProps[name]
		if !ok || after == false && oldProps[name] != false {
			if w.output {
				w.add(Breaking, "output_removed", w.tool, "the field %q is gone", at)
			} else {
				w.add(Breaking, "input_removed", w.tool, "the input %q is gone", at)
			}
			continue
		}
		switch {
		case !w.output && !was[name] && is[name]:
			w.add(Breaking, "input_required", w.tool, "the input %q is required now", at)
		case w.output && was[name] && !is[name]:
			w.add(Look, "output_removed", w.tool, "the field %q may be missing now", at)
		}
		x, okX := definition(oldProps[name])
		y, okY := definition(after)
		if okX && okY {
			w.schema(x, y, at, depth+1)
		}
	}
	for _, name := range keys(newProps) {
		if _, known := oldProps[name]; known {
			continue
		}
		switch at := join(path, name); {
		case w.output:
			w.add(Harmless, "", w.tool, "new field %q", at)
		case is[name]:
			w.add(Breaking, "input_required", w.tool, "new required input %q", at)
		default:
			w.add(Harmless, "", w.tool, "new optional input %q", at)
		}
	}
	if w.output {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(is)) {
		_, before := oldProps[name]
		_, after := newProps[name]
		if !before && !after && !was[name] {
			w.add(Breaking, "input_required", w.tool, "new required input %q", join(path, name))
		}
	}
	with, _ := a["dependentRequired"].(object)
	now, _ := b["dependentRequired"].(object)
	for _, name := range keys(now) {
		old := required(object{"required": with[name]})
		for _, other := range slices.Sorted(maps.Keys(required(object{"required": now[name]}))) {
			if !old[other] && !is[other] {
				w.add(Breaking, "input_required", w.tool, "the input %q is required now when %q is there", join(path, other), join(path, name))
			}
		}
	}
}

func join(path, name string) string {
	name = cut(name)
	if path == "" {
		return name
	}
	return path + "." + name
}

// cut keeps the begin of a text of the maker, which is enough to find it.
func cut(s string) string {
	if len(s) <= 200 {
		return s
	}
	return strings.ToValidUTF8(s[:200], "") + "..."
}

func keys(o object) []string { return slices.Sorted(maps.Keys(o)) }

func required(o object) map[string]bool {
	out := map[string]bool{}
	list, _ := o["required"].([]any)
	for _, v := range list {
		if s, ok := v.(string); ok {
			out[s] = true
		}
	}
	return out
}

// kinds returns the types a definition allows, also as choices, or nil when it allows any. seen holds the references it already followed.
// With read, fixed values without a type count as well.
func (w walk) kinds(root, o object, read bool, seen map[string]bool) (out []string) {
	add := func(k string) {
		if len(out) < 20 && !slices.Contains(out, k) { // JSON has seven
			out = append(out, k)
		}
	}
	p := w.flat(root, o)
	if p.refs != "" {
		if seen[p.refs] {
			return []string{}
		}
		seen[p.refs] = true
	}
	switch t := p.object["type"].(type) {
	case string:
		return []string{cut(t)}
	case []any:
		for _, v := range t {
			if s, ok := v.(string); ok {
				add(cut(s))
			}
		}
		return out
	}
	if list, ok := fixed(p.object); ok && read {
		for _, v := range list {
			add(kindOf(v))
		}
		return out
	}
	for _, name := range []string{"anyOf", "oneOf"} {
		list, _ := p.object[name].([]any)
		for _, v := range list {
			choice, _ := v.(object)
			k := w.kinds(root, choice, read, seen)
			if k == nil {
				return nil
			}
			if out == nil {
				out = []string{}
			}
			for _, one := range k {
				add(one)
			}
		}
	}
	return out
}

func kindOf(v any) string {
	switch v := v.(type) {
	case string:
		return "string"
	case bool:
		return "boolean"
	case nil:
		return "null"
	case []any:
		return "array"
	case json.Number:
		if n, ok := number(v); !strings.ContainsAny(v.String(), ".eE") || ok && n.IsInt() {
			return "integer"
		}
		return "number"
	}
	return "object"
}

func (w walk) types(a, b object, path string) {
	was, is := w.kinds(w.old, a, !w.output, map[string]bool{}), w.kinds(w.new, b, w.output, map[string]bool{})
	if path == "" { // the definition of a tool is always one of an object, also when it does not say so
		was, is = orObject(was), orObject(is)
	}
	from, to := was, is
	if w.output {
		from, to = is, was // whoever reads the answer must still understand everything that can come
	}
	if to == nil {
		return
	}
	if from == nil || slices.ContainsFunc(from, func(t string) bool { return !takes(to, t) }) {
		w.add(Breaking, "type_changed", w.tool, "%s was %s and is %s now", w.at(path), any1(was), any1(is))
	}
}

func orObject(kinds []string) []string {
	if kinds == nil {
		return []string{"object"}
	}
	return kinds
}

func (w walk) at(path string) string {
	switch {
	case path != "":
		return strconv.Quote(path)
	case w.output:
		return "the answer"
	}
	return "the input"
}

func any1(kinds []string) string {
	if kinds == nil {
		return "any type"
	}
	return strings.Join(kinds, " or ")
}

// values compares the fixed values that inputs take. It returns the forms that take others as well, which are left to compare.
func (w walk) values(was, is []part, path string) (old, others []part) {
	var known []string
	allowed, byKind := map[string]bool{}, map[string][]string{}
	for _, y := range is {
		list, only := fixed(y.object)
		if !only {
			others = append(others, y)
			continue
		}
		for _, v := range list {
			if !w.effort.spend(500) {
				return nil, nil
			}
			s := cut(text(v))
			known, allowed[value(v)] = append(known, s), true
			byKind[kindOf(v)] = append(byKind[kindOf(v)], s)
		}
	}
	first := func(list []string) string { return strings.Join(list[:min(5, len(list))], ", ") }
	var gone []string
	for _, x := range was {
		list, only := fixed(x.object)
		if !only {
			old = append(old, x)
			continue
		}
		for _, v := range list {
			// types looks at null
			if w.effort.spend(200) && v != nil && !allowed[value(v)] && w.refused(v, others, known != nil, path) {
				gone = append(gone, cut(text(v)))
			}
		}
	}
	if gone != nil {
		w.add(Breaking, "values_fewer", w.tool, "%s does not take %s any more", w.at(path), first(gone))
	}
	if old != nil && others == nil && known != nil {
		w.add(Breaking, "values_fewer", w.tool, "%s takes only %s now", w.at(path), first(known))
		return nil, nil
	}
	if len(byKind) == 0 {
		return old, others
	}
	for _, x := range old {
		if !w.effort.spend(50 * len(others)) {
			return nil, nil
		}
		for _, k := range x.kinds {
			if k != "null" && byKind[k] != nil && !slices.ContainsFunc(others, func(y part) bool { return y.kinds == nil || takes(y.kinds, k) }) {
				w.add(Breaking, "values_fewer", w.tool, "%s takes only %s as %s now", w.at(path), first(byKind[k]), k)
				delete(byKind, k)
			}
		}
	}
	return old, others
}

func text(v any) string {
	b, _ := marshal(v)
	return string(b)
}

// value is a fixed value for comparing: 1.0 is the same as 1.
func value(v any) string {
	if n, ok := number(v); ok {
		return n.RatString()
	}
	return text(v)
}

// refused says that none of the forms takes a value that was allowed. Without a form of its type the answer is otherwise, because types may tell that.
func (w walk) refused(v any, among []part, otherwise bool, path string) bool {
	// The value is compared like a definition whose limits let through nothing else.
	one := part{object: object{}, kinds: []string{kindOf(v)}}
	switch v := v.(type) {
	case string:
		n := json.Number(strconv.Itoa(utf8.RuneCountInString(v)))
		one.object["minLength"], one.object["maxLength"] = n, n
	case json.Number:
		one.object["minimum"], one.object["maximum"], one.object["multipleOf"] = v, v, v
	}
	for _, y := range among {
		if !w.effort.spend(50) {
			return false
		}
		if !alike(one, y) {
			continue
		}
		if otherwise = true; w.fits(v, one, y, path) {
			return false
		}
	}
	return otherwise
}

func (w walk) fits(v any, one, y part, path string) bool {
	if !w.effort.spend(1500) {
		return true
	}
	switch v := v.(type) {
	case string:
		delete(one.object, "pattern")
		if p, ok := y.object["pattern"].(string); ok {
			if takes, known := w.effort.match(p, v); !known {
				one.object["pattern"] = "" // nobody can say, so it is one to look at
			} else if takes {
				one.object["pattern"] = p
			}
		}
	case json.Number:
		if _, ok := number(v); !ok {
			return true
		}
	default:
		return true // nobody lists lists or objects
	}
	all := w.d
	w.d = &differ{}
	w.limits(one.object, y.object, path)
	if (Result{Changes: w.d.changes}).Breaks() > 0 {
		return false
	}
	for _, c := range w.d.changes {
		if !slices.Contains(all.changes, c) {
			all.changes = append(all.changes, c)
		}
	}
	return true
}

// match says whether a pattern takes a text, if Go knows the pattern.
func (e *effort) match(pattern, s string) (takes, known bool) {
	size := len(pattern)
	if strings.Contains(pattern, "{") || strings.Contains(strings.ToLower(pattern), `\p`) { // such a short text stands for a long pattern
		size *= 100
	}
	r, read := e.patterns[pattern]
	if !read {
		if !e.spend(200 * size) {
			return false, false
		}
		r, _ = regexp.Compile(pattern)
		e.patterns[pattern] = r
	}
	if r == nil || !e.spend(size*(1+len(s))) {
		return false, false
	}
	return r.MatchString(s), true
}

func fixed(o object) (list []any, ok bool) {
	if v, found := o["const"]; found {
		return []any{v}, true
	}
	list, ok = o["enum"].([]any)
	return list, ok
}

// edge is the lower or upper end of what is allowed.
type edge struct {
	at    *big.Rat
	open  bool // the number itself is not allowed
	name  string
	shown any
}

// noLimit is the largest whole number of JavaScript. Libraries such as Zod write it, and its negative, when there is no limit.
var noLimit = big.NewRat(1<<53-1, 1)

// edgeOf returns the tighter one of both ways to write an end. For whole numbers, below 51 is the same as at most 50.
func edgeOf(o object, name, open string, upper bool) (e edge) {
	whole := o["type"] == "integer"
	for _, n := range []string{name, open} {
		v, ok := number(o[n])
		if !ok || upper && v.Cmp(noLimit) >= 0 || !upper && v.Cmp(new(big.Rat).Neg(noLimit)) <= 0 {
			continue
		}
		one := edge{v, n == open, n, o[n]}
		if whole && one.open && v.IsInt() {
			step := big.NewRat(1, 1)
			if upper {
				step.Neg(step)
			}
			one.at, one.open = new(big.Rat).Add(v, step), false
		}
		if e.at == nil || one.tighter(e, upper) {
			e = one
		}
	}
	return e
}

func (e edge) tighter(than edge, upper bool) bool {
	c := e.at.Cmp(than.at)
	if upper {
		c = -c
	}
	return c > 0 || c == 0 && e.open && !than.open
}

func (w walk) limits(a, b object, path string) {
	for _, l := range []struct {
		name, open string
		upper      bool
	}{{"minimum", "exclusiveMinimum", false}, {"minLength", "", false}, {"minItems", "", false}, {"minProperties", "", false},
		{"maximum", "exclusiveMaximum", true}, {"maxLength", "", true}, {"maxItems", "", true}, {"maxProperties", "", true}} {
		was, is := edgeOf(a, l.name, l.open, l.upper), edgeOf(b, l.name, l.open, l.upper)
		switch {
		case is.at == nil, was.at == nil && l.open == "" && !l.upper && is.at.Sign() <= 0:
		case was.at == nil:
			w.add(Breaking, "limit_smaller", w.tool, "%s has a new %s of %v", w.at(path), is.name, is.shown)
		case is.tighter(was, l.upper) && is.name != was.name:
			w.add(Breaking, "limit_smaller", w.tool, "%s had the %s %v and has the %s %v now", w.at(path), was.name, was.shown, is.name, is.shown)
		case is.tighter(was, l.upper):
			w.add(Breaking, "limit_smaller", w.tool, "%s of %s was %v and is %v now", is.name, w.at(path), was.shown, is.shown)
		}
	}
	if y, ok := number(b["multipleOf"]); ok && y.Sign() > 0 {
		x, had := number(a["multipleOf"])
		if !had && a["type"] == "integer" {
			x, had = big.NewRat(1, 1), true
		}
		if !had || !new(big.Rat).Quo(x, y).IsInt() {
			w.add(Breaking, "limit_smaller", w.tool, "%s has to be a multiple of %v now", w.at(path), b["multipleOf"])
		}
	}
	if a["uniqueItems"] != true && b["uniqueItems"] == true {
		w.add(Breaking, "limit_smaller", w.tool, "%s takes nothing twice any more", w.at(path))
	}
	for _, name := range []string{"pattern", "format"} {
		x, had := a[name].(string)
		y, has := b[name].(string)
		switch {
		case !has || x == y:
		case !had && name == "pattern":
			w.add(Breaking, "limit_smaller", w.tool, "%s has a new pattern: %s", w.at(path), cut(y))
		default: // nobody can say whether another pattern takes less, and many servers do not test the format
			w.add(Look, "limit_smaller", w.tool, "%s has another %s: %s", w.at(path), name, cut(y))
		}
	}
}

// number reads a limit. A huge exponent would need very much memory, so such a number is not read.
func number(v any) (*big.Rat, bool) {
	n, ok := v.(json.Number)
	if !ok || len(n) > 40 {
		return nil, false
	}
	if _, exponent, found := strings.Cut(strings.ToLower(n.String()), "e"); found && len(strings.TrimLeft(exponent, "+-")) > 2 {
		return nil, false
	}
	return new(big.Rat).SetString(n.String())
}
