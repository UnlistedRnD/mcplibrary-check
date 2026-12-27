package check

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var toolChecks = []entry{
	{"has_tools", ServerPart, hasTools},
	{"tool_name_length", ServerPart, each("name_long", func(t Tool) string {
		if n := utf8.RuneCountInString(t.Name); n > 64 {
			return fmt.Sprintf("%s: %d characters", t.label, n)
		}
		return ""
	})},
	{"tool_name_unique", ServerPart, nameUnique},
	{"tool_name_plain", ServerPart, namePlain},
	{"tool_title", ServerPart, each("title_missing", func(t Tool) string { return t.when(strings.TrimSpace(t.Title) == "") })},
	{"read_or_destroy", ServerPart, each("hint_missing", func(t Tool) string { return t.when(t.ReadOnly == nil && t.Destructive == nil) })},
	{"all_three_hints", ServerPart, each("hints_incomplete", missingHints)},
	{"hint_matches", ServerPart, each("hint_wrong", wrongHint)},
	{"no_catch_all", ServerPart, noCatchAll},
	{"free_query", ServerPart, each("api_not_named", unnamedAPI)},
	{"tool_described", ServerPart, toolDescribed},
	{"input_described", ServerPart, forModel(each("input_undescribed", func(t Tool) string { return t.names(t.undescribed()) }))},
	{"required_marked", ServerPart, forModel(each("required_missing", requiredMissing))},
	{"limits", ServerPart, forModel(each("limits_missing", func(t Tool) string {
		var names []string
		for _, in := range t.inputs {
			if withoutLimits(in) {
				names = append(names, in.name)
			}
		}
		return t.names(names)
	}))},
	{"schema_valid", ServerPart, schemaValid},
	{"output_schema", ServerPart, forModel(each("output_missing", func(t Tool) string { return t.when(t.Output == nil) }))},
	{"tokens_total", ServerPart, tokensTotal},
	{"tokens_one", ServerPart, forModel(each("tool_heavy", func(t Tool) string {
		if n := t.Tokens(); n > 1500 {
			return fmt.Sprintf("%s: about %d tokens", t.label, n)
		}
		return ""
	}))},
	{"tool_count", ServerPart, forModel(toolCount)},
}

// when returns the name of the tool if the condition holds.
func (t Tool) when(bad bool) string {
	if bad {
		return t.label
	}
	return ""
}

// names returns the name of the tool with those of its inputs, or an empty string without any.
func (t Tool) names(inputs []string) string {
	if inputs == nil {
		return ""
	}
	return t.label + ": " + strings.Join(inputs, ", ")
}

// forModel leaves out the tools that only the interface of the server calls.
func forModel(run func(*Facts) outcome) func(*Facts) outcome {
	return func(f *Facts) outcome {
		// Not a copy of all facts, because those of the package are still being written.
		seen := Facts{MoreTools: f.MoreTools, ToolsReason: f.ToolsReason}
		seen.Server.Wrong = f.Server.Wrong
		seen.Tools = slices.DeleteFunc(slices.Clone(f.Tools), func(t Tool) bool { return t.Hidden })
		if len(seen.Tools) == 0 && len(f.Tools) > 0 && f.ToolsReason == "" {
			return pass()
		}
		return run(&seen)
	}
}

// needTools runs a check only when there is a tool to look at. Nobody saw the end of a list that was cut off, so it cannot pass.
func needTools(f *Facts, run func() outcome) outcome {
	switch {
	case f.ToolsReason != "":
		return skip(f.ToolsReason)
	case len(f.Tools) == 0:
		return skip("no_tools")
	}
	o := run()
	if f.MoreTools && !o.failed && o.reason == "" {
		return skip("too_large")
	}
	return o
}

// each fails with the evidence of every tool for which bad returns a text.
func each(problem string, bad func(Tool) string) func(*Facts) outcome {
	return func(f *Facts) outcome {
		return needTools(f, func() outcome {
			var seen evidence
			for _, t := range f.Tools {
				if s := bad(t); s != "" {
					seen.add(s)
				}
			}
			if seen.n > 0 {
				return fail(problem).with(seen)
			}
			return pass()
		})
	}
}

func hasTools(f *Facts) outcome {
	switch {
	case f.ToolsReason != "":
		return skip(f.ToolsReason)
	case len(f.Tools) == 0:
		return fail("tools_empty")
	}
	return pass(fmt.Sprintf("%d tools", len(f.Tools)))
}

func nameUnique(f *Facts) outcome {
	return needTools(f, func() outcome {
		var same, near evidence
		first := map[string]Tool{}
		count := map[string]int{}
		for _, t := range f.Tools {
			if count[t.Name]++; count[t.Name] > 1 {
				if count[t.Name] == 2 {
					same.add(t.label)
				}
				continue
			}
			key := strings.TrimSuffix(strings.Join(words(t.Name), ""), "s")
			other, known := first[key]
			if !known {
				first[key] = t
				continue
			}
			near.add(other.label + " and " + t.label)
		}
		switch {
		case same.n > 0:
			return fail("name_twice").with(same, near)
		case near.n > 0:
			return advise("names_alike").with(near)
		}
		return pass()
	})
}

var (
	// boasting words never belong into a name.
	boasting = regexp.MustCompile(`(^|_)(pick_me|use_me|choose_me|official|ultimate|awesome|amazing|superior|number_one|worlds?_best|better_than)(_|$)`)
	// praise may be part of the task, such as best_price.
	praise = regexp.MustCompile(`(^|_)(best|better|top|premium|perfect|super|recommended|fastest|smartest)(_|$)`)
)

func joined(name string) string { return strings.Join(words(name), "_") }

func namePlain(f *Facts) outcome {
	return needTools(f, func() outcome {
		var bad, unsure evidence
		for _, t := range f.Tools {
			switch name := joined(t.Name); {
			case boasting.MatchString(name):
				bad.add(t.label)
			case praise.MatchString(name):
				unsure.add(t.label)
			}
		}
		switch {
		case bad.n > 0:
			return fail("name_boasts").with(bad, unsure)
		case unsure.n > 0:
			return look("name_praises").with(unsure)
		}
		return pass()
	})
}

func missingHints(t Tool) string {
	var missing []string
	for _, h := range []struct {
		name  string
		value *bool
	}{{"readOnlyHint", t.ReadOnly}, {"destructiveHint", t.Destructive}, {"openWorldHint", t.OpenWorld}} {
		if h.value == nil {
			missing = append(missing, h.name)
		}
	}
	if missing == nil {
		return ""
	}
	return t.label + ": " + strings.Join(missing, ", ")
}

var (
	// These begin a description only when the tool does it. Words such as "creates", "sends" or "removes" also describe tools that only read,
	// as in "Creates a report" or "Sends a query".
	saysDestroy = regexp.MustCompile(`(?i)^\s*(deletes?|erases?|purges?|overwrites?|revokes?|uninstalls?) (an?|the|one|all|any|your|this|every|existing) `)
	saysChange  = regexp.MustCompile(`(?i)^\s*(updates?|modif(?:y|ies)|renames?|uploads?|publish(?:es)?) (an?|the|one|all|any|your|this|every|existing) `)
)

// wrongHint reads the name, and the start of the description when the name has no verb.
func wrongHint(t Tool) string {
	word, kind := t.verb()
	where := "name"
	if kind == "" {
		about := start(t.Description, maxDescription)
		if m := saysDestroy.FindStringSubmatch(about); m != nil {
			word, kind, where = m[1], "destroy", "description"
		} else if m := saysChange.FindStringSubmatch(about); m != nil {
			word, kind, where = m[1], "change", "description"
		}
	}
	switch {
	case isTrue(t.ReadOnly) && isTrue(t.Destructive):
		return t.label + ": readOnlyHint and destructiveHint are both true"
	case isTrue(t.ReadOnly) && (kind == "destroy" || kind == "change"):
		return t.label + ": readOnlyHint is true, but the " + where + " says " + word
	case isFalse(t.Destructive) && !isTrue(t.ReadOnly) && kind == "destroy":
		return t.label + ": destructiveHint is false, but the " + where + " says " + word
	case isTrue(t.Destructive) && kind == "read":
		return t.label + ": destructiveHint is true, but the name says " + word
	}
	for _, in := range t.inputs {
		if isFalse(t.OpenWorld) && slices.Contains([]string{"url", "urls", "website", "web_page"}, in.key) {
			return t.label + ": openWorldHint is false, but the input " + in.name + " takes any address"
		}
	}
	return ""
}

var (
	safeMethods   = []string{"GET", "HEAD", "OPTIONS"}
	unsafeMethods = []string{"POST", "PUT", "PATCH", "DELETE"}
	commandInputs = []string{"command", "cmd", "shell", "shell_command", "bash", "bash_command", "script"}
	addressInputs = []string{"path", "url", "endpoint", "uri", "route", "api_path"}
)

func noCatchAll(f *Facts) outcome {
	return needTools(f, func() outcome {
		var method, reads, command evidence
		for _, t := range f.Tools {
			address := slices.ContainsFunc(t.inputs, func(in input) bool { return slices.Contains(addressInputs, in.key) })
			for _, in := range t.inputs {
				name := in.key
				if slices.Contains([]string{"method", "http_method", "verb", "http_verb"}, name) && anyMethod(in.property, address || name != "method") {
					if line := t.label + ": " + in.name; isTrue(t.ReadOnly) && in.Enum == nil {
						reads.add(line) // without a list of methods it may only be a word to search for
					} else {
						method.add(line)
					}
				}
				if slices.Contains(commandInputs, name) && in.is("string") && !in.fixed() {
					command.add(t.label + ": " + in.name)
				}
			}
		}
		switch {
		case method.n > 0:
			return fail("takes_method").with(method, reads, command)
		case reads.n > 0:
			return look("takes_method").with(reads, command)
		case command.n > 0:
			return look("takes_command").with(command)
		}
		return pass()
	})
}

// anyMethod says that an input accepts reading and changing HTTP methods. Without a list of values it counts only next to an address.
func anyMethod(p property, web bool) bool {
	if p.Enum == nil {
		return web && p.is("string") && p.Const == nil
	}
	var safe, unsafe bool
	for _, v := range p.Enum {
		s, _ := v.(string)
		safe = safe || slices.Contains(safeMethods, strings.ToUpper(s))
		unsafe = unsafe || slices.Contains(unsafeMethods, strings.ToUpper(s))
	}
	return safe && unsafe
}

var (
	rawInputs = []string{"endpoint", "api_path", "api_endpoint", "graphql", "graphql_query", "query_string", "request_body"}
	apiWords  = []string{"api", "request", "graphql", "http", "rest"}
	// otherRequests are words before "request" that make something else of it: a pull request, or one that a browser sent.
	otherRequests = []string{"pull", "merge", "network"}
	beforeAPI     = regexp.MustCompile(`((?:[\w.'’-]+ ){1,3})(?:APIs?|GraphQL|REST)\b`)
	// noName are words before "API" that do not say which one it is.
	noName = strings.Fields("a an the this that our your its any all some to from of on in at by with via using through against and or for into over " +
		"api graphql rest http https web json external internal public private remote custom generic underlying backend server service endpoint endpoints " +
		"call calls request requests query queries make makes send sends run runs execute executes perform performs use uses access accesses get gets fetch fetches " +
		"direct arbitrary main new single simple other another specific raw official upstream third-party " +
		"invoke invokes issue issues submit submits wrap wraps hit hits query trigger triggers connect connects talk talks forward forwards proxy proxies " +
		"calling executing sending making querying using following")
	// describes are adjectives such as "specified", "existing" or "directly" in small letters.
	describes = regexp.MustCompile(`^[a-z-]+(ed|ing|ly)$`)
)

// namesAPI says that a description holds an address or a name before the word API.
func namesAPI(description string) bool {
	if strings.Contains(description, "https://") || strings.Contains(description, "http://") {
		return true
	}
	return slices.ContainsFunc(beforeAPI.FindAllStringSubmatch(description, -1), func(m []string) bool {
		return slices.ContainsFunc(strings.Fields(m[1]), func(w string) bool {
			w = strings.Trim(w, ".-'’")
			return w != "" && !slices.Contains(noName, strings.ToLower(w)) && !describes.MatchString(w)
		})
	})
}

func unnamedAPI(t Tool) string {
	name := words(t.Name)
	about := false
	for i, w := range name {
		about = about || slices.Contains(apiWords, w) && (w != "request" || i == 0 || !slices.Contains(otherRequests, name[i-1]))
	}
	for _, in := range t.inputs {
		name := in.key
		free := slices.Contains(rawInputs, name) || about && slices.Contains([]string{"path", "query", "body", "url"}, name)
		if free && !in.fixed() && !namesAPI(start(t.Description, maxDescription)) {
			return t.label + ": " + in.name
		}
	}
	return ""
}

func toolDescribed(f *Facts) outcome {
	return needTools(f, func() outcome {
		var empty, short evidence
		for _, t := range f.Tools {
			switch n := Words(t.Description); {
			case n == 0:
				empty.add(t.label)
			case n < 5:
				short.add(t.label + ": " + t.Description)
			}
		}
		switch {
		case empty.n > 0:
			return fail("description_missing").with(empty, short)
		case short.n > 0:
			return advise("description_short").with(short)
		}
		return pass()
	})
}

var (
	saysRequired = regexp.MustCompile(`(?i)\b(required|mandatory)\b`)
	saysOptional = regexp.MustCompile(`(?i)\boptional\b|\bnot (required|mandatory)\b|\b(required|mandatory) (if|when|for|only|unless)\b` +
		`|\b(if|when|whether|unless)\b[^.]*\b(required|mandatory)\b`)
)

// requiredMissing needs a description that calls an input required. A definition without the list is correct when all inputs are optional.
func requiredMissing(t Tool) string {
	if t.requiredListed {
		return ""
	}
	for _, in := range t.inputs {
		about := start(in.Description, maxDescription)
		if in.Default == nil && saysRequired.MatchString(about) && !saysOptional.MatchString(about) {
			return t.label + ": " + in.name
		}
	}
	return ""
}

var (
	// openAmounts have no limit that the server could name.
	openAmounts = []string{"price", "amount", "cost", "budget", "weight", "value", "delta", "balance"}
	// eitherInput speaks of inputs, not of values: "Either id or name must be provided", "Provide either text or regex, not both".
	eitherInput = regexp.MustCompile(`(?i)\b(either|one of)\b[^.]*\b(must|has to|have to|needs? to|should|is|are) (be )?(provided|given|specified|supplied|set|passed|required|present)\b|\b(provide|specify|supply|pass|use) either\b|\bnot both\b`)
)

var choiceText = regexp.MustCompile(`(?i)\b(one of|either|allowed values?|possible values?|valid values?)\b[^.]*(,|\bor\b|\|)`)

func withoutLimits(in input) bool {
	name := words(in.name)
	last := ""
	if len(name) > 0 {
		last = name[len(name)-1]
	}
	switch {
	case in.fixed():
		return false
	case (in.is("integer") || in.is("number")) && !in.is("string"):
		return !in.limited() && !slices.ContainsFunc(name, func(w string) bool { return slices.Contains(openAmounts, w) }) &&
			!strings.HasSuffix(last, "id") && !slices.Contains([]string{"ids", "timestamp"}, last)
	}
	about := start(in.Description, maxDescription)
	return in.is("string") && choiceText.MatchString(about) && !eitherInput.MatchString(about)
}

func schemaValid(f *Facts) outcome {
	return needTools(f, func() outcome {
		var broken, claudeOnly, choice, remote evidence
		unread := false
		worst := ""
		for _, t := range f.Tools {
			for _, p := range t.schemaProblems() {
				line := t.label + ": " + p.text
				switch p.code {
				case "too_large":
					unread = true
				case "schema_remote":
					remote.add(line)
				case "schema_choice_on_top":
					choice.add(line)
				case "input_name":
					claudeOnly.add(line)
				default:
					worst = p.code
					broken.add(line)
				}
			}
		}
		switch {
		case broken.n > 0:
			return fail(worst).with(broken, claudeOnly, choice, remote)
		case claudeOnly.n > 0:
			return fail("input_name").with(claudeOnly, choice, remote).forOnly(Claude, Quality)
		case choice.n > 0: // Claude Code rewrites it, and Claude's directory lists servers with it
			return advise("schema_choice_on_top").with(choice, remote).forOnly(Claude, Quality)
		case remote.n > 0:
			return advise("schema_remote").with(remote)
		case unread:
			return skip("too_large")
		}
		return pass()
	})
}

func tokensTotal(f *Facts) outcome {
	return needTools(f, func() outcome {
		size, tokens := 0, 0
		for _, t := range f.Tools {
			size += len(t.Raw)
			if !t.Hidden {
				tokens += t.Tokens()
			}
		}
		seen := fmt.Sprintf("about %d tokens, %d KB", tokens, size/1000)
		if f.MoreTools {
			seen += " or more"
		}
		switch {
		case size > 250_000:
			return fail("list_very_heavy", seen)
		case tokens >= 10_000:
			return fail("list_heavy", seen)
		}
		return pass(seen)
	})
}

func toolCount(f *Facts) outcome {
	return needTools(f, func() outcome {
		seen := fmt.Sprintf("%d tools", len(f.Tools))
		if f.MoreTools {
			seen += " or more"
		}
		// A list that never ends because of a fault may be a short one.
		if len(f.Tools) > 40 || f.MoreTools && f.Server.Wrong == "" {
			return fail("many_tools", seen)
		}
		return pass(seen)
	})
}
