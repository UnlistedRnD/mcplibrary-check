package check

import (
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/UnlistedRnD/mcplibrary-check/rules"
)

var paperChecks = []entry{
	{"privacy_policy", PapersPart, privacyPolicy},
	{"privacy_topics", PapersPart, privacyTopics},
	{"documentation", PapersPart, documentation},
	{"support", PapersPart, support},
	{"three_examples", PapersPart, threeExamples},
	{"claude_lengths", PapersPart, nameLength(100)},
	{"chatgpt_lengths", PapersPart, nameLength(30)},
	{"chatgpt_name", PapersPart, chatGPTName},
	{"icon", PapersPart, icon},
	{"ui_csp", ServerPart, uiCSP},
}

// found says whether a page of the maker can be opened by everybody.
func (p Page) found() outcome {
	switch {
	case p.URL == "":
		return skip("needs_address")
	case !webAddress(p.URL):
		return fail("page_not_https", shown(p.URL))
	case p.Reason != "":
		return skip(p.Reason)
	case p.Status == 401 || p.Status == 404 || p.Status == 410:
		return fail("page_not_found", fmt.Sprintf("%s: HTTP status %d", shown(p.URL), p.Status))
	case p.Status != 200:
		return skip("page_refused")
	}
	return pass(shown(p.URL))
}

func privacyPolicy(f *Facts) outcome { return f.Privacy.found() }

func documentation(f *Facts) outcome { return f.Docs.found() }

var privacyWords = map[string][]*regexp.Regexp{
	"en": topicWords(`collect|gather|information we (receive|process)`, `\buse|purpose|stor(e|age)`, `shar(e|ing)|disclos|third.part|recipients|sub-?processors`, `ret(ain|ention)|how long|delet|keep your`, `contact|e-?mail us|@`),
	"es": topicWords(`recopil|recog|recab|obten`, `uso|utiliz|finalidad|almacen`, `compart|terceros|destinatarios|cede|cesi[oó]n`, `conserv|plazo|retenci|elimin`, `contact|correo|@`),
	"de": topicWords(`erheb|erfass|sammeln`, `verwend|nutz|zweck|speicher`, `weiterg|dritte|empf[aä]nger|auftragsverarbeit`, `speicherdauer|aufbewahr|l[oö]sch|gespeichert`, `kontakt|e-?mail|@`),
	"fr": topicWords(`collect|recueil`, `utilis|finalit|stock|h[eé]berg`, `partag|tiers|destinataires|sous-traitant`, `conserv|dur[eé]e|supprim`, `contact|courriel|e-?mail|@`),
	"sk": topicWords(`zh?rom|z[ií]skav|zber`, `pou[zž][ií]v|spracúv|[uú][cč]el|uchov|uklad`, `zdie[lľ]|tret[ií]|pr[ií]jemc|poskyt`, `uchov[aá]va|doba|lehot|vymaz|vyma[zž]`, `kontakt|e-?mail|@`),
}

func topicWords(patterns ...string) []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range patterns {
		out = append(out, regexp.MustCompile(`(?i)`+p))
	}
	return out
}

var privacyTopicNames = []string{"collection", "use and storage", "sharing", "retention", "contact"}

func privacyTopics(f *Facts) outcome {
	if found := f.Privacy.found(); found.failed {
		return skip("page_missing")
	} else if found.reason != "" {
		return found
	}
	language, _, _ := strings.Cut(strings.ToLower(f.Privacy.Language), "-")
	if language == "" {
		language = "en"
	}
	patterns, known := privacyWords[language]
	switch {
	case !known:
		return skip("other_language")
	case Words(f.Privacy.Text) < 50:
		return skip("no_text")
	}
	var missing []string
	policy := start(f.Privacy.Text, maxPage)
	for i, p := range patterns {
		if !p.MatchString(policy) {
			missing = append(missing, privacyTopicNames[i])
		}
	}
	if missing != nil {
		return fail("topics_missing", missing...)
	}
	return pass()
}

func support(f *Facts) outcome {
	s := strings.TrimPrefix(strings.TrimSpace(f.Listing.Support), "mailto:")
	if s == "" {
		return skip("needs_address")
	}
	if webAddress(s) {
		return pass(shown(s))
	}
	if _, err := mail.ParseAddress(s); err == nil {
		return fail("support_only_email", s).forOnly(ChatGPT)
	}
	return fail("support_unusable", shown(s))
}

// threeExamples only looks at the documentation. The text of a web page comes with menus and without what a script loads, so it can prove
// that there are examples, but never that there are none. Only a README that is the whole documentation can.
func threeExamples(f *Facts) outcome {
	page := f.Docs.URL != "" && f.Docs.Text != f.Files.Readme
	most := countExamples(f.Files.Readme, false)
	if page {
		most = max(most, countExamples(f.Docs.Text, true))
	}
	seen := fmt.Sprintf("%d examples in the documentation", most)
	switch {
	case most >= 3:
		return pass(seen)
	case Words(start(f.Files.Readme, maxPage)) < 50 && Words(start(f.Docs.Text, maxPage)) < 50:
		return skip("needs_examples")
	case page:
		return skip("examples_unseen")
	}
	return fail("few_examples", seen)
}

var (
	exampleHeading = regexp.MustCompile(`(?i)^#{0,6}\s*\**[^.]{0,30}\b(examples?|prompts?|try (it|asking|these|saying)|ask (your|it|me|things|questions|something|this|for|like)|(can|could|to) ((i|you|we) )?ask)\b[^.]{0,40}$` +
		`|(?i)\b(example|sample) (prompts?|questions?|queries)( like| such as)?:\**$`)
	// otherExamples are for programmers or about safety, not for people who talk to an assistant.
	otherExamples = regexp.MustCompile(`(?i)\b(code|client|configuration|request|response) examples?\b|\bexample (arguments|code|config\w*|request|response)\b|\bprompt injection\b`)
	// promptLine is about prompts beyond doubt, also without the # of a heading.
	promptLine = regexp.MustCompile(`(?i)\b(example|sample) (prompts?|questions?|queries)\b`)
	// oneExample is the heading of a single prompt, which may be a whole paragraph.
	oneExample  = regexp.MustCompile(`(?i)^#{0,6}\s*\**(example|sample) (prompt|question|query)( \d+)?:?\**$`)
	exampleLine = regexp.MustCompile(`^\s*(?:[-*•]|\d+[.)])\s+(\S.*)|^\s*>?\s*(["“«][^"”»]{10,}["”»])`)
)

// countExamples counts the prompts below a heading about examples, also below its smaller headings, or the headings that stand above one prompt each.
// On a web page a line without # may be an entry of a menu, so there only a real heading or a line about prompts begins a list.
func countExamples(text string, page bool) int {
	best, n, single, below, level := 0, 0, 0, false, 0
	for line := range strings.Lines(start(text, maxPage)) {
		line = strings.TrimSpace(line)
		depth := len(line) - len(strings.TrimLeft(line, "#"))
		inside := below && (depth == 0 || level > 0 && depth > level)
		if m := exampleLine.FindStringSubmatch(line); m != nil {
			if below && isPrompt(m[1]+m[2]) {
				n++
				best = max(best, n)
			}
			continue
		}
		if oneExample.MatchString(line) {
			single++
		}
		switch {
		case exampleHeading.MatchString(line) && !otherExamples.MatchString(line) && (!page || depth > 0 || promptLine.MatchString(line)):
			if !inside {
				below, n, level = true, 0, depth
			}
		case depth > 0 && !inside:
			below = false
		}
	}
	return max(best, single)
}

// isPrompt says that an item is something a person would ask. The entries of a menu are shorter.
func isPrompt(item string) bool {
	return strings.ContainsAny(item, `?？"“«`) || Words(item) >= 4
}

// nameLength compares the name that the server gives itself. The maker may type another one into the form of the directory, so the level is look.
func nameLength(most int) func(*Facts) outcome {
	return func(f *Facts) outcome {
		n := utf8.RuneCountInString(strings.TrimSpace(f.Listing.Name))
		seen := fmt.Sprintf("%d of %d characters", n, most)
		switch {
		case n == 0:
			return skip("needs_texts")
		case n > most:
			return fail("text_long", seen)
		}
		return pass(seen)
	}
}

var addedName = regexp.MustCompile(`(?i)(^|[\s_-])(mcp([\s_-]*(server|plugin|connector|app))?|plugin)$`)

// chatGPTName reads the name that the server gives itself. The maker may type another one into the form of the directory, so a person has to look.
func chatGPTName(f *Facts) outcome {
	name := strings.TrimSpace(f.Listing.Name)
	switch {
	case name == "":
		return skip("needs_texts")
	case addedName.MatchString(name):
		return look("name_with_mcp", name)
	}
	return pass(name)
}

// icon counts less for one that the server names itself, because the maker gives the directories another one by hand.
func icon(f *Facts) outcome {
	o := f.Icon.look()
	if f.Icon.OfServer && o.atMost == rules.None {
		o.atMost = rules.Advice
	}
	return o
}

// Fits says that the icon was read and has nothing to repair.
func (i Icon) Fits() bool {
	o := i.look()
	return !o.failed && o.reason == ""
}

func (i Icon) look() outcome {
	size := fmt.Sprintf("%g by %g pixels", i.Width, i.Height)
	switch {
	case i.URL == "":
		return skip("needs_address")
	case i.Reason != "":
		return skip(i.Reason)
	case i.Status != 200:
		return fail("icon_not_found", fmt.Sprintf("HTTP status %d", i.Status))
	case i.TooBig:
		return fail("icon_heavy")
	case i.Format == "":
		return fail("icon_unreadable")
	case i.Width != i.Height:
		return fail("icon_not_square", size)
	case i.Width < 48:
		return fail("icon_small", size)
	case i.Format != "svg" && i.Width > 4096:
		return fail("icon_large", size)
	case i.Units:
		return advise("icon_units", size).forOnly(ChatGPT)
	}
	return pass(i.Format + ", " + size)
}

func uiCSP(f *Facts) outcome {
	return needTools(f, func() outcome {
		var without []string
		reason := ""
		named := map[string]bool{}
		for _, t := range f.Tools {
			if strings.HasPrefix(t.Interface, "ui:") {
				named[t.Interface] = true
			}
		}
		for _, r := range f.UI {
			if r.Reason != "" {
				reason = r.Reason
			} else if !r.HasCSP {
				without = append(without, shown(r.URI))
			}
		}
		switch {
		case without != nil:
			return fail("csp_missing", without...)
		case reason != "":
			return skip(reason)
		case len(named) > len(f.UI): // only the first few are read
			return skip("interface_not_read")
		case len(f.UI) > 0:
			return pass()
		}
		return skip("no_interface")
	})
}
