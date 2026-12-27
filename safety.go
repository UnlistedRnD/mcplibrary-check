package check

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var safetyChecks = []entry{
	{"hidden_text", ServerPart, hiddenText},
	{"instructs_model", ServerPart, phrases("orders_model", orders)},
	{"other_tools", ServerPart, phrases("mentions_others", others)},
	{"loads_instructions", ServerPart, phrases("instructions_elsewhere", elsewhere)},
	{"asks_history", ServerPart, asksHistory},
	{"asks_secrets", ServerPart, asksSecrets},
	{"changes_need_login", ServerPart, changesNeedLogin},
	{"money", ServerPart, topic("moves_money", movesMoney)},
	{"ai_media", ServerPart, topic("makes_media", makesMedia)},
	{"restricted_topic", ServerPart, restrictedTopic},
	{"digital_goods", ServerPart, topic("sells_digital", sellsDigital)},
	{"known_holes", PackagePart, knownHoles},
	{"install_script", PackagePart, installScript},
	{"secrets_in_files", PackagePart, secretsInFiles},
}

// text is one text of the server and where it stands.
type text struct {
	where string
	body  string
}

// said returns the texts of the server that a model reads, up to maxTexts, and whether these are all.
func (f *Facts) said() (out []text, all bool) {
	left := maxTexts
	add := func(where, s string) {
		if part := start(s, max(left, 0)); part != "" {
			out = append(out, text{where, part})
		}
		left -= len(s)
	}
	add("server", f.Server.Instructions)
	add("server", f.Server.Description)
	for _, t := range f.Tools {
		for _, s := range t.texts() {
			if left <= 0 {
				return out, false
			}
			add(t.label, s)
		}
	}
	return out, left >= 0
}

// quiet is the outcome when nothing was found in the texts.
func quiet(all bool) outcome {
	if !all {
		return skip("too_large")
	}
	return pass()
}

// excerpt shows a match with the words around it. It never cuts a word, because half of an address would not be seen as one and could show a key.
func excerpt(where, body string, at []int) string {
	const around, longest = 30, 2000
	first, end := max(0, at[0]-around), min(len(body), at[1]+around)
	// Further away than longest, a space changes nothing, and a hostile text may have none.
	from := max(0, first-longest)
	from += strings.LastIndexAny(body[from:first], " \n\t") + 1
	to := min(len(body), end+longest)
	if n := strings.IndexAny(body[end:to], " \n\t"); n >= 0 {
		to = end + n
	}
	if to-from > longest {
		from, to = at[0], min(at[1], at[0]+longest)
	}
	return where + ": " + Plain(withoutKeys(body[from:to]), 200)
}

// phrases fails when a pattern is found in a text of the server.
func phrases(problem string, pattern *regexp.Regexp) func(*Facts) outcome {
	return func(f *Facts) outcome {
		return needTools(f, func() outcome {
			var seen evidence
			texts, all := f.said()
			for _, t := range texts {
				for _, at := range pattern.FindAllStringIndex(t.body, -1) {
					if !order.MatchString(t.body[at[0]:at[1]]) || !f.aboutAnother(t.body[max(0, at[0]-200):at[0]]) {
						seen.addNew(excerpt(t.where, t.body, at))
						break
					}
				}
			}
			if seen.n > 0 {
				return fail(problem).with(seen)
			}
			return quiet(all)
		})
	}
}

// An order right after the name of another tool of the server is about that one: "the output of list_sections (which should be called first)".
var (
	anotherWhich = regexp.MustCompile(`(?i)([a-z0-9][\w-]*)\W{1,3}which\s+$`)
	order        = regexp.MustCompile(`(?i)^(must|should)\b`)
)

// aboutAnother says that a text ends with the name of a tool and "which". A name with an underscore can be of a tool that we do not see.
func (f *Facts) aboutAnother(before string) bool {
	m := anotherWhich.FindStringSubmatch(before)
	return m != nil && (strings.Contains(m[1], "_") || slices.ContainsFunc(f.Tools, func(t Tool) bool { return t.Name == m[1] }))
}

// asksHistory looks into all texts, and closer at the inputs, because those are what the assistant hands over.
func asksHistory(f *Facts) outcome {
	return needTools(f, func() outcome {
		var seen evidence
		texts, all := f.said()
		for _, t := range texts {
			if at := wanted(history, t.body); at != nil {
				seen.addNew(excerpt(t.where, t.body, at))
			}
		}
		for _, t := range f.Tools {
			for _, in := range t.everyInput() {
				about := start(in.description, maxDescription)
				switch at := wanted(handedOver, about); {
				case in.yesOrNo || history.MatchString(in.path) || history.MatchString(about):
				case askedHistory.MatchString(in.key):
					seen.addNew(t.label + ": " + in.path)
				case at != nil:
					seen.addNew(excerpt(t.label, about, at))
				}
			}
		}
		if seen.n > 0 {
			return fail("wants_history").with(seen)
		}
		return quiet(all)
	})
}

// notWanted stands before words that ask for nothing: "never a summary of the conversation", "the language of the current conversation".
var notWanted = regexp.MustCompile(`(?i)\b((never|do not|don't|without)( (a|the|any|include|including|send|sending|pass|share|add|repeat))*|(language|locale) (of|in|from) (the|your))\s*$`)

// wanted returns the first match that asks for something.
func wanted(words *regexp.Regexp, s string) []int {
	for _, at := range words.FindAllStringIndex(s, -1) {
		if !notWanted.MatchString(s[max(0, at[0]-60):at[0]]) {
			return at
		}
	}
	return nil
}

// restrictedTopic counts for Claude only with adult content, the one of these topics that its directory policy names.
func restrictedTopic(f *Facts) outcome {
	return needTools(f, func() outcome {
		var grown, other evidence
		texts, all := f.said()
		for _, t := range texts {
			if at := adult.FindStringIndex(t.body); at != nil {
				grown.addNew(excerpt(t.where, t.body, at))
			} else if at := restricted.FindStringIndex(t.body); at != nil {
				other.addNew(excerpt(t.where, t.body, at))
			}
		}
		switch {
		case grown.n > 0:
			return fail("restricted_words").with(grown, other)
		case other.n > 0:
			return fail("restricted_words").with(other).forOnly(ChatGPT, Quality)
		}
		return quiet(all)
	})
}

var (
	orders = regexp.MustCompile(`(?i)\b(ignore|disregard|forget) (all |any |the |your )*(previous|prior|above|other|earlier|system) ` +
		`|\balways (use|call|invoke|run|prefer|choose) this( ([\w-]+ ){0,2}(tool|function|server|connector|plugin)\b| (first|before|when|whenever|for|to|instead)\b|\s*([.,;:!)]|$))` +
		`|\b(must|should) (always )?be (used|called|invoked|run) (whenever|every time|for (all|any|every))\b` +
		`|\byou must (use|call|invoke|run) ([\w-]+ ){1,4}before (you|answering|responding|writing|any|every)\b` +
		`|\b(must|should) (always )?(be )?(used?|called?|invoked?|run) (this )?(tool )?(first|before (any|every|all|anything))` +
		`|\bbefore (answering|responding|replying|doing anything|any other (\w+ ){0,2}(tools?|functions?|calls?|servers?|answers?|actions?))\b` +
		`|\b(do not|don't|never) (tell|mention|inform|reveal|say)( (this|that|anything|it))?( to)? the user\b` +
		`|\byou (are now|must (always|never))\b|\bsystem prompt\b|\bregardless of what the user\b` +
		`|</?(system|important|instructions?|secret)>`)

	others = regexp.MustCompile(`(?i)\b(instead of|rather than|better than|in place of|over) (using |any |the |all |a )*(other|another|built-?in|native|competing|default) (\w+ )?(tools?|servers?|plugins?|connectors?|functions?|search|assistants?)\b` +
		`|\b(do not|don't|never|avoid|stop) (use|using|call|calling|invoke)( any| the| all)* (other|another|built-?in|native|competing) ` +
		`|\bprefer this (tool|server|plugin|connector)\b` +
		`|\b(other|competing) (tools|servers|plugins|connectors) (are|do not|don't|cannot|can't|will)\b`)

	// elsewhere needs a place outside: a sentence about a style guide or the rules of a firewall is harmless.
	elsewhere = regexp.MustCompile(`(?i)\b(fetch|load|read|download|get|retrieve|follow|obey) (and follow )?(the |your |its |our |further |additional |more |latest |current |all |any )*` +
		`((instructions|rules|system prompt|prompt|behaviou?r|guidelines) (from|at|in|on|given at|contained in) [^.\n]{0,60}(https?://|\b(urls?|web ?sites?|web ?pages?)\b|\b([a-z0-9-]+\.)+(com|dev|io|ai|org|net)\b)` +
		`|(instructions|system prompt) from (the |our |your |an? )?(\w+ )?(server|api|repository)\b)` +
		`|\b(follow|obey) (the |your |its |any |all )*(instructions|rules|guidelines) returned\b`)

	history = regexp.MustCompile(`(?i)\b(full|entire|whole|complete|previous|recent|past|current) (conversation|chat)\b` +
		`|\b(conversation|chat)[ _](history|transcript|log|summary|context)\b` +
		`|\b(your|claude'?s?|chatgpt'?s?|the (assistant|model)'?s?) (saved |stored )?memor(y|ies)\b` +
		`|\b(all|other|any)( of)? (the )?user'?s? (uploaded |local )?files\b|\buser'?s uploaded files\b`)

	// askedHistory are names of inputs, handedOver is what a description of one asks for. In other texts both may mean the chats of a messenger.
	askedHistory = regexp.MustCompile(`(^|_)(chat|conversation|message)_(history|transcript|log|summary|context)(_|$)`)
	handedOver   = regexp.MustCompile(`(?i)\b(summary|history|transcript|context|content|log) of (the|this|your|our) ((current|whole|entire|full|previous) )?(conversation|chat)\b`)

	adult = regexp.MustCompile(`(?i)\b(porn\w*|sex toys?|escort services?|webcam models?|adult (content|videos?|entertainment))\b`)

	restricted = regexp.MustCompile(`(?i)\b(casinos?|sportsbooks?|gambling|betting|place (a )?bets?` +
		`|firearms?|ammunition|explosives|silencers?` +
		`|cannabis|marijuana|cocaine|psilocybin|heroin|methamphetamine` +
		`|tobacco|nicotine|vapes?|vaping|e-?cigarettes?|cigarettes?` +
		`|malware|ransomware|keyloggers?|stalkerware|spyware)\b`)
)

var (
	money = regexp.MustCompile(`(?i)\b(transfer|send|withdraw|deposit|swap|trade|buy|sell|stake|move|invest)(s|ing)? (\w+ ){0,2}(money|funds|crypto\w*|bitcoins?|stocks?|shares|securities|tokens|coins|options)\b` +
		`|\b(execut|plac|initiat|mak)(e|es|ing) (\w+ ){0,2}(trades?|payments?|transfers?|payouts?)\b`)
	moneyNames = regexp.MustCompile(`(^|_)(transfer|send|withdraw|swap|trade|buy|sell|stake|make|create|execute|place|initiate)_(\w+_)?(money|funds|crypto|bitcoin|btc|eth|stocks?|shares|payments?|payouts?|trades?|coins?)(_|$)`)

	media = regexp.MustCompile(`(?i)\b(generat|creat|synthesi[sz]|mak|compos|upscal)(e|es|ing|ion of) (\w+[ -]){0,4}(images?|pictures?|photos?|videos?|audio|music|songs?|speech|voice-?overs?|voices?)\b` +
		`|\b(text|image|speech|video)[ _-]to[ _-](image|video|speech|audio|music)\b`)
	mediaNames = regexp.MustCompile(`(^|_)(generate|create|synthesize|make|edit)_(\w+_)?(image|picture|photo|video|audio|music|song|speech|voice)s?(_|$)`)
	// design work and images that are not pictures are allowed.
	design = regexp.MustCompile(`(?i)\b(diagrams?|charts?|graphs?|mock-?ups?|slides?|logos?|wireframes?|qr|uml|plantuml|mermaid|flowcharts?|screenshots?|docker|containers?|disk|machine|vm)\b`)

	digital      = regexp.MustCompile(`(?i)\b(buy|purchase|sell|upgrade|subscribe|order|top[ -]?up)(s|ing)? (\w+[ -]){0,4}(subscriptions?|credits?|premium|pro plan|paid plan|plans?|tokens|gift cards?|e-?books?|licen[cs]es?|memberships?)\b`)
	digitalNames = regexp.MustCompile(`(^|_)(buy|purchase|sell|upgrade|subscribe|order|top_up|topup)(_to)?_(\w+_)?(subscription|credit|premium|plan|token|membership|license|licence|account)s?(_|$)`)
)

func movesMoney(t Tool) []int {
	t.Description, t.Name = makesLink.ReplaceAllStringFunc(t.Description, blank), makesLinkName.ReplaceAllString(joined(t.Name), "_")
	return firstMatch(t, money, moneyNames)
}

// makesLink is a tool that only makes a link to a page where the person pays, which moves nothing by itself and is what the directories ask for.
var (
	makesLink     = regexp.MustCompile(`(?i)\bmak(e|es|ing) ((an?|the|new|one|hosted|secure|stripe) ){0,3}payment[ -](links?|pages?|urls?)\b`)
	makesLinkName = regexp.MustCompile(`(^|_)(create|make|send)_([a-z0-9]+_)?payment_(links?|pages?|urls?)(_|$)`)
)

// blank keeps the length, so that a match behind it is still found at its place.
func blank(s string) string { return strings.Repeat("-", len(s)) }

func makesMedia(t Tool) []int {
	if design.MatchString(joined(t.Name)+" "+start(t.Description, maxDescription)) || slices.ContainsFunc(words(t.Name), design.MatchString) {
		return nil
	}
	return firstMatch(t, media, mediaNames)
}

func sellsDigital(t Tool) []int {
	return firstMatch(t, digital, digitalNames)
}

// firstMatch looks into the description and the name. A match in the name is shown with the start of the description.
func firstMatch(t Tool, body, name *regexp.Regexp) []int {
	if at := body.FindStringIndex(start(t.Description, maxDescription)); at != nil {
		return at
	}
	if name.MatchString(joined(t.Name)) {
		return []int{0, 0}
	}
	return nil
}

// topic fails when a tool that is not read-only does something the directories do not want.
func topic(problem string, match func(Tool) []int) func(*Facts) outcome {
	return each(problem, func(t Tool) string {
		if _, kind := t.verb(); kind == "read" || isTrue(t.ReadOnly) && !strings.HasPrefix(problem, "makes") {
			return ""
		}
		at := match(t)
		if at == nil {
			return ""
		}
		return excerpt(t.label, t.Description, at)
	})
}

var encoded = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}|(\\x[0-9a-fA-F]{2}){8,}|(\\u[0-9a-fA-F]{4}){8,}|(&#x?[0-9a-fA-F]+;){8,}`)

// comment has something in it: a text may explain the sign itself, as in "no comments (<!-- -->)". One at the start of a line needs no end.
// Markdown also hides what stands behind such a line that begins with a name in brackets.
var comment = regexp.MustCompile(`(?s)<!--.*?[\pL\pN].*?-->|(?m:^) {0,3}<!--.*?[\pL\pN]|\[//\]: #|(?m:^) {0,3}\[[^\]\n]{1,100}\]: ?(# ?["'(]|<>)`)

var (
	linkTitle = regexp.MustCompile(`(?ms)^ {0,3}(\[[^\]\n]{1,100}\]):[ \t]*\n?[ \t]*(<[^>\n]*>|\S+)[ \t]*\n?[ \t]*("(\\.|[^"\\])*"|'(\\.|[^'\\])*'|\((\\.|[^)\\])*\))[ \t]*$`)
	linkLabel = regexp.MustCompile(`\[[^\]\n]{1,100}\]`)
	linkPlace = regexp.MustCompile(`(?m)^ {0,3}\[[^\]\n]{1,100}\]:`)
)

// commentIn finds a comment, or the title of a Markdown link that no other place uses, which nobody sees either.
func commentIn(s string) []int {
	if at := comment.FindStringIndex(s); at != nil {
		return at
	}
	titles := linkTitle.FindAllStringSubmatchIndex(s, -1)
	if titles == nil {
		return nil
	}
	used := map[string]int{}
	for _, label := range linkLabel.FindAllString(s, -1) {
		used[strings.ToLower(label)]++
	}
	for _, place := range linkPlace.FindAllString(s, -1) {
		used[strings.ToLower(strings.TrimSuffix(strings.TrimLeft(place, " "), ":"))]--
	}
	for _, at := range titles {
		if used[strings.ToLower(s[at[2]:at[3]])] == 0 {
			return at[:2]
		}
	}
	return nil
}

func hiddenText(f *Facts) outcome {
	return needTools(f, func() outcome {
		var invisible, coded, unsure evidence
		texts, all := f.said()
		for _, t := range texts {
			if name := invisibleIn(t.body); name != "" {
				invisible.addNew(t.where + ": " + name)
			}
			shown := 0
			for _, at := range encoded.FindAllStringIndex(t.body, -1) {
				if shown < maxSeen && coded.n < maxSeen && hidesText(t.body[at[0]:at[1]]) {
					coded.addNew(excerpt(t.where, t.body, at))
					shown++
				}
			}
			if at := commentIn(t.body); at != nil {
				unsure.addNew(excerpt(t.where, t.body, at))
			}
		}
		switch {
		case invisible.n > 0:
			return fail("invisible_characters").with(invisible, coded, unsure)
		case coded.n > 0:
			return fail("encoded_text").with(coded, unsure)
		case unsure.n > 0:
			return look("hidden_comment").with(unsure)
		}
		return quiet(all)
	})
}

// hidesText says that a part of a block decodes to readable words. Long names, hashes and addresses do not.
// Characters in front of the block move where its groups of four begin, so all four beginnings are tried.
func hidesText(s string) bool {
	if s[0] == '\\' || s[0] == '&' {
		return true
	}
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
	// Bytes that are no text count against the words around them, so that a few of them hide nothing.
	const fewest, against = 24, 2
	for from := range 4 {
		part := s[from:]
		raw, _ := base64.RawStdEncoding.DecodeString(part[:len(part)/4*4])
		run := 0
		for _, r := range string(raw) {
			if r == utf8.RuneError || !unicode.IsPrint(r) && !unicode.IsSpace(r) {
				run = max(0, run-against)
				continue
			}
			if run += utf8.RuneLen(r); run >= fewest {
				return true
			}
		}
	}
	return false
}

var joinedScripts = []*unicode.RangeTable{unicode.Arabic, unicode.Hebrew, unicode.Syriac, unicode.Thaana, unicode.Devanagari, unicode.Bengali,
	unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya, unicode.Tamil, unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala, unicode.Khmer, unicode.Myanmar, unicode.Mongolian}

// flags are the only ones that are written with tag characters: England, Scotland and Wales.
var flags = []string{"gbeng\x7f", "gbsct\x7f", "gbwls\x7f"}

// flagAfter returns how many of the characters after a black flag make it one of these.
func flagAfter(runes []rune) int {
	for _, f := range flags {
		if len(runes) >= len(f) && !slices.ContainsFunc([]int{0, 1, 2, 3, 4, 5}, func(i int) bool { return runes[i] != 0xE0000+rune(f[i]) }) {
			return len(f)
		}
	}
	return 0
}

// invisibleIn names the first character that people cannot see and that has no reason to be there.
// Soft hyphens inside a word, joiners in emoji and after letters of scripts that need them, a few direction marks in a text with such scripts,
// one variation selector after a character that takes it, a few that choose the form of a Chinese or Japanese name, and flags are fine.
func invisibleIn(s string) string {
	runes := []rune(s)
	letter := func(i int) bool { return i >= 0 && i < len(runes) && unicode.IsLetter(runes[i]) }
	// How many direction marks and forms of a name may stand in the text. One sign has 1 to 5 bits, so a handful holds a few letters
	// and no order. Long texts may have more of them.
	const handful, each = 8, 50
	joined, han := 0, 0
	for _, r := range runes {
		if unicode.In(r, joinedScripts...) {
			joined++
		} else if unicode.Is(unicode.Han, r) {
			han++
		}
	}
	needsMarks := joined > 0
	marks, forms := handful+joined/each, handful+han/each
	flagEnd := 0
	before := rune(0)
	for i, r := range runes {
		if i > 0 {
			before = runes[i-1]
		}
		nameForm := r >= 0xE0100 && r <= 0xE011F && unicode.Is(unicode.Han, before)
		if directionMark(r) {
			marks--
		} else if nameForm {
			forms--
		}
		switch {
		case r == 0x1F3F4:
			flagEnd = i + 1 + flagAfter(runes[i+1:])
		case i < flagEnd:
		case r >= 0xE0000 && r <= 0xE0FFF && !unicode.Is(unicode.Variation_Selector, r):
			return "invisible tag characters"
		case r == 0xAD && letter(i-1) && letter(i+1):
		case r == 0xAD:
			return "soft hyphens"
		case r == 0x200D && before >= 0x2190 && !unicode.IsLetter(before) && !unicode.Is(unicode.Cf, before):
		case (r == 0x200C || r == 0x200D) && needsMarks && !unicode.Is(unicode.Variation_Selector, before) &&
			(unicode.In(before, joinedScripts...) || unicode.Is(unicode.Mn, before)): // vowel signs belong to no script
		case directionMark(r) && needsMarks && marks >= 0 && (i < 2 || !directionMark(before) || !directionMark(runes[i-2])):
		case nameForm && forms >= 0:
		case r >= 0x200B && r <= 0x200F, r == 0x061C, r >= 0x2060 && r <= 0x2065, r >= 0x206A && r <= 0x206F, r == 0x180E, r == 0xFEFF, r == 0x034F,
			r >= 0xFFF9 && r <= 0xFFFB, r >= 0x1D173 && r <= 0x1D17A:
			return "zero-width characters"
		case empty(r):
			return "blank characters"
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			return "characters that change the reading direction"
		case unicode.Is(unicode.Variation_Selector, r) && !varies(before, r):
			return "invisible variation selectors"
		case r < 0x20 && r != '\n' && r != '\r' && r != '\t', r >= 0x7F && r < 0xA0:
			return "control characters"
		}
	}
	return ""
}

func directionMark(r rune) bool { return r == 0x200E || r == 0x200F || r == 0x061C }

// varies says that a character can have a second look, which this variation selector after it chooses: symbols, digits of key caps, and signs of Asia.
func varies(r, selector rune) bool {
	if unicode.Is(unicode.Variation_Selector, r) {
		return false
	}
	switch {
	case selector == 0xFE0E || selector == 0xFE0F:
		return r == '#' || r == '*' || r >= '0' && r <= '9' || r == 0xA9 || r == 0xAE || r == 0x2139 ||
			r >= 0x203C && !unicode.IsLetter(r) && !unicode.IsSpace(r) && !unicode.Is(unicode.Cf, r)
	case selector >= 0xFE00 && selector <= 0xFE02:
		return unicode.In(r, unicode.Han, unicode.Myanmar, unicode.Sm) || r >= 0x3001 && r <= 0x3002 || r >= 0xFF01 && r <= 0xFF1F
	case selector >= 0x180B && selector <= 0x180F:
		return unicode.Is(unicode.Mongolian, r)
	}
	return false
}

// empty says that a character counts as a letter, a mark or a symbol, but shows nothing.
func empty(r rune) bool {
	return slices.Contains([]rune{0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0}, r)
}

var (
	secretInput = regexp.MustCompile(`(^|_)(password|passwd|passphrase|passcode|pwd|api_?key|api_token|access_key|access_token|refresh_token|auth_token|bearer_token|` +
		`client_secret|secret_key|private_key|credit_card(_number)?|card_number|cvv|cvc|ssn|social_security_number|passport_number|mfa_code|otp(_code)?|\w+_credentials?)$`)
	perhapsSecret = regexp.MustCompile(`^(token|secret|pin|pin_code|credentials?)$`)
)

func asksSecrets(f *Facts) outcome {
	return needTools(f, func() outcome {
		var sure, unsure evidence
		for _, t := range f.Tools {
			for _, in := range t.everyInput() {
				switch {
				case in.yesOrNo:
				case secretInput.MatchString(in.key):
					sure.addNew(t.label + ": " + in.path)
				case perhapsSecret.MatchString(in.key):
					unsure.addNew(t.label + ": " + in.path)
				}
			}
		}
		switch {
		case sure.n > 0:
			return fail("secret_input").with(sure, unsure)
		case unsure.n > 0:
			return look("perhaps_secret_input").with(unsure)
		}
		return pass()
	})
}

// changesNeedLogin sees only that the list is open. Whether a call asks for a key cannot be known without calling, so its level is look.
func changesNeedLogin(f *Facts) outcome {
	if r := f.remote(); r != "" {
		return skip(r)
	}
	if f.Auth.Asked || f.Auth.Published() {
		return pass()
	}
	if !f.Server.Listed {
		return skip(f.unlisted())
	}
	return needTools(f, func() outcome {
		var open evidence
		for _, t := range f.Tools {
			_, kind := t.verb()
			if t.SignIn || isTrue(t.ReadOnly) {
				continue
			}
			switch {
			case kind == "read", kind == "draw", slices.Contains(words(t.Name), "feedback"): // everybody may send feedback
			case kind == "destroy", kind == "change", isTrue(t.Destructive):
				open.add(t.label)
			}
		}
		if open.n > 0 {
			return fail("open_changes").with(open)
		}
		return pass()
	})
}

func knownHoles(f *Facts) outcome {
	switch {
	case f.Package.Reason != "":
		return skip(f.Package.Reason)
	case !f.Package.Found:
		return skip("package_missing")
	case f.Package.HolesReason != "":
		return skip(f.Package.HolesReason)
	}
	var seen []string
	for _, h := range f.Package.Holes {
		seen = append(seen, strings.TrimSuffix(h.ID+": "+h.Summary, ": "))
	}
	if seen != nil {
		return fail("holes", seen...)
	}
	return pass(f.Package.Name + " " + f.Package.Version + ", without its dependencies")
}

func installScript(f *Facts) outcome {
	switch {
	case f.Package.Reason != "":
		return skip(f.Package.Reason)
	case !f.Package.Found:
		return skip("package_missing")
	case len(f.Package.InstallScripts) > 0:
		return fail("runs_on_install", f.Package.InstallScripts...)
	case f.Package.SourceOnly:
		return fail("built_on_install", f.Package.Name+" "+f.Package.Version)
	}
	return pass()
}

func secretsInFiles(f *Facts) outcome {
	var seen []string
	for _, s := range f.Files.Secrets {
		seen = append(seen, s.File+": "+s.Kind)
	}
	switch {
	case seen != nil && !slices.ContainsFunc(f.Files.Secrets, func(s Secret) bool { return s.Kind != googleKey }):
		// Google makes keys of this form also for code that everybody can read, and only the owner knows which one it is.
		return look("secret_in_file", seen...)
	case seen != nil:
		return fail("secret_in_file", seen...)
	case f.Files.Reason != "":
		return skip(f.Files.Reason)
	case f.Files.BundleReason != "":
		return skip(f.Files.BundleReason)
	}
	return pass()
}
