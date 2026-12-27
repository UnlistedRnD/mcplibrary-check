package check

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

type secret struct {
	kind    string
	marks   []string
	pattern *regexp.Regexp
}

func (s secret) marked(text string) bool {
	return slices.ContainsFunc(s.marks, func(mark string) bool { return strings.Contains(text, mark) })
}

// lineBreak also takes the form in which a JSON text holds it.
const lineBreak = `(\s|\\+[nr])+`

const googleKey = "Google API key"

// secrets are the keys we know. marks are plain texts that every such key contains; looking for them first makes large files fast.
var secrets = []secret{
	{"AWS access key", []string{"AKIA", "ASIA"}, regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"GitHub token", []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})`)},
	{"GitLab token", []string{"glpat-"}, regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,255}`)},
	{"Anthropic key", []string{"sk-ant-"}, regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{30,255}`)},
	{"OpenAI key", []string{"sk-"}, regexp.MustCompile(`\bsk-(proj|svcacct|admin)-[A-Za-z0-9_-]{30,255}|\bsk-[A-Za-z0-9]{48}\b`)},
	{"Stripe key", []string{"k_live_"}, regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{20,255}`)},
	{"Slack token", []string{"xox"}, regexp.MustCompile(`\bxox[abeoprs]-[A-Za-z0-9-]{20,255}`)},
	{googleKey, []string{"AIza"}, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`)},
	{"npm token", []string{"npm_"}, regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"PyPI token", []string{"pypi-AgE"}, regexp.MustCompile(`\bpypi-AgE[A-Za-z0-9_-]{50,255}`)},
	{"private key", []string{"PRIVATE KEY"}, regexp.MustCompile(`-----BEGIN ([A-Z]+ )*PRIVATE KEY-----` + lineBreak + `((Proc-Type|DEK-Info): [^\s\\]{1,100}` + lineBreak + `)*[A-Za-z0-9+/=\s\\]{100,255}`)},
}

var placeholder = regexp.MustCompile(`(?i)example|xxxx|your[_-]|1234567890|abcdefghij|placeholder|dummy`)

// FindSecret returns the kind of the first real looking key in a text, or an empty string. It never returns the key.
func FindSecret(text string) string {
	for _, s := range secrets {
		if !s.marked(text) {
			continue
		}
		for _, found := range s.pattern.FindAllString(text, -1) {
			if !placeholder.MatchString(found) && !repeats(found) {
				return s.kind
			}
		}
	}
	return ""
}

// repeats says that a text consists mostly of one character, as in a made-up key.
func repeats(s string) bool {
	var count [256]int
	for i := range len(s) {
		count[s[i]]++
	}
	return slices.Max(count[:]) > len(s)/2
}

// HideKeys replaces the keys we know in a text and leaves everything else as it is.
func HideKeys(s string) string {
	for _, k := range secrets {
		if k.marked(s) {
			s = restOfKey.ReplaceAllString(k.pattern.ReplaceAllString(s, hidden), hidden)
		}
	}
	return restOfBlock.ReplaceAllString(s, hidden)
}

const hidden = "***"

// restOfBlock is what remains of a private key.
var restOfBlock = regexp.MustCompile(`\*\*\*[A-Za-z0-9+/=\s\\]*-----END ([A-Z]+ )*PRIVATE KEY-----`)

// restOfKey is what remains of a key that is longer than its pattern.
var restOfKey = regexp.MustCompile(`\*\*\*[A-Za-z0-9_-]+`)

// address finds the addresses in a text. A comma and an apostrophe may be part of one, also of its password.
var address = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"<>\\]+`)

// shown is one whole address as evidence, without its user, its parameters and long random parts of its path.
// Use it wherever a value is known to be an address, because in a text the end of an address can only be guessed.
func shown(a string) string {
	scheme, rest, found := strings.Cut(a, "://")
	switch _, err := url.Parse(a); {
	case !found || strings.ContainsAny(scheme, ":/?#@"):
		scheme, rest = "", a
	case err != nil:
		return scheme + "://" + hidden
	default:
		scheme += "://"
	}
	tail := ""
	if end := strings.IndexAny(rest, "?#"); end >= 0 {
		rest, tail = rest[:end], rest[end:end+1]+hidden
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = hidden + rest[at:]
	}
	parts := strings.Split(rest, "/")
	for i, p := range parts[1:] {
		if len(p) >= 20 && strings.ContainsAny(p, "0123456789") && strings.ContainsFunc(p, unicode.IsLetter) {
			parts[i+1] = hidden
		}
	}
	return scheme + strings.Join(parts, "/") + tail
}

// withoutKeys hides what may be a key in evidence: known keys and the secret parts of every address.
func withoutKeys(s string) string {
	s = address.ReplaceAllStringFunc(s, func(a string) string {
		bare := strings.TrimRight(a, ".,;:!')")
		return shown(bare) + a[len(bare):]
	})
	for _, k := range secrets {
		if k.marked(s) {
			s = k.pattern.ReplaceAllString(s, hidden)
		}
	}
	const block = "PRIVATE KEY-----"
	if i := strings.Index(s, block); i >= 0 {
		s = s[:i+len(block)]
	}
	return restOfKey.ReplaceAllString(s, hidden)
}
