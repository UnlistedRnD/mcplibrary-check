package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// Redactor blacks out secrets in everything that is written.
type Redactor struct {
	pattern *regexp.Regexp
	long    []string // of which a cut text can hold any part from the start
}

// NewRedactor takes the values that must not be seen. Values under 4 characters are left alone, because they are in every text.
func NewRedactor(secrets []string) Redactor {
	const shortest, long, begin = 4, 20, 12
	var forms, begins, cut, whole []string
	for _, s := range secrets {
		for line := range strings.Lines(s) {
			if line = strings.TrimSpace(line); len(line) < shortest {
				continue
			}
			for _, form := range written(line) {
				forms = append(forms, regexp.QuoteMeta(form))
				// Every cut text ends with three dots, so a secret can stand there in part.
				for i := range form {
					if i >= shortest && i < long {
						cut = append(cut, regexp.QuoteMeta(form[:i])+`\s?\.\.\.`)
					}
				}
				if len(form) >= long {
					whole = append(whole, form)
					// Texts are cut at a length, so the start of a long secret counts as well.
					begins = append(begins, regexp.QuoteMeta(strings.ToValidUTF8(form[:begin], ""))+`[^\s"'<>\\]*`)
				}
			}
		}
	}
	if forms == nil {
		return Redactor{}
	}
	slices.SortFunc(forms, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return Redactor{regexp.MustCompile(strings.Join(slices.Concat(forms, begins, cut), "|")), whole}
}

var (
	percent = regexp.MustCompile("%[0-9A-F]{2}")
	// component makes the form of encodeURIComponent in JavaScript.
	component = strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*")
)

// written returns the ways in which programs write a text: as it is, in an address, and in JSON, where some escape more than they have to.
func written(s string) []string {
	var forms []string
	for _, html := range []bool{true, false} {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(html)
		_ = e.Encode(s)
		quoted := strings.TrimSpace(b.String())
		quoted = quoted[1 : len(quoted)-1]
		for _, digits := range []string{`\u%04x`, `\u%04X`} {
			var ascii strings.Builder
			for _, r := range quoted {
				if r < utf8.RuneSelf {
					ascii.WriteRune(r)
					continue
				}
				for _, unit := range utf16.Encode([]rune{r}) {
					fmt.Fprintf(&ascii, digits, unit)
				}
			}
			forms = append(forms, quoted, ascii.String())
		}
	}
	for _, f := range forms {
		forms = append(forms, strings.ReplaceAll(f, "/", `\/`))
	}
	forms = append(forms, s)
	for _, f := range []string{url.QueryEscape(s), url.PathEscape(s), component.Replace(url.QueryEscape(s))} {
		forms = append(forms, f, percent.ReplaceAllStringFunc(f, strings.ToLower))
	}
	slices.Sort(forms)
	return slices.Compact(forms)
}

// Hide returns the text without the secrets.
func (r Redactor) Hide(s string) string {
	if r.pattern == nil {
		return s
	}
	var b strings.Builder
	for {
		at := r.pattern.FindStringIndex(s)
		if at == nil {
			return b.String() + s
		}
		end := at[1]
		for _, l := range r.long {
			n := 0
			for n < len(l) && at[0]+n < len(s) && s[at[0]+n] == l[n] {
				n++
			}
			end = max(end, at[0]+n)
		}
		b.WriteString(s[:at[0]] + "***")
		s = s[end:]
	}
}

// Hide changes every text of the result, before anything is written from it: no secrets, nothing that a terminal would obey, and one line each.
// So no format can break, and none has to be known here.
// Codes and addresses of our own stay, because programs read them.
func (r *Report) Hide(hide func(string) string) {
	hideIn(reflect.ValueOf(r).Elem(), func(s string) string { return check.Line(hide(s)) })
}

var ours = []string{"Program", "RulesDate", "Code", "Group", "Link", "Sources", "Check", "Failed"}

func hideIn(v reflect.Value, hide func(string) string) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			hideIn(v.Elem(), hide)
		}
	case reflect.Slice:
		for i := range v.Len() {
			hideIn(v.Index(i), hide)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() && !slices.Contains(ours, f.Name) {
				hideIn(v.Field(i), hide)
			}
		}
	case reflect.String:
		if v.Type() == reflect.TypeFor[string]() {
			v.SetString(hide(v.String()))
		}
	}
}
