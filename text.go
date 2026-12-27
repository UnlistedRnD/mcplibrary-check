package check

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxSeen     = 20
	maxSeenText = 300
	maxEvidence = 4000
)

// evidence holds the first lines of a check and counts the others, because a hostile list can give any number of them.
type evidence struct {
	lines []string
	n     int
	last  string
}

func (e *evidence) add(line string) {
	if e.n < maxSeen {
		e.lines = append(e.lines, line)
	}
	e.n++
}

// addNew leaves out a line that repeats the one before.
func (e *evidence) addNew(line string) {
	if line != e.last {
		e.add(line)
		e.last = line
	}
}

// clean makes evidence safe to show: no keys, no control or invisible characters, and never too much of it. more counts the lines that were not kept.
func clean(seen []string, more int) []string {
	var out []string
	for _, s := range seen[:min(len(seen), maxSeen)] {
		out = append(out, tidy(s, maxSeenText))
	}
	if more += len(seen) - len(out); more > 0 {
		out = append(out, fmt.Sprintf("and %d more", more))
	}
	return out
}

// tidy cleans one line. It cuts a huge one at a space first, because half a key would not be seen as one.
func tidy(s string, limit int) string {
	if len(s) > maxEvidence {
		s = s[:maxEvidence]
		s = s[:max(strings.LastIndexAny(s, " \n"), maxEvidence/2)] + " ..."
	}
	return Plain(withoutKeys(s), limit)
}

// Clean makes a text of a stranger safe to show: no keys, no control or invisible characters, at most limit characters.
func Clean(s string, limit int) string { return tidy(s, limit) }

// Seen says that people see a character that stands after another one. Some signs without a look of their own count as letters or marks.
func Seen(before, r rune) bool {
	return unicode.IsPrint(r) && !empty(r) && (!unicode.Is(unicode.Variation_Selector, r) || varies(before, r))
}

// Printable leaves out what a terminal would obey and what nobody sees. Line breaks stay.
func Printable(s string) string {
	last := rune(0)
	return strings.Map(func(r rune) rune {
		before := last
		last = r
		switch {
		case r == '\n' || Seen(before, r):
			return r
		case r == '\t':
			return ' '
		}
		return -1
	}, s)
}

// Line is Printable without line breaks.
func Line(s string) string { return strings.ReplaceAll(Printable(s), "\n", " ") }

// Plain removes control and invisible characters and cuts the text after limit characters.
func Plain(s string, limit int) string {
	var b strings.Builder
	n, last := 0, rune(0)
	for _, r := range s {
		before := last
		last = r
		if n == limit {
			b.WriteString("...")
			break
		}
		switch {
		case r == '\n' || r == '\t':
			r = ' '
		case !Seen(before, r), r == utf8.RuneError:
			continue
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

var boundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// The most text that is searched. Real servers stay far below; without limits the patterns would need many seconds for a hostile one.
const (
	maxName        = 200
	maxDescription = 10_000
	maxTexts       = MaxToolBytes
	maxPage        = 500_000
)

func start(s string, limit int) string { return s[:min(len(s), limit)] }

// words splits a tool or input name into its words in lower case.
func words(name string) []string {
	name = start(name, maxName)
	name = boundary.ReplaceAllString(name, "${1} ${2}")
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// Words counts words. Scripts without spaces count two characters as a word.
func Words(s string) int {
	n, dense, in := 0, 0, false
	for _, r := range s {
		switch {
		case unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Thai):
			dense++
			in = false
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			if !in {
				n++
			}
			in = true
		case r != '\'' && r != '’':
			in = false
		}
	}
	return n + dense/2
}

// Tokens estimates how many tokens a model needs for a text: four bytes for one token.
func Tokens(text string) int { return (len(text) + 3) / 4 }
