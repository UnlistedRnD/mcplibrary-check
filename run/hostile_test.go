package run

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestHostileSettings reads files whose keys or anchors would take the YAML reader minutes and gigabytes. They come from a folder of a stranger.
func TestHostileSettings(t *testing.T) {
	none := func(string) (string, bool) { return "", false }
	var different strings.Builder
	for i := range 30_000 {
		fmt.Fprintf(&different, "k%d,", i)
	}
	names := strings.Builder{}
	for i := range 40_000 {
		fmt.Fprintf(&names, "${A%d}", i)
	}
	bomb := "env: {}\ntests:\n- {call: a, with: {a0: &a0 [1,1,1,1,1,1,1,1,1,1]"
	for i := range 4 {
		bomb += fmt.Sprintf(", a%d: &a%d [%s]", i+1, i+1, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d,", i), 10), ","))
	}
	bomb += "}}\n" + strings.Repeat("- {call: a, with: {x: *a4}}\n", 5000)
	for name, text := range map[string]string{
		"same keys":                 "env: {" + strings.Repeat("a,", 20_000) + "}",
		"different keys":            "env: {" + different.String() + "}",
		"few same keys, used often": "tests:\n- {call: a, with: &a {b: {" + strings.Repeat("a,", 999) + "}}}\n" + strings.Repeat("- {call: a, with: *a}\n", 20),
		"few same keys":             "tests:\n" + strings.Repeat("- {call: a, with: {b: {"+strings.Repeat("a,", 999)+"}}}\n", 20),
		"lists as keys":             "tests: [{call: a, with: {b: {" + strings.Repeat("[]: 1,", 900) + "}}}]",
		"an anchor":                 "tests:\n- {call: a, with: &city {city: Prague}}\n- {call: b, with: *city}\n",
		"fields that do not exist":  "tests: [" + strings.Repeat("{"+strings.Repeat("x", 50)+": 1},", 4000) + "]",
		"variables without a value": "env: {A: \"" + names.String() + "\"}",
		"keys of a call":            "tests: [{call: a, with: {b: {" + strings.Repeat("a,", 20_000) + "}}}]",
		"anchors in tests":          bomb,
		"large":                     "env: {" + strings.Repeat("a,", 2_500_000) + "}",
		"signs of a terminal":       `{"\e[2J\nforged": 1}`,
		"an anchor inside":          "tests: [{call: a, with: &a {b: *a}}]",
	} {
		if only := os.Getenv("ONLY"); only != "" && only != name {
			continue
		}
		begin := time.Now()
		_, err := Parse([]byte(text), none)
		took := time.Since(begin)
		if err == nil || len(err.Error()) > 300 || strings.ContainsAny(err.Error(), "\x1b\n") || took > 2*time.Second {
			t.Errorf("%s: %s, %.200v", name, took, err)
		}
	}
}
