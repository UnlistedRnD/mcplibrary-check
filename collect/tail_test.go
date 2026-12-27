package collect

import (
	"strings"
	"testing"
)

func TestTheTailShowsTheError(t *testing.T) {
	for in, want := range map[string]string{
		"node:internal/modules/cjs/loader:1228\n  throw err;\n  ^\n\nError: Cannot find module '/x/a.js'\n    at Module._resolve (node:internal:1)\n    at node:internal:2 {\n  code: 'MODULE_NOT_FOUND'\n}\n\nNode.js v22.23.5\n": "Error: Cannot find module '/x/a.js'",
		"Traceback (most recent call last):\n  File \"a.py\", line 1\n    import x\nModuleNotFoundError: No module named 'x'\n":                                                                                                    "ModuleNotFoundError: No module named 'x'",
		"one\ntwo\nthree\nfour\n": "two three four",
		"":                        "",
	} {
		var kept tail
		_, _ = kept.Write([]byte(in))
		if got := kept.last(); !strings.HasPrefix(got, want) || want == "" && got != "" || strings.Contains(got, "Node.js v") {
			t.Errorf("%q", got)
		}
	}
}

func TestTheTailStartsWithAWholeWord(t *testing.T) {
	const secret = "Hq7#vLp2!mZr9Qx"
	for after := maxTail - len(secret); after < maxTail; after++ {
		var kept tail
		_, _ = kept.Write([]byte(strings.Repeat("x", 5000) + secret + strings.Repeat("y", after-20) + " it stopped\n"))
		if got := kept.last(); strings.Contains(got, secret[len(secret)-4:]) || !strings.Contains(got, "it stopped") {
			t.Errorf("%d: %.60s", after, got)
		}
	}
}
