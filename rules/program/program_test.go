package program

import (
	"strings"
	"testing"

	"github.com/UnlistedRnD/mcplibrary-check/rules"
)

// TestRules keeps the texts complete, and the codes apart from those of the website.
func TestRules(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range All {
		if _, website := rules.Get(r.Code); website || seen[r.Code] {
			t.Errorf("%s exists twice", r.Code)
		}
		seen[r.Code] = true
		if r.Passes == "" || r.Why == "" || r.Fix == "" || Problems[r.Code] == "" || len(r.Sources) == 0 || !strings.HasPrefix(r.Sources[0].URL, "https://") {
			t.Errorf("%s is not complete", r.Code)
		}
	}
	for code := range Problems {
		if !seen[code] {
			t.Errorf("the text %s belongs to nothing", code)
		}
	}
}
