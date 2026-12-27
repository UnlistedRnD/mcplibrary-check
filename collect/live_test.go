package collect

import (
	"net/http"
	"os"
	"testing"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// nameless asks as nobody in particular: a test is not our audit.
type nameless struct{ next http.RoundTripper }

func (n nameless) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", "contract-test/1.0")
	return n.next.RoundTrip(r)
}

// TestLiveVulnerabilities asks OSV about a version with known holes, to notice when its answers change.
func TestLiveVulnerabilities(t *testing.T) {
	if os.Getenv("LIVE_TEST") == "" {
		t.Skip("calls outside services; LIVE_TEST=1 switches it on")
	}
	a := &audit{c: newClient(Options{}, false)}
	a.c.http.Transport = nameless{a.c.http.Transport}
	p := check.Package{Registry: "npm", Name: "lodash", Version: "4.17.20"}
	a.holes(t.Context(), &p)
	if len(p.Holes) == 0 || p.Holes[0].ID == "" || p.HolesReason != "" {
		t.Errorf("%+v", p)
	}
}
