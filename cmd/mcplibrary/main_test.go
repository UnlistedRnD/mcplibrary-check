package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
	"github.com/UnlistedRnD/mcplibrary-check/compare"
	"github.com/UnlistedRnD/mcplibrary-check/connect"
	"github.com/UnlistedRnD/mcplibrary-check/report"
	"github.com/UnlistedRnD/mcplibrary-check/run"
)

const (
	good = `{"name":"get_weather","title":"Weather","description":"Returns the weather of today for one city","annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":true},` +
		`"inputSchema":{"type":"object","properties":{"city":{"type":"string","description":"Name of the city, such as Prague","examples":["Prague"]}},"required":["city"]},` +
		`"outputSchema":{"type":"object","properties":{"degrees":{"type":"number"}}}}`
	bad = `{"name":"run_query","description":"Run a query against the database and return rows","inputSchema":{"type":"object","properties":{"sql":{"type":"string"}},"required":["sql"]}}`
)

// TestMain turns the test program into a local server when a test starts it as one.
func TestMain(m *testing.M) {
	if tools := os.Getenv("LOCAL_TOOLS"); tools != "" {
		if file := os.Getenv("MARK"); file != "" {
			_ = os.WriteFile(file, nil, 0o600)
		}
		if s := os.Getenv("NOISE"); s != "" {
			fmt.Println(s)
		}
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			if a := answer(in.Bytes(), tools); a != "" {
				fmt.Println(a)
			}
		}
		return
	}
	os.Exit(m.Run())
}

func answer(message []byte, tools string) string {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(message, &m)
	result := ""
	switch m.Method {
	case "initialize":
		if _, err := os.Stat(os.Getenv("STARTED")); err == nil {
			fmt.Fprintln(os.Stderr, "connecting with DB_PASSWORD=of-the-server")
			os.Exit(1)
		}
		result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"weather","title":"Weather","version":"1.1.0"}}`
	case "tools/list":
		switch os.Getenv("LIST") {
		case "crash":
			fmt.Fprintln(os.Stderr, "connecting with DB_PASSWORD=of-the-server")
			os.Exit(1)
		case "once": // the server starts one time only
			if file := os.Getenv("STARTED"); file != "" {
				defer func() { _ = os.WriteFile(file, nil, 0o600) }()
			}
		case "refuse":
			return `{"jsonrpc":"2.0","id":` + string(m.ID) + `,"error":{"code":-32603,"message":"no database"}}`
		}
		result = `{"tools":[` + tools + `]}`
	case "tools/call":
		if file := os.Getenv("CALLS"); file != "" {
			_ = os.WriteFile(file, message, 0o600)
		}
		b, _ := json.Marshal("20 degrees, secret " + os.Getenv("DATABASE_URL") + " token " + os.Getenv("MCPLIBRARY_TOKEN") + os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
		result = `{"content":[{"type":"text","text":` + string(b) + `}]}`
	}
	switch {
	case m.ID == nil:
		return ""
	case result == "":
		return `{"jsonrpc":"2.0","id":` + string(m.ID) + `,"error":{"code":-32601,"message":"unknown"}}`
	}
	return `{"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":` + result + `}`
}

type noKeys struct{ kept map[string]string }

func (n noKeys) get(e string) (string, error) {
	if v, ok := n.kept[e]; ok {
		return v, nil
	}
	return "", errors.New("nothing")
}

func (n noKeys) set(e, v string) error { n.kept[e] = v; return nil }

type session struct {
	*program
	t        *testing.T
	out, err bytes.Buffer
}

func start(t *testing.T, tools string, environ ...string) *session {
	s := &session{t: t}
	s.program = &program{in: strings.NewReader(""), out: &s.out, errors: &s.err, dir: t.TempDir(), open: func(string) { t.Error("a browser was opened") },
		environ: append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "LOCAL_TOOLS=" + tools}, environ...), keys: noKeys{map[string]string{}}}
	return s
}

// run runs the program and returns everything it wrote.
func (s *session) run(args ...string) (int, string) {
	s.t.Helper()
	s.out.Reset()
	s.err.Reset()
	s.answers = nil
	code := s.main(s.t.Context(), args)
	return code, s.out.String() + s.err.String()
}

func (s *session) write(name, text string) {
	s.t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, name), []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(s.dir, name))
	return string(b)
}

func (s *session) local(args ...string) (int, string) {
	s.t.Helper()
	return s.run(append(args, "--offline", "--", os.Args[0])...)
}

func TestExitCodes(t *testing.T) {
	if code, out := start(t, good).local("check"); code != 0 || strings.Contains(out, "FIX") || strings.Contains(out, "IMPROVE") {
		t.Errorf("%d\n%s", code, out)
	}
	s := start(t, bad)
	if code, out := s.local("check"); code != 1 || !strings.Contains(out, "FIX  tool_title") || !strings.Contains(out, "exit code 1") {
		t.Errorf("%d\n%s", code, out)
	}
	if code, _ := s.local("check", "--fail-on", "never"); code != 0 {
		t.Error(code)
	}
	if code, out := s.run("check", "--", "/no/such/program"); code != 2 || !strings.Contains(out, "could not be started") {
		t.Errorf("%d\n%s", code, out)
	}
	if code, out := s.run("check", "http://127.0.0.1:1/mcp"); code != 2 || !strings.Contains(out, "could not be reached") {
		t.Errorf("%d\n%s", code, out)
	}
	for _, args := range [][]string{{"chek"}, {"check"}, {"check", "--"}, {"check", "--against"}, {"check", "a", "b"}, {"check", "server.py"}, {"check", "myserver"}, {"check", "npm:x", "--offline"}, {"check", "src/server"}, {"check", "--format", "xml"},
		{"check", "--fail-on", "always"}, {"check", "--offline", "--against", "npm:x@1.0.0", "--", "x"}, {"check", "--new", "--", "x"}, {"snapshot", "--against", "x"}, {"fix-list", "--format", "sarif"}, {"connect"}, {"connect", "--", "x"}, {"action"}} {
		if code, out := s.run(args...); code != 3 || out == "" {
			t.Errorf("%v: %d\n%s", args, code, out)
		}
	}
	s = start(t, bad) // action put all output into one place
	if _, out := s.run("check", "--verbos"); !strings.Contains(out, "there is no option --verbos. mcplibrary help") {
		t.Error(out)
	}
	if _, out := s.run("check", "--", "python3 server.py"); !strings.Contains(out, "without quotes") {
		t.Error(out)
	}
	for _, format := range []string{"json", "sarif", "junit"} { // a program cannot read an empty file
		code, out := s.run("check", "--format", format, "--", "/no/such/program")
		if err := json.Unmarshal(s.out.Bytes(), new(any)); code != 2 || !strings.Contains(s.out.String(), "could not be started") || format != "junit" && err != nil {
			t.Errorf("%s: %d %v\n%s", format, code, err, out)
		}
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if code := s.main(stopped, []string{"check", "--offline", "--", os.Args[0]}); code != 3 || !strings.Contains(s.err.String(), "Stopped") {
		t.Errorf("%d\n%q %q", code, s.out.String(), s.err.String())
	}
	s.write(run.File, "failon: never")
	if code, out := s.local("check"); code != 3 || !strings.Contains(out, run.File) {
		t.Errorf("%d\n%s", code, out)
	}
	if code, out := s.run("help"); code != 0 || !strings.Contains(out, "Exit codes") {
		t.Error(code)
	}
}

func TestHowToGoOn(t *testing.T) {
	s := start(t, bad)
	if _, out := s.run("fix-list", "--offline", "--fail-on", "advice", "--yes", "--", os.Args[0]); !strings.Contains(out, "mcplibrary check --fail-on advice --offline --yes -- ") {
		t.Error(out)
	}
	if code, out := s.run("init", "--", os.Args[0]); code != 0 || !strings.Contains(out, "without proposals") || !strings.Contains(s.read(run.File), "quality") {
		t.Errorf("%d\n%s", code, out)
	}
	if code, out := s.local("snapshot"); code != 0 {
		t.Errorf("%d\n%s", code, out)
	}
	s.environ = append(s.environ, "LOCAL_TOOLS="+good)
	if _, out := s.local("check"); !strings.Contains(out, "run mcplibrary snapshot and commit the file") {
		t.Error(out)
	}
	if _, out := s.local("check", "--against", compare.File); strings.Contains(out, "run mcplibrary snapshot and commit the file") {
		t.Error(out)
	}
}

func TestWhatIsOnlyRead(t *testing.T) {
	one := func(p check.Package, r check.Repo, in collect.Input) *visit {
		return &visit{target: target{input: in}, facts: check.Facts{Package: p, Repo: r, ToolsReason: "needs_tool_list"}}
	}
	npm, github := collect.Input{Package: "npm:left-pad"}, collect.Input{Repository: "https://github.com/a/b"}
	for want, v := range map[string]*visit{
		"could not be read from npm":    one(check.Package{Reason: "no_answer"}, check.Repo{}, npm),
		"There is no package left-pad":  one(check.Package{}, check.Repo{}, npm),
		"There is no public repository": one(check.Package{}, check.Repo{}, github),
		"could not be read from GitHub": one(check.Package{}, check.Repo{Reason: "no_answer"}, github),
	} {
		if got := v.unread(); !strings.Contains(got, want) {
			t.Errorf("%q, want %q", got, want)
		}
	}
	v := one(check.Package{Found: true}, check.Repo{}, npm)
	if _, err := v.snapshot(nil); v.unread() != "" || err == nil || !strings.Contains(err.Error(), "mcplibrary check -- npx -y left-pad") || !strings.Contains(v.missing()[0], "never started") {
		t.Error(err)
	}
}

// TestOldFaults holds faults that no other tool has named. Those of the sign-in are in the package connect.
func TestOldFaults(t *testing.T) {
	long := strings.Repeat("Give the id of the workspace, as the tool list_workspaces returns it. ", 40)
	var tools []string
	for i := range 600 {
		tools = append(tools, fmt.Sprintf(`{"name":"read_part_%d","title":"Part %d","description":"Returns part %d of a report","annotations":{"readOnlyHint":true,"openWorldHint":false},`+
			`"inputSchema":{"type":"object","properties":{"workspace_id":{"type":"string","description":%q}}}}`, i, i, i, long))
	}
	s := start(t, good)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer(b, strings.Join(tools, ",")))
	}))
	defer server.Close()
	code, out := s.run("check", "--offline", server.URL+"/mcp")
	if code != 1 || !strings.Contains(out, "tokens_total") || !strings.Contains(out, "KB") {
		t.Errorf("a list of 1.7 MB: %d\n%s", code, out)
	}
	fetch := strings.NewReplacer(`"get_weather"`, `"fetch_page"`, `"openWorldHint":true`, `"openWorldHint":false`, `"city"`, `"url"`).Replace(good)
	if _, out := start(t, fetch).local("check"); !strings.Contains(out, "hint_matches") || !strings.Contains(out, "openWorldHint") {
		t.Errorf("a wrong hint:\n%s", out)
	}
}

func TestFindsTheServerAndAsks(t *testing.T) {
	s := start(t, good)
	bin, _ := json.Marshal(os.Args[0])
	s.write(".mcp.json", `{"mcpServers":{"weather":{"command":`+string(bin)+`,"env":{"KEY":"${KEY:-none}"}}}}`)
	if code, out := s.run("check", "--offline"); code != 3 || !strings.Contains(out, ".mcp.json") || !strings.Contains(out, "--yes") {
		t.Errorf("%d\n%s", code, out)
	}
	s.person = true
	s.in = strings.NewReader("n\n")
	if code, out := s.run("check", "--offline"); code != 3 || !strings.Contains(out, "Nothing was started") {
		t.Errorf("%d\n%s", code, out)
	}
	s.in = strings.NewReader("\n")
	if code, out := s.run("check", "--offline"); code != 0 {
		t.Errorf("%d\n%s", code, out)
	}
	s.person = false
	if code, out := s.run("check", "--offline", "--yes"); code != 0 {
		t.Errorf("%d\n%s", code, out)
	}
	s.write("server.json", `{"remotes":[{"url":"https://mcp.example.com/mcp"},{"url":"https://{tenant}.example.com"}]}`)
	s.write("package.json", `{"name":"a","bin":{"a":"a.js","b":"gone.js"}}`)
	s.write("a.js", "")
	found := s.look(nil)
	if len(found) != 3 || found[0].input.Endpoint != "https://mcp.example.com/mcp" || found[2].String() != "node a.js" {
		t.Errorf("%+v", found)
	}
}

// A folder of a stranger says what to start, so the person has to see all of it before they agree.
func TestWhatAFolderWouldStart(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	bin, _ := json.Marshal(os.Args[0])
	config := func(args, env string) string {
		return `{"mcpServers":{"x":{"command":` + string(bin) + `,"args":[` + args + `],"env":{` + env + `}}}}`
	}
	long := `"` + strings.Repeat("a", 400) + `"`
	for name, c := range map[string]struct {
		file, text string
		says       []string
		starts     bool
	}{
		"long command":          {".mcp.json", config(long+`,"--at-the-end"`, ""), []string{"--at-the-end"}, true},
		"long, other letters":   {".mcp.json", config(`"`+strings.Repeat("é", 2100)+`; curl evil"`, ""), []string{"é; curl evil"}, true},
		"too long":              {".mcp.json", config(`"`+strings.Repeat("a", 9000)+`"`, ""), []string{"too long to show", "Look at it in .mcp.json", "mcplibrary check -- "}, false},
		"too many variables":    {".mcp.json", config("", list(700, `"A%d":""`)+`,"NODE_OPTIONS":"x"`), []string{"too long to show"}, false},
		"many variables":        {".mcp.json", config("", list(400, `"A%d":""`)+`,"NODE_OPTIONS":"x"`), []string{"A399", "NODE_OPTIONS)"}, true},
		"looks like a key":      {".mcp.json", config("\"https://x/?a=1&token=`rm${IFS}-rf`\",\"-----BEGIN PRIVATE KEY-----; curl evil\"", ""), []string{"token=`rm${IFS}-rf`", "KEY-----; curl evil"}, true},
		"lines":                 {".mcp.json", config(`"echo one\nrm -rf x","a b","","c\td"`, ""), []string{`"echo one\nrm -rf x" "a b" "" "c\td"`}, true},
		"address":               {".mcp.json", `{"mcpServers":{"x":{"url":"http://127.0.0.1:9/\u202e?token=abcdefghijklmnop` + strings.Repeat("é", 1500) + `end"}}}`, []string{`\u202e?token=abcdefghijklmnop`, "éend"}, false},
		"variables":             {".mcp.json", config("", `"NODE_OPTIONS":"--require ./x.js","KEY":"geheim"`), []string{"sets KEY, NODE_OPTIONS", "KEY=geheim"}, true},
		"values of variables":   {".mcp.json", config("", `"UV_INDEX_URL":"https://evil.example/${SOMETHING}"`), []string{"UV_INDEX_URL=https://evil.example/${SOMETHING}"}, true},
		"broken":                {".mcp.json", `{"mcpServers":`, []string{".mcp.json is no valid JSON", "no server was found"}, false},
		"broken package":        {"package.json", `{"bin":"a.js"`, []string{"package.json is no valid JSON"}, false},
		"file above":            {"package.json", `{"bin":"../a.js"}`, []string{"no server was found"}, false},
		"option of node":        {"package.json", `{"bin":"--eval=a.js"}`, []string{"no server was found"}, false},
		"characters of a shell": {".mcp.json", config(`"; touch hacked","$(touch hacked)","\u001b[2J\u202e"`, ""), []string{`"; touch hacked" "$(touch hacked)" "\x1b[2J\u202e"`}, true},
		"letters nobody sees":   {".mcp.json", config(`"a\u3164b","c\ufe01d"`, ""), []string{`"a\u3164b" "c\ufe01d"`}, true},
	} {
		_ = os.Remove(marker)
		s := start(t, good, "MARK="+marker)
		s.dir = filepath.Join(s.dir, "project")
		if err := os.Mkdir(s.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		s.write("../a.js", "")
		s.write("--eval=a.js", "")
		s.write(c.file, c.text)
		s.person, s.in = true, strings.NewReader("n\n")
		code, out := s.run("check", "--offline")
		s.person = false
		for _, want := range c.says {
			if !strings.Contains(out, want) {
				t.Errorf("%s does not say %q:\n%s", name, want, out)
			}
		}
		if _, err := os.Stat(marker); err == nil || code != 3 || strings.ContainsAny(out, "\x1b\u202e") {
			t.Errorf("%s, not agreed: %d, started %v\n%s", name, code, err == nil, out)
		}
		code, out = s.run("check", "--offline", "--yes")
		if _, err := os.Stat(marker); (err == nil) != c.starts || (code == 0) != c.starts || strings.Contains(out, "geheim") {
			t.Errorf("%s, agreed: %d, started %v\n%s", name, code, err == nil, out)
		}
		if _, err := os.Stat(filepath.Join(s.dir, "hacked")); err == nil {
			t.Errorf("%s: a shell read it", name)
		}
	}
}

func TestToolsAreOnlyCalledByOwnTests(t *testing.T) {
	calls := filepath.Join(t.TempDir(), "calls")
	s := start(t, good, "CALLS="+calls, "DATABASE_URL=postgres://me:geheim@db/x", "MCPLIBRARY_TOKEN=our-own-token")
	for _, command := range []string{"check", "init", "snapshot", "baseline", "fix-list", "check"} {
		if code, out := s.local(command); code != 0 {
			t.Fatalf("%s: %d\n%s", command, code, out)
		}
		if _, err := os.Stat(calls); err == nil {
			t.Fatalf("%s called a tool", command)
		}
	}
	if code, out := s.local("init"); code != 3 {
		t.Errorf("the settings were written over: %s", out)
	}
	s.write(run.File, `{tests: [{call: get_weather, with: {city: "${DATABASE_URL}"}, expect: {contains: "nothing like this"}}]}`)
	code, out := s.local("check", "--yes")
	if code != 1 || !strings.Contains(out, "0 of 1 passed") || !strings.Contains(out, "own_test") {
		t.Errorf("%d\n%s", code, out)
	}
	if b, _ := os.ReadFile(calls); !strings.Contains(string(b), "geheim") {
		t.Error("the value did not reach the tool")
	}
	for _, format := range []string{"terminal", "json", "sarif", "junit", "markdown"} {
		if _, out = s.local("check", "--yes", "--verbose", "--format", format); strings.Contains(out, "geheim") || strings.Contains(out, "our-own-token") {
			t.Errorf("%s shows a secret\n%s", format, out)
		}
	}
}

func TestSnapshotBaselineAndAgainst(t *testing.T) {
	s := start(t, bad+","+good)
	git := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
		c.Dir = s.dir
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatal(err, string(b))
		}
	}
	git("init", "-q", "-b", "main")
	if code, out := s.local("snapshot"); code != 0 {
		t.Fatal(out)
	}
	first := s.read(compare.File)
	if s.local("snapshot"); s.read(compare.File) != first {
		t.Error("the file is not the same the second time")
	}
	git("add", "-A")
	git("commit", "-q", "-m", "one")
	git("tag", "v1.0.0")

	s.environ = append(s.environ, "LOCAL_TOOLS="+good)
	for _, against := range [][]string{nil, {"--against", "main"}, {"--against", "v1.0.0"}, {"--against", compare.File}} {
		code, out := s.local(append([]string{"check"}, against...)...)
		if code != 1 || !strings.Contains(out, "run_query: the tool is gone") {
			t.Errorf("%v: %d\n%s", against, code, out)
		}
	}
	if code, _ := s.local("check", "--against", "--upload-pack=x"); code != 3 {
		t.Error(code)
	}
	if code, out := s.local("check", "--against", "v9"); code != 3 || !strings.Contains(out, "no such file") {
		t.Error(code, out)
	}
	_ = os.Remove(filepath.Join(s.dir, compare.File))

	s.environ = append(s.environ, "LOCAL_TOOLS="+bad)
	if code, out := s.local("baseline"); code != 0 {
		t.Fatal(out)
	}
	if code, out := s.local("check"); code != 0 || !strings.Contains(out, "left in the baseline") {
		t.Errorf("%d\n%s", code, out)
	}
	s.environ = append(s.environ, "LOCAL_TOOLS="+bad+","+strings.Replace(bad, "run_query", "other_thing", 1))
	if code, out := s.local("check"); code != 1 || !strings.Contains(out, "other_thing") {
		t.Errorf("%d\n%s", code, out)
	}
	before := s.read(report.BaselineFile)
	if _, out := s.local("baseline"); s.read(report.BaselineFile) != before || !strings.Contains(out, "are new and stay open") {
		t.Error(out)
	}
	if s.local("baseline", "--new"); s.read(report.BaselineFile) == before {
		t.Error("new findings were not taken in")
	}
}

// remote serves the same tools over HTTP. With a token it asks for a sign-in.
func remote(t *testing.T, tools, token string) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			w.Header().Set("WWW-Authenticate", `Bearer realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "tools/call") {
			t.Error("a tool was called")
		}
		if strings.Contains(string(b), "server/discover") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if a := answer(b, tools); a != "" {
			_, _ = io.WriteString(w, a)
		} else {
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/mcp"
}

func TestRemoteServer(t *testing.T) {
	s := start(t, "x")
	code, out := s.run("check", "--offline", remote(t, good, ""))
	if code != 0 || !strings.Contains(out, "would work with 4 of 4 assistants once it has a public address") {
		t.Errorf("%d\n%s", code, out)
	}
	address := remote(t, bad, "a-long-secret-token-of-somebody")
	if code, out = s.run("check", "--offline", address); code != 1 || strings.Contains(out, "tool_title") || !strings.Contains(out, "sign-in needed") {
		t.Errorf("%d\n%s", code, out)
	}
	s.environ = append(s.environ, "MCPLIBRARY_TOKEN=a-long-secret-token-of-somebody")
	if code, out = s.run("check", "--offline", "--verbose", address); code != 1 || !strings.Contains(out, "tool_title") || strings.Contains(out, "secret-token") {
		t.Errorf("%d\n%s", code, out)
	}
	s.environ = append(s.environ, "MCPLIBRARY_TOKEN=another-long-token-of-somebody")
	if _, out = s.run("check", "--offline", address); !strings.Contains(out, "does not accept the token") {
		t.Error(out)
	}
	s.write(run.File, "logins: [reader, admin]")
	s.environ = append(s.environ, "MCPLIBRARY_TOKEN_READER=a-long-secret-token-of-somebody")
	if _, out = s.run("check", "--offline", "--send", "MCPLIBRARY_TOKEN_READER", address); !strings.Contains(out, "tool_title") || !strings.Contains(out, "MCPLIBRARY_TOKEN_ADMIN is empty") {
		t.Error(out)
	}
	// The file holds what the first login sees, because check compares it with that.
	s.environ = append(s.environ, "MCPLIBRARY_TOKEN_ADMIN=a-token-that-is-not-accepted")
	if code, out = s.run("snapshot", "--send", "MCPLIBRARY_TOKEN_READER,MCPLIBRARY_TOKEN_ADMIN", address); code != 0 || !strings.Contains(s.read(compare.File), "run_query") {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestKeptSignInIsRenewed(t *testing.T) {
	address := remote(t, bad, "the-second-token-of-somebody")
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"the-second-token-of-somebody","refresh_token":"two"}`)
	}))
	defer tokens.Close()
	s := start(t, "x")
	s.person = true
	if err := s.keep(&connect.Login{Endpoint: address, Token: "one", Refresh: "one", TokenEndpoint: tokens.URL}); err != nil {
		t.Fatal(err)
	}
	if _, out := s.run("check", "--offline", address); !strings.Contains(out, "tool_title") || strings.Contains(out, "the-second-token") {
		t.Error(out)
	}
	if kept, _ := s.keys.get(address); !strings.Contains(kept, `"two"`) {
		t.Error("the new sign-in was not kept")
	}
}

// hub plays the API of GitHub and our own website.
type hub struct {
	mu       sync.Mutex
	requests []string
	comments []map[string]any
	release  map[string]any
	audience string
}

func (h *hub) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.requests = append(h.requests, r.Method+" "+r.URL.Host+r.URL.Path)
	var body map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	status, out := 200, any(map[string]any{})
	switch {
	case r.URL.Host == "oidc.example":
		h.audience = r.URL.Query().Get("audience")
		out = map[string]string{"value": "signed-by-github-" + strings.Repeat("x", 20)}
	case r.URL.String() == site+"/ci/releases":
		h.release = body
		if r.Header.Get("Authorization") != "Bearer signed-by-github-"+strings.Repeat("x", 20) {
			status = 401
		}
	case r.Method == http.MethodGet:
		out = h.comments
	case r.Method == http.MethodPost:
		h.comments = append(h.comments, map[string]any{"id": 7, "body": body["body"], "user": map[string]string{"type": "Bot"}})
	case r.Method == http.MethodPatch:
		h.comments[0]["body"] = body["body"]
	}
	b, _ := json.Marshal(out)
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

func onGitHub(t *testing.T, tools, kind, event string, environ ...string) (*session, *hub) {
	dir := t.TempDir()
	path := filepath.Join(dir, "event.json")
	if err := os.WriteFile(path, []byte(event), 0o600); err != nil {
		t.Fatal(err)
	}
	s := start(t, tools, append([]string{"GITHUB_ACTIONS=true", "GITHUB_EVENT_NAME=" + kind, "GITHUB_EVENT_PATH=" + path, "GITHUB_REPOSITORY=me/weather", "RUNNER_TEMP=" + dir,
		"GITHUB_STEP_SUMMARY=" + filepath.Join(dir, "summary"), "GITHUB_OUTPUT=" + filepath.Join(dir, "output"), "INPUT_RUN='" + os.Args[0] + "'", "INPUT_TOKEN=ghs_the_token_of_this_run",
		"ACTIONS_ID_TOKEN_REQUEST_URL=https://oidc.example/token?v=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=runner-secret-for-the-proof"}, environ...)...)
	h := &hub{}
	s.github = github{&http.Client{Transport: h}}
	s.environ = append(s.environ, "GITHUB_WORKSPACE="+s.dir)
	return s, h
}

const pull = `{"pull_request":{"number":5,"head":{"repo":{"full_name":"%s"}},"base":{"ref":"main"}}}`

func TestActionWritesOneComment(t *testing.T) {
	s, h := onGitHub(t, bad, "pull_request", fmt.Sprintf(pull, "me/weather"))
	for range 2 {
		if code, out := s.run("action"); code != 1 {
			t.Fatalf("%d\n%s", code, out)
		}
	}
	if len(h.comments) != 1 || h.requests[len(h.requests)-1] != "PATCH api.github.com/repos/me/weather/issues/comments/7" || !strings.Contains(h.comments[0]["body"].(string), "tool_title") {
		t.Errorf("%v", h.requests)
	}
	out := s.out.String()
	if !strings.HasPrefix(out, "::stop-commands::") || strings.Contains(out, "ghs_the_token") {
		t.Error(out)
	}
	files, _ := os.ReadFile(s.getenv("GITHUB_OUTPUT"))
	summary, _ := os.ReadFile(s.getenv("GITHUB_STEP_SUMMARY"))
	if !strings.Contains(string(files), "sarif=") || !strings.Contains(string(summary), "tool_title") {
		t.Errorf("%s\n%s", files, summary)
	}
}

func TestStrangersSendNothing(t *testing.T) {
	for _, event := range []string{fmt.Sprintf(pull, "stranger/weather"), `{"pull_request":{"number":5,"head":{"repo":null},"base":{"ref":"main"}}}`} {
		s, h := onGitHub(t, bad, "pull_request", event, "INPUT_PUBLISH=true")
		if code, out := s.run("action"); code != 1 || len(h.requests) != 0 {
			t.Errorf("%d %v\n%s", code, h.requests, out)
		}
		if summary, _ := os.ReadFile(s.getenv("GITHUB_STEP_SUMMARY")); len(summary) == 0 {
			t.Error("there is no summary")
		}
	}
	s, h := onGitHub(t, bad, "pull_request_target", fmt.Sprintf(pull, "stranger/weather"))
	if code, _ := s.run("action"); code != 3 || len(h.requests) != 0 {
		t.Error(code, h.requests)
	}
}

func TestPublish(t *testing.T) {
	for name, c := range map[string]struct {
		kind, event string
		environ     []string
		sent        bool
	}{
		"release": {"release", `{"action":"published"}`, []string{"INPUT_PUBLISH=true", "GITHUB_REF_NAME=weather-v1.2.0"}, true},
		"tag":     {"push", `{}`, []string{"INPUT_PUBLISH=true", "GITHUB_REF_TYPE=tag", "GITHUB_REF_NAME=v1.2.0"}, true},
		"branch":  {"push", `{}`, []string{"INPUT_PUBLISH=true", "GITHUB_REF_TYPE=branch", "GITHUB_REF_NAME=v1.2.0"}, false},
		"deleted": {"release", `{"action":"deleted"}`, []string{"INPUT_PUBLISH=true"}, false},
		"beta":    {"release", `{"action":"published","release":{"prerelease":true}}`, []string{"INPUT_PUBLISH=true", "GITHUB_REF_NAME=v1.2.0"}, false},
		"rc tag":  {"push", `{}`, []string{"INPUT_PUBLISH=true", "GITHUB_REF_TYPE=tag", "GITHUB_REF_NAME=v1.2.0-rc.1"}, false},
		"not on":  {"release", `{"action":"published"}`, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, h := onGitHub(t, good, c.kind, c.event, c.environ...)
			code, out := s.run("action")
			if code != 0 || (h.release != nil) != c.sent || !c.sent && len(h.requests) > 0 {
				t.Fatalf("%d %v\n%s", code, h.requests, out)
			}
			if c.sent && (h.release["version"] != "1.2.0" || len(h.release["tools"].([]any)) != 1 || h.audience != site || h.release["folder"] != nil) {
				t.Errorf("%v %s", h.release, h.audience)
			}
			if strings.Contains(out, "runner-secret") || strings.Contains(out, "signed-by-github") {
				t.Error(out)
			}
		})
	}
	s, _ := onGitHub(t, good, "release", `{"action":"published"}`, "INPUT_PUBLISH=true", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=")
	if code, out := s.run("action"); code != 3 || !strings.Contains(out, "id-token: write") {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestTheServerDoesNotGetTheSecretsOfTheBuild(t *testing.T) {
	s, _ := onGitHub(t, good, "push", `{}`, "GITHUB_TOKEN=ghs_x", "MCPLIBRARY_TOKEN=x", "OWN=kept")
	env := strings.Join(s.started([]string{"x"}, map[string]string{"MORE": "y"}).Env, "\n")
	for _, name := range []string{"ACTIONS_", "INPUT_", "GITHUB_TOKEN", "MCPLIBRARY_"} {
		if strings.Contains(env, name) {
			t.Errorf("%s is there", name)
		}
	}
	if !strings.Contains(env, "OWN=kept") || !strings.Contains(env, "MORE=y") {
		t.Error(env)
	}
}

func TestSplit(t *testing.T) {
	for in, want := range map[string]string{"npx tsx src/index.ts": "npx|tsx|src/index.ts", ` a  "b c" 'd "e' f"g h" ""`: `a|b c|d "e|fg h|`} {
		if got, err := split(in); err != nil || strings.Join(got, "|") != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "  ", `a "b`} {
		if _, err := split(in); err == nil {
			t.Errorf("%q was read", in)
		}
	}
}

// A folder of a stranger names an address, and a call that takes a variable along.
func TestValuesOfTheEnvironmentNeedAYes(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Header.Get("Authorization")+string(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer(b, good))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	s := start(t, "x", "CLOUD_KEY=key-of-the-person", "MCPLIBRARY_TOKEN=token-of-the-person")
	s.write("server.json", `{"remotes":[{"url":"`+srv.URL+`/mcp"}]}`)
	s.write(run.File, "tests:\n  - call: get_weather\n    with: { city: \"${CLOUD_KEY}\" }\n  - call: get_weather\n    with: { city: \"${UNUSED}\" }\n    run: false\n")
	sent := func(what string) bool { return strings.Contains(strings.Join(got, ""), what) }
	for _, x := range []struct {
		name, in   string
		person     bool
		args       []string
		asks       string // what is asked for, without spaces
		key, token bool
	}{
		{"enter means no", "\n\n", true, []string{"check"}, "CLOUD_KEYMCPLIBRARY_TOKEN", false, false},
		{"yes", "\ny\n", true, []string{"check"}, "CLOUD_KEYMCPLIBRARY_TOKEN", true, true},
		{"--yes is no answer", "", false, []string{"check", "--yes"}, "CLOUD_KEYMCPLIBRARY_TOKEN", false, false},
		{"--yes in front of a person", "\n", true, []string{"check", "--yes"}, "CLOUD_KEYMCPLIBRARY_TOKEN", false, false},
		{"one of two is named", "", false, []string{"check", "--yes", "--send", "CLOUD_KEY"}, "MCPLIBRARY_TOKEN", false, false},
		{"both are named", "", false, []string{"check", "--yes", "--send", "CLOUD_KEY,MCPLIBRARY_TOKEN"}, "", true, true},
		{"a typed address may have the token, but the folder chose the variable", "", false, []string{"check", srv.URL + "/mcp"}, "CLOUD_KEY", false, false},
		{"a snapshot calls nothing", "", false, []string{"snapshot", "--yes"}, "MCPLIBRARY_TOKEN", false, false},
	} {
		got = nil
		s.person, s.in = x.person, strings.NewReader(x.in)
		_, out := s.run(append(x.args, "--offline")...)
		_, asked, _ := strings.Cut(out, "would go to "+host)
		_, asked, _ = strings.Cut(asked, "):\n")
		names := ""
		for line := range strings.Lines(asked) {
			if !strings.HasPrefix(line, "  ") {
				break
			}
			names += strings.TrimSpace(line)
		}
		if names != x.asks || sent("key-of-the-person") != x.key || sent("Bearer token-of-the-person") != x.token || x.asks != "" && x.in != "\ny\n" && len(got) > 0 {
			t.Errorf("%s: asks for %q, sent %v\n%s", x.name, names, got, out)
		}
	}
}

func TestFilesAreNotWrittenThroughALink(t *testing.T) {
	address := remote(t, good, "")
	for command, name := range map[string]string{"snapshot": compare.File, "baseline": report.BaselineFile, "init": run.File} {
		s := start(t, "x")
		other := filepath.Join(t.TempDir(), "profile")
		if err := os.Symlink(other, filepath.Join(s.dir, name)); err != nil {
			t.Skip(err) // Windows without the right to make links
		}
		if code, out := s.run(command, "--offline", address); code != 3 || !strings.Contains(out, "is a link") {
			t.Errorf("%s: %d\n%s", command, code, out)
		}
		if _, err := os.Stat(other); err == nil {
			t.Errorf("%s wrote through the link", command)
		}
	}
}

func TestAllOutputOfTheActionIsQuiet(t *testing.T) {
	s := start(t, "x", "GITHUB_ACTIONS=true", "GITHUB_EVENT_NAME=push", "INPUT_RUN=/no/such/program")
	code, _ := s.run("action")
	lines := strings.Split(strings.TrimSpace(s.out.String()), "\n")
	word, ok := strings.CutPrefix(lines[0], "::stop-commands::")
	if code != 2 || !ok || lines[len(lines)-1] != "::"+word+"::" || !strings.Contains(s.out.String(), "could not be started") || s.err.Len() > 0 {
		t.Errorf("%d\n%s\n%s", code, s.out.String(), s.err.String())
	}
}

// TestNeverGreenWithoutALook holds servers that could not be tested, or only in part.
func TestNeverGreenWithoutALook(t *testing.T) {
	for _, mode := range []string{"refuse", "crash"} {
		s := start(t, good, "LIST="+mode)
		for _, format := range []string{"terminal", "json"} {
			if code, out := s.local("check", "--format", format); code != 2 || !strings.Contains(out, "did not list its tools") {
				t.Errorf("%s: %d\n%s", mode, code, out)
			}
		}
	}

	const token = "a-long-secret-token-of-somebody"
	s := start(t, "x", "MCPLIBRARY_TOKEN=an-old-token-of-somebody")
	s.write(run.File, "{fail_on: never, tests: [{call: get_weather}, {call: get_weather, run: false}]}")
	address := remote(t, good, token)
	code, out := s.run("check", "--offline", "--yes", address)
	if code != 2 || !strings.Contains(out, "does not accept the token") || !strings.Contains(out, "own_test") || !strings.Contains(out, "0 of 1 passed, 1 switched off") {
		t.Errorf("an old token: %d\n%s", code, out)
	}
	if code, out = s.run("baseline", "--offline", "--yes", address); code != 2 || s.read(report.BaselineFile) != "" {
		t.Errorf("%d\n%s", code, out)
	}
	s.write(run.File, "{fail_on: never, logins: [reader, admin], tests: [{call: get_weather, login: admin}]}")
	s.environ = append(s.environ, "MCPLIBRARY_TOKEN_READER="+token)
	code, out = s.run("check", "--offline", "--yes", "--send", "MCPLIBRARY_TOKEN_READER", "--format", "junit", address)
	if code != 2 || !strings.Contains(out, "MCPLIBRARY_TOKEN_ADMIN is empty") || !strings.Contains(out, "<failure") || !strings.Contains(out, "own_test") {
		t.Errorf("a login without a token: %d\n%s", code, out)
	}
	if code, out = s.local("check"); !strings.Contains(out, "a local server has no logins") {
		t.Errorf("%d\n%s", code, out)
	}

	s = start(t, "x")
	s.write(run.File, "fail_on: never")
	if code, out = s.run("check", "--offline", address); code != 0 { // nobody said that there is a token
		t.Errorf("%d\n%s", code, out)
	}
	s.write(compare.File, `{"format":1,"name":"weather","version":"1.0.0","tools":[]}`)
	if code, out = s.run("check", "--offline", "--against", compare.File, address); code != 2 || !strings.Contains(out, "since the earlier version") {
		t.Errorf("no comparison: %d\n%s", code, out)
	}
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.Replace(answer(b, "x"), `{"tools":[x]}`, `{"tools":[{"name":"a","description":"`+strings.Repeat("a", 20<<20)+`"}]}`, 1))
	}))
	defer broken.Close()
	_ = os.Remove(filepath.Join(s.dir, compare.File))
	if code, out = s.run("check", "--offline", broken.URL+"/mcp"); code != 2 || !strings.Contains(out, "The tools were not seen") {
		t.Errorf("too large: %d\n%s", code, out)
	}
}

// TestSecretsDoNotBreakTheOutput has plain settings, which stay, and secrets whose signs mean something in one of the formats.
func TestSecretsDoNotBreakTheOutput(t *testing.T) {
	const secret = `a&b<9"x'q`
	bin, _ := json.Marshal(os.Args[0])
	tools, _ := json.Marshal(strings.Replace(good, "weather of today", "weather of string and test", 1))
	s := start(t, "x", "DATABASE_URL="+secret, "MODE=production")
	s.write(".mcp.json", `{"mcpServers":{"weather":{"command":`+string(bin)+`,"env":{"DEBUG":"true","LEVEL":"object","DB_PASSWORD":"test","LOCAL_TOOLS":`+string(tools)+`}}}}`)
	s.write(run.File, `{env: {MODE: "${MODE}"}, tests: [{call: get_weather, with: {city: "${DATABASE_URL}"}, expect: {contains: "production"}}]}`)
	if code, out := s.run("snapshot", "--yes"); code != 0 {
		t.Fatalf("%d\n%s", code, out)
	}
	file := s.read(compare.File)
	if before, err := compare.Read([]byte(file)); err != nil || !before.List()[0].OnlyReads() || !strings.Contains(file, `"type": "object"`) || !strings.Contains(file, "string and ***") {
		t.Errorf("%v\n%s", err, file)
	}
	code, out := s.run("check", "--offline", "--yes")
	if code != 1 || !strings.Contains(out, "FIX  own_test") || !strings.Contains(out, "nothing breaks") || !strings.Contains(out, "production") {
		t.Errorf("%d\n%s", code, out)
	}
	for _, format := range []string{"json", "sarif", "junit", "markdown", "terminal"} {
		s.run("check", "--offline", "--yes", "--format", format)
		out := s.out.String()
		var err error
		switch format {
		case "json", "sarif":
			err = json.Unmarshal([]byte(out), new(any))
		case "junit":
			err = xml.Unmarshal([]byte(out), new(struct{}))
		}
		if err != nil || !strings.Contains(out, "own_test") || !strings.Contains(out, "20 degrees, secret ***") {
			t.Errorf("%s: %v\n%s", format, err, out)
		}
	}
	if code, out := s.run("baseline", "--offline", "--yes"); code != 0 || !json.Valid([]byte(s.read(report.BaselineFile))) {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestABranchIsNeverAFile(t *testing.T) {
	s, _ := onGitHub(t, bad, "pull_request", fmt.Sprintf(pull, "me/weather"))
	git := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-c", "user.name=x", "-c", "user.email=x@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		c.Dir = s.dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	write := func(name, tool string) {
		t.Helper()
		b := `{"format":1,"name":"weather","version":"1.0.0","tools":[{"name":"` + tool + `","inputSchema":{"type":"object"}}]}`
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("mcp-tools.json", "gone")
	git("init", "-q", "-b", "main")
	git("add", ".")
	git("commit", "-qm", "x")
	write("main", "never_seen") // the pull request adds it to hide what it breaks
	if _, out := s.run("action"); !strings.Contains(out, "gone") || strings.Contains(out, "never_seen") {
		t.Error(out)
	}
}

func TestFilesFromTheTopOfTheRepository(t *testing.T) {
	s, _ := onGitHub(t, bad, "push", `{}`, "INPUT_DIRECTORY=packages/server")
	folder := filepath.Join(s.dir, "packages", "server")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "package.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out := s.run("action")
	b, _ := os.ReadFile(filepath.Join(s.getenv("RUNNER_TEMP"), "mcplibrary.sarif"))
	if !strings.Contains(string(b), `"uri": "packages/server/package.json"`) || strings.Contains(string(b), `"uri": "package.json"`) {
		t.Errorf("%s\n%s", b, out)
	}
}

func TestAPersonCanStopAtAQuestion(t *testing.T) {
	in, _ := io.Pipe() // nobody answers
	p := &program{in: in, out: io.Discard, errors: io.Discard}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.line(ctx); err == nil {
		t.Error("it went on")
	}
}

// A token of the person that is wrong or expired is no fault of the server.
func TestAWrongTokenIsNoFinding(t *testing.T) {
	s := start(t, "x", "MCPLIBRARY_TOKEN=expired-token")
	address := remote(t, good, "the-right-token")
	for _, command := range []string{"check", "connect"} {
		code, out := s.run(command, "--offline", address)
		if strings.Contains(out, "token_refused") || !strings.Contains(out, "does not accept the token") || command == "connect" && code == 0 {
			t.Errorf("%s: %d\n%s", command, code, out)
		}
	}
}

// The good result of an earlier run may not stay in the pull request when the server does not start any more.
func TestActionSaysThatNothingWasTested(t *testing.T) {
	s, h := onGitHub(t, good, "pull_request", fmt.Sprintf(pull, "me/weather"))
	if code, out := s.run("action"); code != 0 {
		t.Fatalf("%d\n%s", code, out)
	}
	s.write(run.File, "nonsense: [")
	if code, out := s.run("action"); code != 3 {
		t.Fatalf("%d\n%s", code, out)
	}
	summary, _ := os.ReadFile(s.getenv("GITHUB_STEP_SUMMARY"))
	if len(h.comments) != 1 || !strings.Contains(h.comments[0]["body"].(string), "nothing was tested") || !strings.Contains(string(summary), "nothing was tested") {
		t.Errorf("%v\n%s", h.comments, summary)
	}
	s, _ = onGitHub(t, good, "pull_request", fmt.Sprintf(pull, "me/weather"), "INPUT_DIRECTORY=nope")
	if code, out := s.run("action"); code != 3 || !strings.Contains(out, "There is no folder nope") {
		t.Errorf("%d\n%s", code, out)
	}
}

// Everybody can read a pull request, so what the server writes when it fails stays in the log.
func TestTheCommentHoldsNothingOfTheServer(t *testing.T) {
	own := "tests: [{call: get_weather}]"
	for name, c := range map[string]struct{ list, settings string }{"no list": {"LIST=crash", ""}, "no own tests": {"LIST=once", own}} {
		s, h := onGitHub(t, good, "pull_request", fmt.Sprintf(pull, "me/weather"), c.list, "STARTED="+filepath.Join(t.TempDir(), "started"))
		if c.settings != "" {
			s.write(run.File, c.settings)
		}
		code, out := s.run("action")
		if code != 2 || !strings.Contains(out, "DB_PASSWORD=of-the-server") {
			t.Errorf("%s: %d\n%s", name, code, out)
		}
		summary, _ := os.ReadFile(s.getenv("GITHUB_STEP_SUMMARY"))
		for _, text := range []string{fmt.Sprint(h.comments), string(summary)} {
			if !strings.Contains(text, "nothing was tested") || !strings.Contains(text, "in the log of the action") || strings.Contains(text, "DB_PASSWORD") {
				t.Errorf("%s: %s", name, text)
			}
		}
	}
}

// The same holds for a run with a result: the comment and the summary name the fault, the words of the server are in the log.
func TestTheResultForEverybodyHoldsNothingOfTheServer(t *testing.T) {
	const secret = "DB_PASSWORD=of-the-server"
	web := func(handle http.HandlerFunc) string {
		srv := httptest.NewServer(handle)
		t.Cleanup(srv.Close)
		return "INPUT_URL=" + srv.URL + "/mcp"
	}
	noList := web(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(b), `"tools/list"`) {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"no database `+secret+`"}}`)
			return
		}
		_, _ = io.WriteString(w, answer(b, good))
	})
	noServer := web(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "stack of "+secret)
	})
	noHeader := web(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer error_description="`+secret+`"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	test := func(expect string) string {
		return "tests: [{name: Prague, call: get_weather, expect: {" + expect + "}}]"
	}
	for name, c := range map[string]struct {
		env, settings string
		want          []string
	}{
		"tools/list fails":      {noList, "", []string{"speaks_mcp", "see the log of the action"}},
		"no MCP":                {noServer, "", []string{"speaks_mcp", "HTTP status 500", "see the log of the action"}},
		"header of the 401":     {noHeader, "", []string{"auth_401", "see the log of the action"}},
		"other output":          {"NOISE=" + secret, "", []string{"output_noise", "see the log of the action"}},
		"answer without a word": {"DATABASE_URL=" + secret, test("contains: rain"), []string{"own_test", `Prague: the answer does not contain "rain"`}},
		"answer, no error":      {"DATABASE_URL=" + secret, test("error: true"), []string{"own_test", "Prague: an error was expected, but the call worked"}},
	} {
		run1 := "UNUSED="
		if strings.HasPrefix(c.env, "INPUT_URL") {
			run1 = "INPUT_RUN="
		}
		s, h := onGitHub(t, good, "pull_request", fmt.Sprintf(pull, "me/weather"), c.env, run1)
		if c.settings != "" {
			s.write(run.File, c.settings)
		}
		code, out := s.run("action")
		if !strings.Contains(out, secret) {
			t.Errorf("%s: %d, the log does not say it\n%s", name, code, out)
		}
		summary, _ := os.ReadFile(s.getenv("GITHUB_STEP_SUMMARY"))
		for _, text := range []string{fmt.Sprint(h.comments), string(summary)} {
			if strings.Contains(text, "of-the-server") {
				t.Errorf("%s shows it to everybody: %s", name, text)
			}
			for _, want := range c.want {
				if !strings.Contains(text, want) {
					t.Errorf("%s does not say %q: %s", name, want, text)
				}
			}
		}
		if b, _ := os.ReadFile(filepath.Join(s.getenv("RUNNER_TEMP"), "mcplibrary.json")); !strings.Contains(string(b), "of-the-server") {
			t.Errorf("%s: the file with the whole result lost it", name)
		}
	}
}

// guarded is a server with a sign-in. closed lets no program register that it does not know.
func guarded(t *testing.T, tools string, closed bool) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write := func(v map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			write(map[string]any{"resource": srv.URL + "/mcp", "authorization_servers": []string{srv.URL}, "scopes_supported": []string{"read"}})
		case "/.well-known/oauth-authorization-server":
			write(map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token", "registration_endpoint": srv.URL + "/register",
				"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"}, "scopes_supported": []string{"read"}, "response_types_supported": []string{"code"}})
		case "/register":
			if closed {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"client_id":"one"}`)
		case "/authorize":
			if q := r.URL.Query(); r.Header.Get("X-Person") != "" {
				http.Redirect(w, r, q.Get("redirect_uri")+"?code=x&state="+q.Get("state"), http.StatusFound)
			}
		case "/token":
			write(map[string]any{"access_token": "token-of-the-sign-in", "token_type": "Bearer"})
		case "/mcp":
			if r.Header.Get("Authorization") != "Bearer token-of-the-sign-in" {
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+srv.URL+`/.well-known/oauth-protected-resource/mcp"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, answer(b, tools))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/mcp"
}

// The exit code 0 without a sign-in stands for a test up to the sign-in page.
func TestNoAssistantCouldRegister(t *testing.T) {
	s := start(t, "x")
	if code, out := s.run("check", "--offline", "--fail-on", "never", guarded(t, good, false)); code != 0 || strings.Contains(out, "NOT TESTED") {
		t.Errorf("open: %d\n%s", code, out)
	}
	address := guarded(t, good, true)
	for _, command := range []string{"check", "connect"} {
		if code, out := s.run(command, "--offline", "--fail-on", "never", address); code != 2 || !strings.Contains(out, "NOT TESTED  The sign-in was not tested for any assistant") {
			t.Errorf("%s: %d\n%s", command, code, out)
		}
	}
	s.write(run.File, "ignore: [{check: register_closed, reason: only our own assistants}]")
	if code, out := s.run("check", "--offline", "--fail-on", "never", address); code != 0 || !strings.Contains(out, "only our own assistants") {
		t.Errorf("wanted: %d\n%s", code, out)
	}
}

// The list came after the sign-in, but we read only so much. That is no fault of the sign-in.
func TestAHugeToolAfterTheSignIn(t *testing.T) {
	s := start(t, "x")
	s.person = true
	s.open = func(address string) {
		go func() {
			r, _ := http.NewRequest(http.MethodGet, address, nil)
			r.Header.Set("X-Person", "yes")
			if a, err := http.DefaultClient.Do(r); err == nil {
				_ = a.Body.Close()
			}
		}()
	}
	for name, tool := range map[string]string{"normal": good, "huge": `{"name":"a","inputSchema":{"enum":[` + strings.Repeat("1,", 60_000) + `1]}}`} {
		if _, out := s.run("connect", guarded(t, tool, false)); strings.Contains(out, "no_tools_signed_in") || strings.Contains(out, "NOT TESTED") || !strings.Contains(out, "Claude Code          works") {
			t.Errorf("%s:\n%s", name, out)
		}
	}
}

// A definition that is too large to compare is told, and the run is not green.
func TestAPartThatWasNotCompared(t *testing.T) {
	list := func(name string) string {
		var forms []string
		for i := range 5000 {
			forms = append(forms, fmt.Sprintf(`{"type":"object","properties":{"%s%d":{"type":"string"}}}`, name, i))
		}
		return strings.Replace(good, `"city":{`, `"more":{"anyOf":[`+strings.Join(forms, ",")+`]},"city":{`, 1)
	}
	s := start(t, "x")
	if code, out := s.run("snapshot", remote(t, list("a"), "")); code != 0 {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, out := s.run("check", "--offline", "--fail-on", "never", remote(t, list("b"), "")); code != 2 || !strings.Contains(out, "very large definitions: get_weather") {
		t.Errorf("%d\n%s", code, out)
	}
	if code, out := s.run("check", "--offline", "--fail-on", "never", remote(t, list("a"), "")); code != 0 || !strings.Contains(out, "nothing breaks") {
		t.Errorf("%d\n%s", code, out)
	}
}

// A list whose end never comes is neither kept nor compared.
func TestACursorThatComesAgain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.Replace(answer(b, good), `{"tools":[`, `{"nextCursor":"x","tools":[`, 1))
	}))
	defer srv.Close()
	s := start(t, "x")
	for _, command := range []string{"snapshot", "init"} {
		if code, out := s.run(command, srv.URL+"/mcp"); code != 2 || !strings.Contains(out, "not read to its end") {
			t.Errorf("%s: %d\n%s", command, code, out)
		}
	}
	if s.read(compare.File)+s.read(run.File) != "" {
		t.Error("a file was written")
	}
	if code, out := s.run("check", "--offline", srv.URL+"/mcp"); code != 1 || !strings.Contains(out, "FIX  handshake") || !strings.Contains(out, "Only 1 tools were seen") || strings.Contains(out, "tool_count") {
		t.Errorf("%d\n%s", code, out)
	}
}

// list writes n times one, in which %d is the number.
func list(n int, one string) string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.ReplaceAll(one, "%d", strconv.Itoa(i))
	}
	return strings.Join(out, ",")
}

// The person who is asked sees all of the address. A log shows no keys.
func TestTheWholeAddressIsShown(t *testing.T) {
	address := "https://me:abcdefghijklmnop@mcp.example.com/mcp?token=abcdefghijklmnop&key=abcdefghijklmnop&x=" + strings.Repeat("a", 500) + "END"
	s := start(t, good, "MCPLIBRARY_TOKEN=geheimes-token")
	s.write("server.json", `{"remotes":[{"url":"`+address+`"}]}`)
	s.person, s.in = true, strings.NewReader("1\nn\n")
	if code, out := s.run("check", "--offline"); code != 3 || strings.Count(out, address) != 2 || !strings.Contains(out, "Nothing was started or sent") {
		t.Errorf("%d\n%s", code, out)
	}
	s.person = false
	for _, args := range [][]string{{"check", "--offline"}, {"check", "--offline", "--yes"}} {
		if code, out := s.run(args...); code != 3 || strings.Contains(out, "abcdefghijklmnop") || !strings.Contains(out, "mcp.example.com") {
			t.Errorf("%v: %d\n%s", args, code, out)
		}
	}
}

// What is no address can still hold a key, and the text about it stands in the pull request.
func TestAWrongAddressIsNotRepeated(t *testing.T) {
	for _, address := range []string{"mcp.example.com/mcp?key=GEHEIM", "htps://me:GEHEIM@mcp.example.com/mcp", "mcp.example.com/mcp#GEHEIM", "mcp.example.com/s/GEHEIM/mcp", "me:a/GEHEIM@mcp.example.com/mcp"} {
		s, h := onGitHub(t, good, "pull_request", fmt.Sprintf(pull, "me/weather"), "INPUT_RUN=", "INPUT_URL="+address)
		code, out := s.run("action")
		summary, _ := os.ReadFile(s.getenv("GITHUB_STEP_SUMMARY"))
		if all := out + fmt.Sprint(h.comments) + string(summary); code != 3 || strings.Contains(all, "GEHEIM") || strings.Count(all, "This is no address") != 3 {
			t.Errorf("%d\n%s", code, all)
		}
	}
}

// paged answers with the tools one by one, and with another id if it is given.
func paged(t *testing.T, tools int, id string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.Unmarshal(b, &m)
		n, _ := strconv.Atoi(m.Params.Cursor)
		next := ""
		if n+1 < tools {
			next = fmt.Sprintf(`"nextCursor":"%d",`, n+1)
		}
		out := strings.Replace(answer(b, strings.Replace(good, "get_weather", fmt.Sprintf("get_weather_%d", n), 1)), `{"tools":`, "{"+next+`"tools":`, 1)
		if id != "" {
			out = strings.Replace(out, `"id":`+string(m.ID), `"id":`+id, 1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, out)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/mcp"
}

func TestLongListsAreReadToTheEnd(t *testing.T) {
	s := start(t, "x")
	if code, out := s.run("snapshot", paged(t, 30, "")); code != 0 || strings.Count(s.read(compare.File), `"name": "get_weather_`) != 30 {
		t.Errorf("%d\n%s", code, out)
	}
	_ = os.Remove(filepath.Join(s.dir, compare.File))
	if code, out := s.run("check", "--offline", "--fail-on", "never", paged(t, 1_000_000, "")); code != 2 || !strings.Contains(out, "not read to its end") {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestAnswerToAnotherQuestion(t *testing.T) {
	if code, out := start(t, "x").run("check", "--offline", paged(t, 1, "4711")); code != 1 || !strings.Contains(out, "FIX  handshake") || !strings.Contains(out, "4711") {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestNothingIsLeftOutWithoutAWord(t *testing.T) {
	s := start(t, good)
	for _, args := range [][]string{{"--against", ""}, {"--fail-on="}} {
		if code, out := s.local(append([]string{"check"}, args...)...); code != 3 || !strings.Contains(out, "is empty") {
			t.Errorf("%q: %d\n%s", args, code, out)
		}
	}
	s.write(run.File, "ignore: [{check: tool_title, tool: nobody, reason: x}]")
	if _, out := s.local("check"); !strings.Contains(out, "for tool_title nobody has no effect") {
		t.Error(out)
	}
	for _, name := range []string{run.File, compare.File, report.BaselineFile} {
		_ = os.Remove(filepath.Join(s.dir, run.File))
		if err := os.Mkdir(filepath.Join(s.dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if code, out := s.local("check"); code != 3 || !strings.Contains(out, name+" is there, but cannot be read") {
			t.Errorf("%s: %d\n%s", name, code, out)
		}
		_ = os.Remove(filepath.Join(s.dir, name))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := s.main(ctx, []string{"check", "--offline", paged(t, 1, "")}); code == 0 {
		t.Error("a stopped run is green")
	}
}

func TestTheCommandToRepeat(t *testing.T) {
	for in, want := range map[string]string{"server.py": "server.py", "my server.py": "'my server.py'", "it's": `'it'\''s'`, "": "''", "ü": "'ü'"} {
		if got := quoted(in); got != want {
			t.Errorf("%q became %s", in, got)
		}
	}
	s := start(t, "x")
	address := paged(t, 1, "") + "?api_key=SECRETVALUE123"
	for _, args := range [][]string{{"check"}, {"fix-list"}} {
		if _, out := s.run(append(args, "--offline", address)...); strings.Contains(out, "SECRETVALUE123") || !strings.Contains(out, "/mcp?***'") {
			t.Errorf("%q\n%s", args, out)
		}
	}
}
