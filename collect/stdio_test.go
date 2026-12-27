package collect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// TestMain turns the test program into a local server when a test starts it as one.
func TestMain(m *testing.M) {
	if mode := os.Getenv("LOCAL_SERVER"); mode != "" {
		localServer(mode)
		return
	}
	os.Exit(m.Run())
}

// leave starts a program outside of our group. It is only set where there are groups.
var leave = func() {}

func localServer(mode string) {
	switch mode {
	case "noise":
		fmt.Println("Listening\x1b[2J with ghp_" + strings.Repeat("aB3dE6", 6))
	case "dies":
		fmt.Fprintln(os.Stderr, "cannot reach the database\x1b[31m")
		os.Exit(1)
	case "endless":
		for {
			fmt.Println(strings.Repeat("a", 1<<16))
		}
	case "one line":
		for {
			fmt.Print(strings.Repeat("a", 1<<16))
		}
	case "silent":
		time.Sleep(time.Hour)
	case "asks":
		for {
			fmt.Println(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
		}
	case "leaves":
		leave()
	case "holder":
		time.Sleep(20 * time.Second)
		return
	case "child":
		c := exec.Command("sleep", "60")
		c.Stdout = os.Stdout
		_ = c.Start()
		_ = os.WriteFile(os.Getenv("CHILD_FILE"), []byte(strconv.Itoa(c.Process.Pid)), 0o600)
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 1<<20)
	for in.Scan() {
		var m struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(in.Bytes(), &m)
		result := ""
		switch m.Method {
		case "initialize":
			if mode == "newest" {
				break
			}
			if mode == "no database" {
				fmt.Printf(`{"jsonrpc":"2.0","id":%v,"error":{"code":-32603,"message":"no database"}}`+"\n", m.ID)
				continue
			}
			fmt.Println(`{"jsonrpc":"2.0","id":99,"method":"roots/list"}`)
			result = `{"protocolVersion":"2025-11-25","capabilities":{"prompts":{},"tools":{}},"serverInfo":{"name":"local","version":"1.0.0"}}`
			switch mode {
			case "future":
				result = strings.Replace(result, "2025-11-25", "2099-01-01", 1)
			case "no version":
				result = strings.Replace(result, `"version":"1.0.0"`, `"version":""`, 1)
			case "wrong version":
				result = strings.Replace(result, `"version":"1.0.0"`, `"version":1`, 1)
			case "nameless":
				result = strings.Replace(result, "serverInfo", "server", 1)
			case "undeclared":
				result = strings.Replace(result, `,"tools":{}`, "", 1)
			}
		case "server/discover":
			if mode == "no database" {
				break
			}
			result = `{"supportedVersions":["2026-07-28"],"capabilities":{},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"local","version":"1.0.0"}}}`
		case "tools/list":
			result = `{"tools":[{"name":"get_x","description":"Returns the one x that there is"}]}`
			if mode == "loop" {
				result = `{"nextCursor":"same",` + result[1:]
			}
		case "prompts/list":
			result = `{"prompts":[{"name":"hello","arguments":[{"name":"who","required":true}]}]}`
		case "tools/call":
			result = `{"content":[{"type":"text","text":"called"}]}`
		}
		id, _ := json.Marshal(m.ID)
		if mode == "id as text" {
			id = fmt.Appendf(nil, `"%s"`, id)
		}
		switch {
		case m.ID == nil || m.Method == "":
		case result == "":
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"unknown"}}`+"\n", id)
		default:
			if mode == "several lines" {
				fmt.Println("{\n  \"jsonrpc\": \"2.0\",")
				return
			}
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":%s}`+"\n", id, result)
			if mode == "crash after" && m.Method == "tools/list" {
				os.Exit(139)
			}
		}
	}
	if mode == "stays" {
		time.Sleep(time.Hour)
	}
}

func local(t *testing.T, mode string, env ...string) Options {
	t.Helper()
	return Options{Command: &Command{Args: []string{os.Args[0]}, Env: append(os.Environ(), append(env, "LOCAL_SERVER="+mode)...)}, Prompts: true, Offline: true, Project: &Project{}}
}

func TestLocalServer(t *testing.T) {
	for mode, version := range map[string]string{"good": "2025-11-25", "newest": "2026-07-28"} {
		r, err := Run(t.Context(), Input{}, local(t, mode), nil)
		if err != nil {
			t.Fatal(err)
		}
		f := r.Facts
		if !f.Server.Listed || len(f.Tools) != 1 || f.Server.Name != "local" || !f.Start.Done || f.Start.Lines != 0 || !f.Start.Stopped || f.Server.Versions[0] != version {
			t.Errorf("%s: %+v %+v", mode, f.Server, f.Start)
		}
		if mode == "good" && (len(f.Prompts) != 1 || !f.Prompts[0].Arguments[0].Required) {
			t.Errorf("%+v", f.Prompts)
		}
		if r.Requests != 0 {
			t.Errorf("%s: %d requests were sent", mode, r.Requests)
		}
	}
}

// Each of these answers was read before without a word, but the official clients give up.
func TestAnswersThatOnlyWeAccept(t *testing.T) {
	for mode, want := range map[string]func(check.Facts) bool{
		"good":          func(f check.Facts) bool { return f.Server.Wrong == "" && !f.Server.Undeclared && !f.Start.Ended },
		"future":        func(f check.Facts) bool { return strings.Contains(f.Server.Wrong, "2099-01-01") },
		"nameless":      func(f check.Facts) bool { return strings.Contains(f.Server.Wrong, "serverInfo") },
		"no version":    func(f check.Facts) bool { return f.Server.Listed && f.Server.Wrong == "" },
		"wrong version": func(f check.Facts) bool { return strings.Contains(f.Server.Wrong, "serverInfo") },
		"no database":   func(f check.Facts) bool { return !f.Server.Listed && f.Server.Problem == "no database" },
		"loop":          func(f check.Facts) bool { return strings.Contains(f.Server.Wrong, "nextCursor") && len(f.Tools) == 1 },
		"undeclared":    func(f check.Facts) bool { return f.Server.Undeclared && f.Server.Wrong == "" },
		"id as text":    func(f check.Facts) bool { return f.Server.Listed && f.Server.Wrong == "" },
		"crash after":   func(f check.Facts) bool { return f.Server.Listed && f.Start.Ended },
		"several lines": func(f check.Facts) bool {
			return !f.Server.Listed && strings.Contains(f.Server.Problem, "one JSON object in one line") && strings.Contains(f.Server.Problem, "jsonrpc")
		},
	} {
		r, err := Run(t.Context(), Input{}, local(t, mode), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !want(r.Facts) {
			t.Errorf("%s: %+v %+v", mode, r.Facts.Server, r.Facts.Start)
		}
	}
}

func TestLocalServerFaults(t *testing.T) {
	r, _ := Run(t.Context(), Input{}, local(t, "noise"), nil)
	if s := r.Facts.Start; s.Lines != 1 || !strings.Contains(s.Noise[0], "Listening") || strings.ContainsAny(s.Noise[0], "\x1b") || strings.Contains(s.Noise[0], "ghp_") {
		t.Errorf("%+v", s)
	}
	r, _ = Run(t.Context(), Input{}, local(t, "dies"), nil)
	if s := r.Facts.Server; s.Reason != "not_started" || !strings.Contains(s.Problem, "cannot reach the database") || strings.Contains(s.Problem, "\x1b") {
		t.Errorf("%+v", s)
	}
	for _, mode := range []string{"endless", "one line"} {
		began := time.Now()
		r, _ = Run(t.Context(), Input{}, local(t, mode), nil)
		if s := r.Facts.Server; s.Reason != "not_started" || time.Since(began) > time.Minute {
			t.Errorf("%s: %+v", mode, s)
		}
	}
	if _, err := Open(t.Context(), "", Options{Command: &Command{Args: []string{"/no/such/program"}}}); err == nil {
		t.Error("a missing program was started")
	}
}

func TestLocalServerThatNeverAnswers(t *testing.T) {
	old := startTime
	startTime = 200 * time.Millisecond
	defer func() { startTime = old }()
	r, _ := Run(t.Context(), Input{}, local(t, "silent"), nil)
	if s := r.Facts.Server; s.Reason != "not_started" || r.Facts.Start.Done || !strings.Contains(s.Problem, "http://localhost:PORT/mcp") {
		t.Errorf("%+v", s)
	}
}

func TestCallOverAnOpenConnection(t *testing.T) {
	c, err := Open(t.Context(), "", local(t, "good"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	tools, prompts, err := c.Lists(t.Context())
	if err != nil || len(tools) != 1 || len(prompts) != 1 {
		t.Fatal(tools, prompts, err)
	}
	a, err := c.Call(t.Context(), "tools/call", map[string]any{"name": "get_x"})
	if err != nil || !strings.Contains(string(a.Result), "called") {
		t.Error(a, err)
	}
	if a, err = c.Call(t.Context(), "nothing", nil); err != nil || a.Code != -32601 {
		t.Error(a, err)
	}
}

func TestServerThatAsksWithoutAnEnd(t *testing.T) {
	old := startTime
	startTime = time.Second
	defer func() { startTime = old }()
	before, most := runtime.NumGoroutine(), 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = Run(t.Context(), Input{}, local(t, "asks"), nil)
	}()
	for {
		select {
		case <-done:
			if most > before+100 {
				t.Errorf("%d goroutines", most)
			}
			return
		case <-time.After(5 * time.Millisecond):
			most = max(most, runtime.NumGoroutine())
		}
	}
}
