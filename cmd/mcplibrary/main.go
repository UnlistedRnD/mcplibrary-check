// Command mcplibrary tests an MCP server before its users or a directory find the problem.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/term"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
	"github.com/UnlistedRnD/mcplibrary-check/report"
	"github.com/UnlistedRnD/mcplibrary-check/run"
)

// version is set by the release.
var version = ""

// The exit codes. They stay the same within a main version.
const (
	exitOK       = 0
	exitFindings = 1
	exitNoServer = 2
	exitUsage    = 3
)

const usage = `Tests an MCP server: can people connect, would the directories take it, did something break, can an assistant cope with it.

  mcplibrary check https://mcp.example.com/mcp   a remote server
  mcplibrary check -- node dist/index.js         a local server, started by you
  mcplibrary check npm:name                      what is published: a package (npm:, pypi:) or the address of a GitHub repository; nothing is started
  mcplibrary check                               finds the server of this folder and asks before it starts anything

Commands
  check        run all checks
  connect      sign in once in the browser and test the sign-in as each assistant does it
  fix-list     the findings as a task for a coding assistant
  snapshot     write mcp-tools.json, so that the next check sees what changed
  baseline     write today's findings to mcplibrary.baseline.json; from then on only new ones count
  init         write mcplibrary.yaml with proposals for your own tests
  version      print the version

Options
  --against X      compare with a file, a git tag or branch, npm:name@1.2.3, pypi:name@1.2.3, or an address
  --format X       terminal, json, sarif, junit or markdown
  --fail-on X      required, breaking, advice or never
  --verbose        show everything, also what was not tested
  --offline        ask nobody but the server itself
  --yes            start the server that was found and do what mcplibrary.yaml says, without asking
  --send X         these variables of the environment may go to the server, for example MCPLIBRARY_TOKEN,TEST_USER
  --keep-login     with connect: keep the sign-in in the keychain of this computer
  --new            with baseline: take new findings into an existing file

A server that needs a sign-in: put a token into MCPLIBRARY_TOKEN, or run mcplibrary connect --keep-login.
Without an own test in mcplibrary.yaml no tool of the server is ever called.

Exit codes: 0 nothing required is open, 1 something to fix, 2 the server could not be started, reached or tested in full, 3 wrong use
`

// program is everything that comes from outside, so that a test can replace it.
type program struct {
	in          io.Reader
	out, errors io.Writer
	dir         string
	environ     []string
	// person says that somebody sits in front of it and can answer.
	person  bool
	colour  bool
	open    func(address string)
	options collect.Options
	keys    keychain
	github  github

	secrets  []string
	withheld []string      // variables of ours that a file of the folder named
	answers  *bufio.Reader // of the person
}

// failure ends the program with an exit code and a text.
type failure struct {
	code int
	text string
}

func (f failure) Error() string { return f.text }

func wrong(text string, a ...any) error { return failed(exitUsage, text, a...) }

// failed ends the program with a text of ours. What stands in it may be of a stranger and cannot begin a new line.
func failed(code int, text string, a ...any) error {
	return failure{code, fmt.Sprintf(text, oneLine(a)...)}
}

type flags struct {
	against, format, failOn                 string
	verbose, offline, yes, keepLogin, fresh bool
	target                                  []string
	command                                 bool
	name                                    string
	send                                    []string // variables that may go to the server
	branch                                  bool     // against is a branch and never a file, because a pull request can add a file of that name
}

func main() {
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) { // nohup wants us to go on
		signals = append(signals, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals...)
	dir, err := os.Getwd()
	if err != nil {
		dir = "."
	}
	terminal := term.IsTerminal(int(os.Stdout.Fd()))
	p := &program{in: os.Stdin, out: os.Stdout, errors: os.Stderr, dir: dir, environ: os.Environ(),
		person: term.IsTerminal(int(os.Stdin.Fd())) && os.Getenv("CI") == "", colour: terminal && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb", open: browser, keys: system{}}
	code := p.main(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func (p *program) main(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "action" {
		// A line of a stranger must not become a command to the runner. Everything goes one way, so that nothing comes after the end.
		p.errors = p.out
		quiet := rand.Text()
		_, _ = fmt.Fprintf(p.out, "::stop-commands::%s\n", quiet)
		defer func() { _, _ = fmt.Fprintf(p.out, "\n::%s::\n", quiet) }()
	}
	err := p.dispatch(ctx, args)
	var f failure
	if err != nil && ctx.Err() != nil && (!errors.As(err, &f) || f.code == exitNoServer) {
		err = failure{exitUsage, "Stopped. Not everything was tested"}
	}
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &f):
		if f.text != "" {
			p.message(f.text)
		}
		return f.code
	}
	p.message(check.Line(err.Error()))
	return exitNoServer
}

func (p *program) dispatch(ctx context.Context, args []string) error {
	if len(args) == 0 {
		_, _ = io.WriteString(p.out, usage)
		return nil
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "--help", "-h":
		_, _ = io.WriteString(p.out, usage)
		return nil
	case "version", "--version":
		_, _ = fmt.Fprintln(p.out, "mcplibrary "+programVersion())
		return nil
	case "action":
		return p.action(ctx)
	}
	commands := map[string]func(context.Context, *flags) error{"check": p.check, "connect": p.connect, "fix-list": p.check,
		"snapshot": p.snapshot, "baseline": p.check, "init": p.init}
	command := commands[name]
	if command == nil {
		return wrong("there is no command %q. mcplibrary help lists them", name)
	}
	f, err := parse(name, rest)
	if errors.Is(err, flag.ErrHelp) {
		_, _ = io.WriteString(p.out, usage)
		return nil
	}
	if err != nil {
		return err
	}
	err = command(ctx, f)
	if ctx.Err() == nil {
		return errors.Join(p.untested(f, err), err)
	}
	return err
}

// untested writes a result for programs also when there was no server to test, because they cannot read an empty file.
func (p *program) untested(f *flags, err error) error {
	var known failure
	if err == nil || errors.As(err, &known) && (known.code != exitNoServer || known.text == "") || !slices.Contains([]string{"json", "sarif", "junit"}, f.format) {
		return nil
	}
	var b bytes.Buffer
	if err := p.render(&b, f, report.Untested(programVersion(), p.hide(check.Printable(err.Error())))); err != nil {
		return err
	}
	_, err = p.out.Write(b.Bytes())
	return err
}

// only names the commands in which an option does something. In the others it would be left out without a word.
var only = map[string][]string{"keep-login": {"connect"}, "new": {"baseline"}, "against": {"check", "fix-list", "baseline"},
	"format": {"check", "fix-list", "connect"}, "fail-on": {"check", "fix-list", "connect"}}

// parse accepts options before and after the address. Everything after -- is the command of the server.
func parse(name string, args []string) (*flags, error) {
	f := &flags{name: name}
	if i := slices.Index(args, "--"); i >= 0 {
		f.target, f.command, args = args[i+1:], true, args[:i]
		if len(f.target) == 0 {
			return nil, wrong("after -- comes the command that starts your server, for example: mcplibrary %s -- node dist/index.js", name)
		}
	}
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(io.Discard)
	set.StringVar(&f.against, "against", "", "")
	set.StringVar(&f.format, "format", "terminal", "")
	set.StringVar(&f.failOn, "fail-on", "", "")
	set.BoolVar(&f.verbose, "verbose", false, "")
	set.BoolVar(&f.offline, "offline", false, "")
	set.BoolVar(&f.yes, "yes", false, "")
	set.Func("send", "", func(s string) error { f.send = append(f.send, names(s)...); return nil })
	set.BoolVar(&f.keepLogin, "keep-login", false, "")
	set.BoolVar(&f.fresh, "new", false, "")
	for len(args) > 0 {
		if err := set.Parse(args); errors.Is(err, flag.ErrHelp) {
			return nil, err
		} else if err != nil {
			if option, unknown := strings.CutPrefix(err.Error(), "flag provided but not defined: -"); unknown {
				return nil, wrong("there is no option --%s. mcplibrary help lists them", option)
			}
			return nil, wrong("%s", err)
		}
		if args = set.Args(); len(args) > 0 {
			if f.command || len(f.target) > 0 {
				return nil, wrong("one server at a time. A local server comes after --, for example: mcplibrary %s -- node dist/index.js", name)
			}
			f.target, args = args[:1], args[1:]
		}
	}
	empty, useless := "", ""
	set.Visit(func(x *flag.Flag) {
		if commands, some := only[x.Name]; some && !slices.Contains(commands, name) {
			useless = x.Name
		}
		if x.Value.String() == "" && (x.Name == "against" || x.Name == "fail-on") {
			empty = x.Name
		}
	})
	if useless != "" {
		return nil, wrong("--%s does nothing with mcplibrary %s. It belongs to %s", useless, name, strings.Join(only[useless], ", "))
	}
	if _, _, packed := packageOf(f.against); packed && f.offline {
		return nil, wrong("--offline does not go together with --against %s, because the package has to be downloaded", f.against)
	}
	if empty != "" {
		return nil, wrong("--%s is empty. Is a variable missing?", empty)
	}
	if !slices.Contains([]string{"terminal", "json", "sarif", "junit", "markdown"}, f.format) {
		return nil, wrong("--format can be terminal, json, sarif, junit or markdown")
	}
	if name == "fix-list" && (f.format == "sarif" || f.format == "junit") {
		return nil, wrong("fix-list writes Markdown, or JSON with --format json")
	}
	if f.failOn != "" && !slices.Contains(run.FailOn, f.failOn) {
		return nil, wrong("--fail-on can be %s", strings.Join(run.FailOn, ", "))
	}
	return f, nil
}

func names(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
}

func programVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return "dev"
}

func (p *program) lookup(name string) (string, bool) {
	for _, e := range slices.Backward(p.environ) {
		if k, v, _ := strings.Cut(e, "="); k == name {
			return v, true
		}
	}
	return "", false
}

func (p *program) getenv(name string) string {
	v, _ := p.lookup(name)
	return v
}

// say writes one line of ours. What stands in it may be of a stranger and cannot begin a new one.
func (p *program) say(text string, a ...any) { p.message(fmt.Sprintf(text, oneLine(a)...)) }

// message is the only way of a message to the terminal, besides what a person has to agree to.
func (p *program) message(text string) { _, _ = fmt.Fprintln(p.errors, check.Printable(p.hide(text))) }

func oneLine(a []any) []any {
	out := slices.Clone(a)
	for i, v := range a {
		switch v := v.(type) {
		case string:
			out[i] = check.Line(v)
		case error:
			out[i] = check.Line(v.Error())
		}
	}
	return out
}

func browser(address string) {
	name, args := "xdg-open", []string{address}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", address}
	}
	_ = exec.Command(name, args...).Start() //nolint:gosec,noctx // the address is checked to be a web address, and the browser may stay open
}
